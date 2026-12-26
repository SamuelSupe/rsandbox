pub mod vault_client;

use crate::error::{Result, SandboxError};
pub use crate::secret::vault_client::{
    DEFAULT_APPROLE_MOUNT, DEFAULT_K8S_AUTH_MOUNT, DEFAULT_K8S_JWT_PATH, DEFAULT_VAULT_TIMEOUT_SECS,
    VaultAuthConfig, VaultClient, VaultClientConfig, VaultTlsConfig, compute_renew_after,
    is_lease_decayed_near_max_ttl, validate_and_normalize_vault_addr,
};
use crate::util::lock_unpoisoned;
use base64::Engine;
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_VAULT_CACHE_TTL_SECS: u64 = 60;
pub const MAX_VAULT_CACHE_TTL_SECS: u64 = 3600;
pub const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;
const MAX_VAULT_CACHE_ENTRIES: usize = 512;
const MAX_URI_FAST_CACHE_ENTRIES: usize = 2048;
const MAX_CACHED_FILES: usize = 128;
pub(crate) fn rw_read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> { l.read().unwrap_or_else(|e| e.into_inner()) }
pub(crate) fn rw_write<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> { l.write().unwrap_or_else(|e| e.into_inner()) }
#[derive(Default, Clone, Copy)] struct FxBuildHasher;
struct FxHasher(u64);
impl BuildHasher for FxBuildHasher { type Hasher = FxHasher; #[inline] fn build_hasher(&self) -> FxHasher { FxHasher(0) } }
impl Hasher for FxHasher {
    #[inline] fn finish(&self) -> u64 { self.0 }
    #[inline] fn write(&mut self, mut b: &[u8]) {
        const K: u64 = 0x517cc1b727220a95;
        while b.len() >= 8 { self.0 = (self.0.rotate_left(5) ^ u64::from_ne_bytes(b[..8].try_into().unwrap())).wrapping_mul(K); b = &b[8..]; }
        if b.len() >= 4 { self.0 = (self.0.rotate_left(5) ^ u64::from(u32::from_ne_bytes(b[..4].try_into().unwrap()))).wrapping_mul(K); b = &b[4..]; }
        for &x in b { self.0 = (self.0.rotate_left(5) ^ u64::from(x)).wrapping_mul(K); }
    }
}

// ---------------- URI Parsing & Zero-Alloc Prefix Allowlist Matching ----------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum VaultKvVersion { #[default] #[value(name = "auto")] Auto, #[value(name = "1", alias = "v1")] V1, #[value(name = "2", alias = "v2")] V2 }
impl VaultKvVersion {
    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto), "1" | "v1" => Ok(Self::V1), "2" | "v2" => Ok(Self::V2),
            other => Err(SandboxError::invalid_arg(format!("invalid Vault KV version '{other}'"))),
        }
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretEncoding { #[default] Utf8, Base64 }
impl SecretEncoding {
    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "utf8" | "utf-8" | "raw" | "text" => Ok(Self::Utf8), "base64" | "b64" => Ok(Self::Base64),
            other => Err(SandboxError::invalid_arg(format!("invalid secret encoding '{other}'"))),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecretRef { pub raw_path: String, pub field: String, pub kv_version: VaultKvVersion, pub version: Option<u64>, pub encoding: SecretEncoding }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSecretRef { pub path: PathBuf, pub field: Option<String>, pub encoding: SecretEncoding }
#[derive(Clone)]
pub enum SecretRef { Literal(Zeroizing<String>), Vault(VaultSecretRef), File(FileSecretRef) }
impl std::fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Literal(_) => f.write_str("Literal([REDACTED])"), Self::Vault(v) => f.debug_tuple("Vault").field(v).finish(), Self::File(p) => f.debug_tuple("File").field(p).finish() }
    }
}
#[inline] pub fn is_vault_ref_str(raw: &str) -> bool { raw.starts_with("vault://") || raw.starts_with("vault+kv1://") || raw.starts_with("vault+kv2://") }
#[inline] pub fn is_file_ref_str(raw: &str) -> bool { raw.starts_with("file://") }
impl SecretRef {
    pub fn parse(raw: &str) -> Result<Self> {
        if let Some(lit) = raw.strip_prefix("literal:") { return Ok(Self::Literal(Zeroizing::new(lit.to_string()))); }
        if is_vault_ref_str(raw) { return Ok(Self::Vault(VaultSecretRef::parse(raw)?)); }
        if is_file_ref_str(raw) { return Ok(Self::File(FileSecretRef::parse(raw)?)); }
        Ok(Self::Literal(Zeroizing::new(raw.to_string())))
    }
    pub fn is_external(&self) -> bool { !matches!(self, Self::Literal(_)) }
}

/// Single-pass zero-allocation validator for safe Vault path segments.
#[inline]
pub(crate) fn validate_safe_vault_segments_borrowed<'a>(path: &'a str, label: &str) -> Result<&'a str> {
    let clean = path.trim().trim_matches('/');
    let b = clean.as_bytes();
    if b.is_empty() { return Err(SandboxError::invalid_arg(format!("{label} cannot be empty"))); }
    let mut seg_start = 0usize;
    for (i, &c) in b.iter().enumerate() {
        if c == b'/' {
            let seg = &b[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." { return Err(SandboxError::path_escape(format!("invalid segment in {label} '{path}'"))); }
            seg_start = i + 1;
        } else if c <= 0x20 || c == 0x7f || matches!(c, b'@' | b'%' | b'\\' | b'?' | b'#') {
            return Err(SandboxError::invalid_arg(format!("forbidden char in {label} '{path}'")));
        }
    }
    let last = &b[seg_start..];
    if last.is_empty() || last == b"." || last == b".." { return Err(SandboxError::path_escape(format!("invalid segment in {label} '{path}'"))); }
    Ok(clean)
}

pub fn validate_vault_secret_path(raw: &str) -> Result<String> {
    let c = validate_safe_vault_segments_borrowed(raw, "Vault secret path")?;
    if !c.contains('/') { return Err(SandboxError::invalid_arg(format!("Vault path '{c}' must include '<mount>/<path>'"))); }
    Ok(c.to_string())
}
pub fn normalize_vault_auth_mount(raw: &str, label: &str) -> Result<String> {
    let t = raw.trim().trim_matches('/');
    Ok(validate_safe_vault_segments_borrowed(t.strip_prefix("auth/").unwrap_or(t), label)?.to_string())
}
#[inline]
pub fn split_kv_mount_and_subpath<'a>(raw_path: &'a str, explicit_mount: Option<&str>) -> Result<(&'a str, &'a str)> {
    let clean = raw_path.trim_matches('/');
    if let Some(m) = explicit_mount.map(|s| s.trim().trim_matches('/')).filter(|s| !s.is_empty())
        && let Some(r) = clean.strip_prefix(m).and_then(|r| r.strip_prefix('/')) && !r.is_empty()
    { return Ok((&clean[..m.len()], r)); }
    clean.split_once('/').filter(|(m, s)| !m.is_empty() && !s.is_empty())
        .ok_or_else(|| SandboxError::invalid_arg(format!("Vault path '{raw_path}' must contain '<mount>/<path>'")))
}
#[inline]
fn is_kv2_control_subpath(sub: &str) -> bool {
    let first = sub.split('/').next().unwrap_or("");
    matches!(first, "metadata" | "config" | "subkeys" | "delete" | "undelete" | "destroy")
}

#[inline]
fn is_mount_data_prefix(clean: &str, explicit_mount: Option<&str>) -> bool {
    matches!(split_kv_mount_and_subpath(clean, explicit_mount), Ok((_, "data")))
}

#[inline]
fn target_has_kv2_control_subpath(clean: &str, explicit_mount: Option<&str>) -> bool {
    split_kv_mount_and_subpath(clean, explicit_mount).is_ok_and(|(_, sub)| is_kv2_control_subpath(sub))
}

#[inline]
fn logical_pair<'a>(clean: &'a str, explicit_mount: Option<&str>, strip_data: bool) -> (&'a str, &'a str) {
    if !strip_data { return (clean, ""); }
    match split_kv_mount_and_subpath(clean, explicit_mount) {
        Ok((m, "data")) => (m, ""),
        Ok((m, sub)) if sub.starts_with("data/") => (m, &sub[5..]),
        _ => (clean, ""),
    }
}

#[inline]
fn pair_starts_with_segment(ta: &str, tb: &str, pa: &str, pb: &str) -> bool {
    if tb.is_empty() && pb.is_empty() {
        return ta.starts_with(pa) && (ta.len() == pa.len() || ta.as_bytes()[pa.len()] == b'/');
    }
    let t_parts = [ta.as_bytes(), if tb.is_empty() { b"" } else { b"/" }, tb.as_bytes()];
    let p_parts = [pa.as_bytes(), if pb.is_empty() { b"" } else { b"/" }, pb.as_bytes()];
    let (mut ti, mut to) = (0usize, 0usize);
    for mut p in p_parts {
        while !p.is_empty() {
            while ti < 3 && to == t_parts[ti].len() { ti += 1; to = 0; }
            if ti == 3 { return false; }
            let avail = &t_parts[ti][to..];
            let n = avail.len().min(p.len());
            if avail[..n] != p[..n] { return false; }
            to += n; p = &p[n..];
        }
    }
    while ti < 3 && to == t_parts[ti].len() { ti += 1; to = 0; }
    ti == 3 || t_parts[ti][to] == b'/'
}

pub fn normalize_vault_path_for_match(raw_path: &str, explicit_mount: Option<&str>) -> Result<String> {
    let clean = validate_safe_vault_segments_borrowed(raw_path, "Vault path")?;
    let (a, b) = logical_pair(clean, explicit_mount, true);
    Ok(if b.is_empty() { a.to_string() } else { format!("{a}/{b}") })
}

/// Pre-compiled prefix allowlist for ~15 ns zero-allocation checks on hot paths.
#[derive(Debug, Clone, Default)]
pub struct CompiledVaultAllowlist {
    v2_prefixes: Vec<(String, bool)>,
    v1_prefixes: Vec<String>,
}
impl CompiledVaultAllowlist {
    pub fn compile(allowed_prefixes: &[String], explicit_mount: Option<&str>) -> Self {
        let (mut v2_prefixes, mut v1_prefixes) = (Vec::with_capacity(allowed_prefixes.len()), Vec::with_capacity(allowed_prefixes.len()));
        for pfx in allowed_prefixes {
            if let Ok(clean) = validate_safe_vault_segments_borrowed(pfx, "Vault prefix") {
                v1_prefixes.push(clean.to_string());
                let from_mount_data = is_mount_data_prefix(clean, explicit_mount);
                let (a, b) = logical_pair(clean, explicit_mount, true);
                let norm = if b.is_empty() { a.to_string() } else { format!("{a}/{b}") };
                v2_prefixes.push((norm, from_mount_data));
            }
        }
        Self { v2_prefixes, v1_prefixes }
    }
    #[inline]
    pub fn matches_v1(&self, raw_path: &str) -> bool {
        if self.v1_prefixes.is_empty() { return false; }
        let Ok(clean_t) = validate_safe_vault_segments_borrowed(raw_path, "Vault path") else { return false; };
        self.v1_prefixes.iter().any(|p| pair_starts_with_segment(clean_t, "", p, ""))
    }
    #[inline]
    pub fn matches_v2(&self, raw_path: &str, explicit_mount: Option<&str>) -> bool {
        if self.v2_prefixes.is_empty() { return false; }
        let Ok(clean_t) = validate_safe_vault_segments_borrowed(raw_path, "Vault path") else { return false; };
        let is_ctrl = target_has_kv2_control_subpath(clean_t, explicit_mount);
        let (ta, tb) = logical_pair(clean_t, explicit_mount, true);
        self.v2_prefixes.iter().any(|(p, from_mount_data)| {
            !(is_ctrl && *from_mount_data) && pair_starts_with_segment(ta, tb, p, "")
        })
    }
    #[inline]
    pub fn matches(&self, raw_path: &str, kv_version: VaultKvVersion, explicit_mount: Option<&str>) -> bool {
        match kv_version {
            VaultKvVersion::V1 => self.matches_v1(raw_path),
            VaultKvVersion::V2 => self.matches_v2(raw_path, explicit_mount),
            VaultKvVersion::Auto => self.matches_v2(raw_path, explicit_mount) || self.matches_v1(raw_path),
        }
    }
}
/// Zero-allocation, fail-closed, KV-version-aware prefix allowlist matcher (V-BUG-2 + RT-05/FM-01 fix).
pub fn vault_ref_matches_allowed_prefixes(raw_path: &str, kv_version: VaultKvVersion, explicit_mount: Option<&str>, allowed_prefixes: &[String]) -> bool {
    if allowed_prefixes.is_empty() { return false; }
    let Ok(clean_t) = validate_safe_vault_segments_borrowed(raw_path, "Vault path") else { return false; };
    let match_v1 = || {
        allowed_prefixes.iter().any(|pfx| {
            validate_safe_vault_segments_borrowed(pfx, "Vault prefix")
                .ok()
                .is_some_and(|cp| pair_starts_with_segment(clean_t, "", cp, ""))
        })
    };
    let match_v2 = || {
        let is_ctrl = target_has_kv2_control_subpath(clean_t, explicit_mount);
        let (ta, tb) = logical_pair(clean_t, explicit_mount, true);
        allowed_prefixes.iter().any(|pfx| {
            validate_safe_vault_segments_borrowed(pfx, "Vault prefix").ok().is_some_and(|cp| {
                if is_ctrl && is_mount_data_prefix(cp, explicit_mount) {
                    return false;
                }
                let (pa, pb) = logical_pair(cp, explicit_mount, true);
                pair_starts_with_segment(ta, tb, pa, pb)
            })
        })
    };
    match kv_version {
        VaultKvVersion::V1 => match_v1(),
        VaultKvVersion::V2 => match_v2(),
        VaultKvVersion::Auto => match_v2() || match_v1(),
    }
}
#[inline]
pub fn vault_path_matches_allowed_prefixes(raw_path: &str, explicit_mount: Option<&str>, allowed_prefixes: &[String]) -> bool {
    vault_ref_matches_allowed_prefixes(raw_path, VaultKvVersion::Auto, explicit_mount, allowed_prefixes)
}

fn split_uri_parts<'a>(rest: &'a str, require_hash: bool, raw: &str) -> Result<(&'a str, Option<&'a str>, Option<&'a str>)> {
    let (bh, ah) = match rest.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None if require_hash => return Err(SandboxError::invalid_arg(format!("invalid Vault ref '{raw}': missing '#<field>'"))),
        None => (rest, None),
    };
    let (p, pq) = bh.split_once('?').map_or((bh, None), |(a, b)| (a, Some(b)));
    let (f, sq) = ah.map_or((None, None), |a| a.split_once('?').map_or((Some(a), None), |(x, y)| (Some(x), Some(y))));
    if pq.is_some() && sq.is_some() { return Err(SandboxError::invalid_arg(format!("duplicate '?' in '{raw}'"))); }
    Ok((p, f, pq.or(sq)))
}

fn parse_query(q: &str, allow_vault: bool, kv: &mut VaultKvVersion, ver: &mut Option<u64>, enc: &mut SecretEncoding) -> Result<()> {
    for pair in q.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or_else(|| SandboxError::invalid_arg(format!("invalid query '{pair}'")))?;
        match k.trim() {
            "encoding" => *enc = SecretEncoding::parse_str(v)?,
            "kv" if allow_vault => *kv = VaultKvVersion::parse_str(v)?,
            "version" if allow_vault => {
                let n: u64 = v.trim().parse().map_err(|_| SandboxError::invalid_arg(format!("invalid version '{v}'")))?;
                if n == 0 { return Err(SandboxError::invalid_arg("Vault version must be >= 1")); }
                *ver = Some(n);
            }
            other => return Err(SandboxError::invalid_arg(format!("unsupported query param '{other}'"))),
        }
    }
    Ok(())
}

impl VaultSecretRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let (mut kv_version, rest) = if let Some(r) = raw.strip_prefix("vault://") { (VaultKvVersion::Auto, r) }
            else if let Some(r) = raw.strip_prefix("vault+kv1://") { (VaultKvVersion::V1, r) }
            else if let Some(r) = raw.strip_prefix("vault+kv2://") { (VaultKvVersion::V2, r) }
            else { return Err(SandboxError::invalid_arg(format!("invalid Vault ref '{raw}'"))); };
        let (p_raw, f_opt, q) = split_uri_parts(rest, true, raw)?;
        let raw_path = validate_vault_secret_path(p_raw)?;
        let field = f_opt.unwrap_or("").trim().to_string();
        if field.is_empty() || field.len() > 256 || field.bytes().any(|b| b.is_ascii_control()) { return Err(SandboxError::invalid_arg(format!("invalid Vault field in '{raw}'"))); }
        let (mut version, mut encoding) = (None, SecretEncoding::Utf8);
        if let Some(qs) = q { parse_query(qs, true, &mut kv_version, &mut version, &mut encoding)?; }
        if kv_version == VaultKvVersion::V1 && version.is_some() { return Err(SandboxError::invalid_arg(format!("'{raw}': '?version=' requires KV v2"))); }
        Ok(Self { raw_path, field, kv_version, version, encoding })
    }
    pub fn canonical_uri(&self) -> String {
        let sc = match self.kv_version { VaultKvVersion::Auto => "vault", VaultKvVersion::V1 => "vault+kv1", VaultKvVersion::V2 => "vault+kv2" };
        let q = match (self.version, self.encoding == SecretEncoding::Base64) {
            (Some(v), true) => format!("?version={v}&encoding=base64"), (Some(v), false) => format!("?version={v}"),
            (None, true) => "?encoding=base64".into(), (None, false) => String::new(),
        };
        format!("{sc}://{}#{}{q}", self.raw_path, self.field)
    }
    pub fn decode_value_bytes(&self, s: &str) -> Result<Zeroizing<Vec<u8>>> { decode_secret_bytes(s, self.encoding, &format!("vault://{}#{}", self.raw_path, self.field)) }
}

impl FileSecretRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let rest = raw.strip_prefix("file://").ok_or_else(|| SandboxError::invalid_arg(format!("invalid file ref '{raw}'")))?;
        let (p_raw, f_opt, q) = split_uri_parts(rest, false, raw)?;
        let p = p_raw.trim();
        if !p.starts_with('/') || p.bytes().any(|b| b.is_ascii_control()) { return Err(SandboxError::invalid_arg(format!("invalid file ref '{raw}': absolute path required"))); }
        let field = f_opt.map(|f| {
            let t = f.trim();
            if t.is_empty() || t.bytes().any(|b| b.is_ascii_control()) { Err(SandboxError::invalid_arg(format!("invalid field in '{raw}'"))) } else { Ok(t.to_string()) }
        }).transpose()?;
        let (mut kv, mut ver, mut encoding) = (VaultKvVersion::Auto, None, SecretEncoding::Utf8);
        if let Some(qs) = q { parse_query(qs, false, &mut kv, &mut ver, &mut encoding)?; }
        Ok(Self { path: PathBuf::from(p), field, encoding })
    }
    pub fn decode_value_bytes(&self, s: &str) -> Result<Zeroizing<Vec<u8>>> { decode_secret_bytes(s, self.encoding, &format!("file://{}", self.path.display())) }
}

pub fn decode_secret_bytes(raw: &str, encoding: SecretEncoding, label: &str) -> Result<Zeroizing<Vec<u8>>> {
    match encoding {
        SecretEncoding::Utf8 => Ok(Zeroizing::new(raw.as_bytes().to_vec())),
        SecretEncoding::Base64 => {
            let compact = Zeroizing::new(raw.chars().filter(|c| !c.is_ascii_whitespace()).collect::<String>());
            base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()).map(Zeroizing::new)
                .map_err(|e| SandboxError::invalid_arg(format!("invalid base64 in '{label}': {e}")))
        }
    }
}

pub fn extract_json_secret_field(root: &Value, field: &str, label: &str) -> Result<Zeroizing<String>> {
    match if field.starts_with('/') { root.pointer(field) } else { root.as_object().and_then(|o| o.get(field)) } {
        Some(Value::String(s)) => Ok(Zeroizing::new(s.clone())), Some(Value::Number(n)) => Ok(Zeroizing::new(n.to_string())),
        Some(Value::Bool(b)) => Ok(Zeroizing::new(b.to_string())),
        Some(Value::Null) => Err(SandboxError::vault(format!("secret field '{field}' in '{label}' is null"))),
        Some(_) => Err(SandboxError::vault(format!("secret field '{field}' in '{label}' must be scalar"))),
        None => Err(SandboxError::vault(format!("secret field '{field}' not found in '{label}'"))),
    }
}

// ---------------- Shared Zeroizing JSON Document & TOCTOU-Free FileSecretStore ----------------

pub(crate) fn zeroize_json_value(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => for i in a { zeroize_json_value(i); },
        Value::Object(m) => for (_, val) in m.iter_mut() { zeroize_json_value(val); },
        _ => {}
    }
}
struct ZeroizingDoc { flat: HashMap<String, Arc<Zeroizing<String>>, FxBuildHasher>, raw: Value }
impl ZeroizingDoc {
    fn new(raw: Value) -> Self {
        let mut flat = HashMap::with_hasher(FxBuildHasher);
        if let Some(obj) = raw.as_object() {
            flat.reserve(obj.len());
            for (k, v) in obj {
                let s = match v { Value::String(s) => s.clone(), Value::Number(n) => n.to_string(), Value::Bool(b) => b.to_string(), _ => continue };
                flat.insert(k.clone(), Arc::new(Zeroizing::new(s)));
            }
        }
        Self { flat, raw }
    }
    fn get_field_arc(&self, field: &str, label: &str) -> Result<Arc<Zeroizing<String>>> {
        if !field.starts_with('/') && let Some(v) = self.flat.get(field) { return Ok(Arc::clone(v)); }
        Ok(Arc::new(extract_json_secret_field(&self.raw, field, label)?))
    }
}
impl Drop for ZeroizingDoc { fn drop(&mut self) { zeroize_json_value(&mut self.raw); } }
#[derive(Clone, PartialEq, Eq)]
struct FileFingerprint { len: u64, modified: Option<SystemTime>, unix_dev_ino: Option<(u64, u64)> }
impl FileFingerprint {
    fn from_meta(m: &fs::Metadata) -> Self {
        #[cfg(unix)] let unix_dev_ino = { use std::os::unix::fs::MetadataExt; Some((m.dev(), m.ino())) };
        #[cfg(not(unix))] let unix_dev_ino = None;
        Self { len: m.len(), modified: m.modified().ok(), unix_dev_ino }
    }
}
/// V-BUG-6 fix: single-FD `open -> fstat -> bounded read` (TOCTOU-free, I-24 compliant).
fn open_read_with_fp(path: &Path, label: &str) -> Result<(Zeroizing<Vec<u8>>, FileFingerprint)> {
    let file = fs::File::open(path).map_err(|e| SandboxError::crypto_key(format!("open {label} '{}': {e}", path.display())))?;
    let meta = file.metadata().map_err(|e| SandboxError::crypto_key(format!("stat {label} '{}': {e}", path.display())))?;
    if !meta.file_type().is_file() { return Err(SandboxError::invalid_arg(format!("{label} '{}' must be regular file", path.display()))); }
    if meta.len() > MAX_SECRET_FILE_BYTES { return Err(SandboxError::invalid_arg(format!("{label} '{}' exceeds {MAX_SECRET_FILE_BYTES} bytes", path.display()))); }
    let fp = FileFingerprint::from_meta(&meta);
    let mut raw = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(MAX_SECRET_FILE_BYTES + 1).read_to_end(&mut raw).map_err(|e| SandboxError::crypto_key(format!("read {label} '{}': {e}", path.display())))?;
    if raw.len() as u64 > MAX_SECRET_FILE_BYTES { return Err(SandboxError::invalid_arg(format!("{label} '{}' exceeds {MAX_SECRET_FILE_BYTES} bytes", path.display()))); }
    while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') { raw.pop(); }
    if raw.is_empty() { return Err(SandboxError::crypto_key(format!("{label} '{}' is empty", path.display()))); }
    Ok((raw, fp))
}
fn bytes_to_zeroizing_utf8(mut raw: Zeroizing<Vec<u8>>, path: &Path, label: &str) -> Result<Zeroizing<String>> {
    String::from_utf8(std::mem::take(&mut *raw)).map(Zeroizing::new).map_err(|e| {
        let mut bad = e.into_bytes(); bad.zeroize();
        SandboxError::invalid_arg(format!("{label} '{}' is not valid UTF-8", path.display()))
    })
}
pub fn read_secret_file_raw(path: &Path, label: &str) -> Result<Zeroizing<Vec<u8>>> { Ok(open_read_with_fp(path, label)?.0) }
pub fn read_secret_file_utf8(path: &Path, label: &str) -> Result<Zeroizing<String>> { bytes_to_zeroizing_utf8(read_secret_file_raw(path, label)?, path, label) }

type BundleMap = HashMap<String, Arc<Zeroizing<String>>, FxBuildHasher>;

struct CachedFileEntry {
    fp: FileFingerprint, raw_utf8: Arc<Zeroizing<String>>,
    parsed_json: OnceLock<std::result::Result<Arc<ZeroizingDoc>, String>>,
    parsed_bundle: OnceLock<std::result::Result<Arc<BundleMap>, String>>,
}

#[derive(Default)]
pub struct FileSecretStore { cache: RwLock<HashMap<PathBuf, Arc<CachedFileEntry>>> }
impl FileSecretStore {
    pub fn new() -> Self { Self::default() }
    pub fn invalidate(&self) { rw_write(&self.cache).clear(); }
    fn load_entry(&self, path: &Path, label: &str) -> Result<Arc<CachedFileEntry>> {
        let meta = fs::metadata(path).map_err(|e| SandboxError::crypto_key(format!("stat {label} '{}': {e}", path.display())))?;
        if !meta.file_type().is_file() { return Err(SandboxError::invalid_arg(format!("{label} '{}' must be regular file", path.display()))); }
        let fp = FileFingerprint::from_meta(&meta);
        if let Some(ent) = rw_read(&self.cache).get(path) && ent.fp == fp {
            metrics::counter!("rsandbox_vault_cache_events_total", "result" => "hit", "source" => "file").increment(1);
            return Ok(Arc::clone(ent));
        }
        metrics::counter!("rsandbox_vault_cache_events_total", "result" => "miss", "source" => "file").increment(1);
        let (raw, exact_fp) = open_read_with_fp(path, label)?;
        let s = bytes_to_zeroizing_utf8(raw, path, label)?;
        metrics::counter!("rsandbox_vault_requests_total", "op" => "file_read", "outcome" => "ok").increment(1);
        let entry = Arc::new(CachedFileEntry { fp: exact_fp, raw_utf8: Arc::new(s), parsed_json: OnceLock::new(), parsed_bundle: OnceLock::new() });
        let mut w = rw_write(&self.cache);
        if w.len() >= MAX_CACHED_FILES && !w.contains_key(path) { w.clear(); }
        w.insert(path.to_path_buf(), Arc::clone(&entry));
        Ok(entry)
    }
    pub fn resolve_str(&self, fref: &FileSecretRef) -> Result<Zeroizing<String>> { Ok((*self.resolve_arc(fref)?).clone()) }
    fn resolve_arc(&self, fref: &FileSecretRef) -> Result<Arc<Zeroizing<String>>> {
        let ent = self.load_entry(&fref.path, "secret file")?;
        let Some(ref field) = fref.field else { return Ok(Arc::clone(&ent.raw_utf8)); };
        let doc = ent.parsed_json.get_or_init(|| {
            serde_json::from_str::<Value>(&ent.raw_utf8).map(|v| Arc::new(ZeroizingDoc::new(v)))
                .map_err(|e| format!("secret file '{}' invalid JSON for '#{field}': {e}", fref.path.display()))
        }).as_ref().map_err(|m| SandboxError::invalid_arg(m.clone()))?;
        doc.get_field_arc(field, &fref.path.display().to_string())
    }
    pub fn resolve_bytes(&self, fref: &FileSecretRef) -> Result<Zeroizing<Vec<u8>>> { fref.decode_value_bytes(&self.resolve_arc(fref)?) }
    fn load_bundle_arc(&self, path: &Path) -> Result<Arc<BundleMap>> {
        let ent = self.load_entry(path, "secret bundle file")?;
        ent.parsed_bundle.get_or_init(|| parse_bundle(&ent.raw_utf8, path).map(Arc::new))
            .as_ref().map(Arc::clone).map_err(|m| SandboxError::invalid_arg(m.clone()))
    }
    pub fn resolve_bundle_field(&self, path: &Path, key: &str) -> Result<Option<Zeroizing<String>>> { Ok(self.load_bundle_arc(path)?.get(key).map(|v| (**v).clone())) }
    pub fn load_bundle(&self, path: &Path) -> Result<BTreeMap<String, Zeroizing<String>>> { Ok(self.load_bundle_arc(path)?.iter().map(|(k, v)| (k.clone(), (**v).clone())).collect()) }
}

fn parse_bundle(content: &str, path: &Path) -> std::result::Result<BundleMap, String> {
    if content.trim_start().starts_with('{') {
        let parsed: Value = serde_json::from_str(content).map_err(|e| format!("bundle '{}' invalid JSON: {e}", path.display()))?;
        if !parsed.is_object() { return Err(format!("bundle '{}' must be JSON object", path.display())); }
        let mut doc = ZeroizingDoc::new(parsed);
        return Ok(std::mem::replace(&mut doc.flat, HashMap::with_hasher(FxBuildHasher)));
    }
    let mut map = HashMap::with_hasher(FxBuildHasher);
    for (idx, line) in content.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let (k, rv) = l.strip_prefix("export ").map(str::trim_start).unwrap_or(l)
            .split_once('=').ok_or_else(|| format!("invalid line {} in '{}'", idx + 1, path.display()))?;
        if !k.trim().is_empty() { map.insert(k.trim().to_string(), Arc::new(Zeroizing::new(parse_dotenv_val(rv)?))); }
    }
    Ok(map)
}

fn parse_dotenv_val(raw: &str) -> std::result::Result<String, String> {
    let t = raw.trim();
    if let Some(r) = t.strip_prefix('\'') {
        let end = r.find('\'').ok_or("unterminated single-quoted dotenv value")?;
        let tail = r[end + 1..].trim();
        if !tail.is_empty() && !tail.starts_with('#') { return Err("trailing chars after quoted dotenv value".into()); }
        return Ok(r[..end].to_string());
    }
    if let Some(r) = t.strip_prefix('"') {
        let (mut out, mut chars, mut closed) = (String::with_capacity(r.len()), r.chars(), false);
        while let Some(c) = chars.next() {
            match c {
                '"' => { closed = true; break; }
                '\\' => match chars.next() {
                    Some('n') => out.push('\n'), Some('r') => out.push('\r'), Some('t') => out.push('\t'),
                    Some('"') => out.push('"'), Some('\\') => out.push('\\'),
                    Some(x) => { out.push('\\'); out.push(x); }
                    None => return Err("unterminated escape in dotenv value".into()),
                },
                x => out.push(x),
            }
        }
        let tail = chars.as_str().trim();
        if !closed || (!tail.is_empty() && !tail.starts_with('#')) { return Err("invalid double-quoted dotenv value".into()); }
        return Ok(out);
    }
    let mut prev_ws = false;
    for (i, ch) in t.char_indices() {
        if ch == '#' && prev_ws { return Ok(t[..i].trim_end().to_string()); }
        prev_ws = ch.is_ascii_whitespace();
    }
    Ok(t.to_string())
}

// ---------------- CLI Config & SecretResolver (Singleflight + Fast URI Cache) ----------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum VaultAuthMethod { #[default] Auto, Kubernetes, Approle, Token }

#[derive(Debug, Clone, Default, Args)]
pub struct VaultCliArgs {
    #[arg(long, global = true, env = "RSANDBOX_VAULT_ADDR")] pub vault_addr: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_NAMESPACE")] pub vault_namespace: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_AUTH_METHOD", value_enum, default_value_t = VaultAuthMethod::Auto)] pub vault_auth_method: VaultAuthMethod,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_K8S_MOUNT", default_value = DEFAULT_K8S_AUTH_MOUNT)] pub vault_k8s_mount: String,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_K8S_ROLE")] pub vault_k8s_role: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_K8S_JWT_PATH", default_value = DEFAULT_K8S_JWT_PATH)] pub vault_k8s_jwt_path: PathBuf,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_TOKEN")] pub vault_token: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_TOKEN_FILE")] pub vault_token_file: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_APPROLE_MOUNT", default_value = DEFAULT_APPROLE_MOUNT)] pub vault_approle_mount: String,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_ROLE_ID")] pub vault_role_id: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_ROLE_ID_FILE")] pub vault_role_id_file: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_SECRET_ID")] pub vault_secret_id: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_SECRET_ID_FILE")] pub vault_secret_id_file: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_CACERT")] pub vault_cacert: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_CAPATH")] pub vault_capath: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_CLIENT_CERT")] pub vault_client_cert: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_CLIENT_KEY")] pub vault_client_key: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_TLS_SERVER_NAME")] pub vault_tls_server_name: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_TLS_SKIP_VERIFY", num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)] pub vault_tls_skip_verify: Option<bool>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_KV_VERSION", value_enum, default_value_t = VaultKvVersion::Auto)] pub vault_kv_version: VaultKvVersion,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_KV_MOUNT")] pub vault_kv_mount: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_SECRET_PATH")] pub vault_secret_path: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_SECRET_FILE")] pub vault_secret_file: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_CACHE_TTL_SECS", default_value_t = DEFAULT_VAULT_CACHE_TTL_SECS)] pub vault_cache_ttl_secs: u64,
    #[arg(long, global = true, env = "RSANDBOX_VAULT_TIMEOUT_SECS", default_value_t = DEFAULT_VAULT_TIMEOUT_SECS)] pub vault_timeout_secs: u64,
    #[arg(long = "vault-keychain-allowed-prefix", global = true, env = "RSANDBOX_VAULT_KEYCHAIN_ALLOWED_PREFIXES", value_delimiter = ',')] pub vault_keychain_allowed_prefixes: Vec<String>,
}

fn non_empty(v: Option<&str>) -> Option<String> { v.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string) }
fn env_str(k: &str) -> Option<String> { std::env::var(k).ok().and_then(|s| non_empty(Some(&s))) }
fn env_path(cli: &Option<PathBuf>, k: &str) -> Option<PathBuf> { cli.clone().or_else(|| env_str(k).map(PathBuf::from)) }

#[derive(Debug, Clone)]
pub struct ResolverConfig {
    pub vault_client_cfg: Option<VaultClientConfig>, pub vault_config_error: Option<String>,
    pub secret_path: Option<String>, pub secret_file: Option<PathBuf>,
    pub cache_ttl: Duration, pub keychain_allowed_prefixes: Vec<String>,
}

impl VaultCliArgs {
    pub fn resolve_config(&self) -> Result<ResolverConfig> {
        if self.vault_cache_ttl_secs > MAX_VAULT_CACHE_TTL_SECS { return Err(SandboxError::invalid_arg(format!("--vault-cache-ttl-secs must be <= {MAX_VAULT_CACHE_TTL_SECS}"))); }
        if !(1..=120).contains(&self.vault_timeout_secs) { return Err(SandboxError::invalid_arg("--vault-timeout-secs must be 1..=120")); }
        let (addr, token, k8s_role, role_id, secret_id) = (
            non_empty(self.vault_addr.as_deref()).or_else(|| env_str("VAULT_ADDR")),
            non_empty(self.vault_token.as_deref()).or_else(|| env_str("VAULT_TOKEN")),
            non_empty(self.vault_k8s_role.as_deref()), non_empty(self.vault_role_id.as_deref()),
            non_empty(self.vault_secret_id.as_deref()).map(Zeroizing::new),
        );
        let mk_k8s = |role| VaultAuthConfig::Kubernetes { mount: self.vault_k8s_mount.clone(), role, jwt_path: self.vault_k8s_jwt_path.clone() };
        let mk_ar = || VaultAuthConfig::AppRole { mount: self.vault_approle_mount.clone(), role_id: role_id.clone(), role_id_file: self.vault_role_id_file.clone(), secret_id: secret_id.clone(), secret_id_file: self.vault_secret_id_file.clone() };
        let auth_res: std::result::Result<Option<VaultAuthConfig>, String> = match self.vault_auth_method {
            VaultAuthMethod::Kubernetes => k8s_role.map(mk_k8s).map(Some).ok_or_else(|| "Vault K8s auth requires --vault-k8s-role".into()),
            VaultAuthMethod::Approle => Ok(Some(mk_ar())),
            VaultAuthMethod::Token => token.map(|t| Some(VaultAuthConfig::Token { token: Zeroizing::new(t) }))
                .or_else(|| self.vault_token_file.clone().map(|path| Some(VaultAuthConfig::TokenFile { path })))
                .ok_or_else(|| "Vault token auth requires VAULT_TOKEN or --vault-token-file".into()),
            VaultAuthMethod::Auto => Ok(token.map(|t| VaultAuthConfig::Token { token: Zeroizing::new(t) }).or_else(|| k8s_role.map(mk_k8s))
                .or_else(|| (role_id.is_some() || self.vault_role_id_file.is_some()).then(mk_ar))
                .or_else(|| self.vault_token_file.clone().map(|path| VaultAuthConfig::TokenFile { path }))),
        };
        let skip_verify = self.vault_tls_skip_verify.or_else(|| match env_str("VAULT_SKIP_VERIFY")?.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true), "0" | "false" | "no" | "off" => Some(false), _ => None,
        }).unwrap_or(false);
        let secret_path = non_empty(self.vault_secret_path.as_deref()).map(|p| validate_vault_secret_path(&p)).transpose()?;
        let (vault_client_cfg, vault_config_error) = match (addr, auth_res) {
            (Some(addr), Ok(Some(auth))) => (Some(VaultClientConfig {
                addr, namespace: non_empty(self.vault_namespace.as_deref()).or_else(|| env_str("VAULT_NAMESPACE")), auth,
                tls: VaultTlsConfig {
                    cacert: env_path(&self.vault_cacert, "VAULT_CACERT"), capath: env_path(&self.vault_capath, "VAULT_CAPATH"),
                    client_cert: env_path(&self.vault_client_cert, "VAULT_CLIENT_CERT"), client_key: env_path(&self.vault_client_key, "VAULT_CLIENT_KEY"),
                    tls_server_name: non_empty(self.vault_tls_server_name.as_deref()).or_else(|| env_str("VAULT_TLS_SERVER_NAME")), tls_skip_verify: skip_verify,
                },
                default_kv_version: self.vault_kv_version, explicit_kv_mount: non_empty(self.vault_kv_mount.as_deref()),
                timeout: Duration::from_secs(self.vault_timeout_secs),
            }), None),
            (Some(_), Ok(None)) => (None, Some("Vault address is set, but no Vault auth method is configured".into())),
            (_, Err(e)) => (None, Some(e)),
            (None, Ok(_)) => (None, Some("Vault is not configured: set VAULT_ADDR and an auth method".into())),
        };
        Ok(ResolverConfig {
            vault_client_cfg, vault_config_error, secret_path, secret_file: self.vault_secret_file.clone(),
            cache_ttl: Duration::from_secs(self.vault_cache_ttl_secs),
            keychain_allowed_prefixes: self.vault_keychain_allowed_prefixes.iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)] struct KvCacheKey { canonical_path: String, kv_version: VaultKvVersion, version: Option<u64> }
struct CachedKvDoc { doc: Arc<ZeroizingDoc>, fetched_at: Instant }
type UriCacheMap = HashMap<String, (Arc<Zeroizing<String>>, Instant), FxBuildHasher>;
type InFlightResult = std::result::Result<Arc<ZeroizingDoc>, String>;
type InFlightSlot = Arc<(Mutex<Option<InFlightResult>>, Condvar)>;
pub struct SecretResolver {
    vault_cfg: Option<VaultClientConfig>, vault_config_error: Option<String>,
    vault_client: Mutex<Option<Arc<VaultClient>>>, file_store: FileSecretStore,
    kv_cache: RwLock<HashMap<KvCacheKey, CachedKvDoc, FxBuildHasher>>,
    uri_cache: RwLock<UriCacheMap>,
    in_flight: Mutex<HashMap<(KvCacheKey, u64), InFlightSlot>>,
    cache_epoch: AtomicU64,
    cache_ttl: Duration, secret_path: Option<String>, secret_file: Option<PathBuf>,
    keychain_allowed_prefixes: Vec<String>, compiled_kc_allowlist: CompiledVaultAllowlist,
}
impl std::fmt::Debug for SecretResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretResolver").field("vault_configured", &self.vault_cfg.is_some()).field("secret_path", &self.secret_path).finish()
    }
}
impl SecretResolver {
    pub fn from_cli_args(args: &VaultCliArgs) -> Result<Self> { Self::from_config(args.resolve_config()?) }
    pub fn from_config(cfg: ResolverConfig) -> Result<Self> {
        let explicit_mount = cfg.vault_client_cfg.as_ref().and_then(|c| c.explicit_kv_mount.as_deref());
        let compiled_kc_allowlist = CompiledVaultAllowlist::compile(&cfg.keychain_allowed_prefixes, explicit_mount);
        Ok(Self {
            vault_cfg: cfg.vault_client_cfg, vault_config_error: cfg.vault_config_error,
            vault_client: Mutex::new(None), file_store: FileSecretStore::new(),
            kv_cache: RwLock::new(HashMap::with_hasher(FxBuildHasher)), uri_cache: RwLock::new(HashMap::with_hasher(FxBuildHasher)),
            in_flight: Mutex::new(HashMap::new()), cache_epoch: AtomicU64::new(0), cache_ttl: cfg.cache_ttl, secret_path: cfg.secret_path, secret_file: cfg.secret_file,
            keychain_allowed_prefixes: cfg.keychain_allowed_prefixes, compiled_kc_allowlist,
        })
    }
    pub fn empty() -> Self {
        Self::from_config(ResolverConfig {
            vault_client_cfg: None, vault_config_error: Some("Vault is not configured".into()),
            secret_path: None, secret_file: None, cache_ttl: Duration::from_secs(DEFAULT_VAULT_CACHE_TTL_SECS), keychain_allowed_prefixes: Vec::new(),
        }).unwrap()
    }
    pub fn is_vault_configured(&self) -> bool { self.vault_cfg.is_some() }
    pub fn has_bundle_source(&self) -> bool { self.secret_path.is_some() || self.secret_file.is_some() }
    pub fn keychain_allowed_prefixes(&self) -> &[String] { &self.keychain_allowed_prefixes }
    pub fn explicit_kv_mount(&self) -> Option<&str> { self.vault_cfg.as_ref().and_then(|c| c.explicit_kv_mount.as_deref()) }
    pub fn warm_auth(&self) -> Result<()> { self.get_or_init_vault_client()?.warm_auth() }
    pub fn maintain_auth(&self) -> Result<()> { if let Some(c) = lock_unpoisoned(&self.vault_client).clone() { c.maintain_auth()?; } Ok(()) }
    pub fn invalidate_cache(&self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        rw_write(&self.kv_cache).clear();
        rw_write(&self.uri_cache).clear();
        self.file_store.invalidate();
    }
    pub fn get_or_init_vault_client(&self) -> Result<Arc<VaultClient>> {
        let mut g = lock_unpoisoned(&self.vault_client);
        if let Some(ref c) = *g { return Ok(Arc::clone(c)); }
        let cfg = self.vault_cfg.clone().ok_or_else(|| SandboxError::vault(self.vault_config_error.clone().unwrap_or_else(|| "Vault client is not configured".into())))?;
        let c = Arc::new(VaultClient::new(cfg)?);
        *g = Some(Arc::clone(&c));
        Ok(c)
    }
    fn fetch_vault_doc_with_grace(&self, raw_path: &str, kv_version: VaultKvVersion, version: Option<u64>, stale_grace: Duration) -> Result<(Arc<ZeroizingDoc>, Instant)> {
        self.fetch_vault_doc_with_policy(raw_path, kv_version, version, stale_grace, None, None)
    }
    #[allow(clippy::too_many_arguments)]
    fn fetch_vault_doc_with_policy(
        &self,
        raw_path: &str,
        kv_version: VaultKvVersion,
        version: Option<u64>,
        stale_grace: Duration,
        allow_v2_path: Option<&dyn Fn(&str) -> bool>,
        allow_v1_path: Option<&dyn Fn(&str) -> bool>,
    ) -> Result<(Arc<ZeroizingDoc>, Instant)> {
        let clean = validate_vault_secret_path(raw_path)?;
        let eff_kv = self.eff_kv(kv_version);
        let canonical_path = if eff_kv == VaultKvVersion::V2 {
            normalize_vault_path_for_match(&clean, self.explicit_kv_mount())?
        } else {
            clean.clone()
        };
        let key = KvCacheKey { canonical_path, kv_version: eff_kv, version };
        let (now, mut stale_candidate) = (Instant::now(), None);
        if (!self.cache_ttl.is_zero() || !stale_grace.is_zero()) && let Some(ent) = rw_read(&self.kv_cache).get(&key) {
            let age = now.saturating_duration_since(ent.fetched_at);
            if !self.cache_ttl.is_zero() && age < self.cache_ttl {
                metrics::counter!("rsandbox_vault_cache_events_total", "result" => "hit", "source" => "vault").increment(1);
                return Ok((Arc::clone(&ent.doc), ent.fetched_at));
            }
            if !stale_grace.is_zero() && age < self.cache_ttl.saturating_add(stale_grace) { stale_candidate = Some((Arc::clone(&ent.doc), ent.fetched_at)); }
        }
        let start_epoch = self.cache_epoch.load(Ordering::Acquire);
        let flight_key = (key.clone(), start_epoch);
        let (slot, is_leader) = {
            let mut m = lock_unpoisoned(&self.in_flight);
            if let Some(s) = m.get(&flight_key) { (Arc::clone(s), false) } else {
                let s: InFlightSlot = Arc::new((Mutex::new(None), Condvar::new()));
                m.insert(flight_key.clone(), Arc::clone(&s));
                (s, true)
            }
        };
        if !is_leader {
            let (mtx, cv) = &*slot;
            let mut done = lock_unpoisoned(mtx);
            while done.is_none() { done = cv.wait(done).unwrap_or_else(|e| e.into_inner()); }
            return match done.as_ref().unwrap() {
                Ok(doc) => Ok((Arc::clone(doc), Instant::now())),
                Err(msg) => stale_candidate.ok_or_else(|| SandboxError::vault(msg.clone())),
            };
        }
        struct FlightGuard<'a> { map: &'a Mutex<HashMap<(KvCacheKey, u64), InFlightSlot>>, key: (KvCacheKey, u64), slot: InFlightSlot, done: bool }
        impl Drop for FlightGuard<'_> {
            fn drop(&mut self) {
                lock_unpoisoned(self.map).remove(&self.key);
                if !self.done { *lock_unpoisoned(&self.slot.0) = Some(Err("Vault singleflight leader aborted".into())); self.slot.1.notify_all(); }
            }
        }
        let mut guard = FlightGuard { map: &self.in_flight, key: flight_key, slot: Arc::clone(&slot), done: false };
        metrics::counter!("rsandbox_vault_cache_events_total", "result" => "miss", "source" => "vault").increment(1);
        match self.get_or_init_vault_client()
            .and_then(|c| c.read_kv_secret_checked(&clean, eff_kv, version, allow_v2_path, allow_v1_path))
            .map(|v| Arc::new(ZeroizingDoc::new(v)))
        {
            Ok(doc) => {
                let ts = Instant::now();
                if (!self.cache_ttl.is_zero() || !stale_grace.is_zero())
                    && self.cache_epoch.load(Ordering::Acquire) == start_epoch
                {
                    let mut w = rw_write(&self.kv_cache);
                    if self.cache_epoch.load(Ordering::Acquire) == start_epoch {
                        if w.len() >= MAX_VAULT_CACHE_ENTRIES && !w.contains_key(&key) {
                            let mut by_age: Vec<_> = w.iter().map(|(k, v)| (k.clone(), v.fetched_at)).collect();
                            by_age.sort_by_key(|(_, t)| *t);
                            for (ok, _) in by_age.into_iter().take((MAX_VAULT_CACHE_ENTRIES / 4).max(1)) { w.remove(&ok); }
                        }
                        w.insert(key, CachedKvDoc { doc: Arc::clone(&doc), fetched_at: ts });
                    }
                }
                *lock_unpoisoned(&slot.0) = Some(Ok(Arc::clone(&doc)));
                guard.done = true; slot.1.notify_all();
                Ok((doc, ts))
            }
            Err(err) => {
                *lock_unpoisoned(&slot.0) = Some(Err(err.message.clone()));
                guard.done = true; slot.1.notify_all();
                stale_candidate.inspect(|_| { metrics::counter!("rsandbox_vault_cache_events_total", "result" => "stale_fallback", "source" => "vault").increment(1); }).ok_or(err)
            }
        }
    }

    #[inline] fn eff_kv(&self, kv: VaultKvVersion) -> VaultKvVersion {
        match kv { VaultKvVersion::Auto => self.vault_cfg.as_ref().map_or(VaultKvVersion::Auto, |c| c.default_kv_version), x => x }
    }
    fn decode_utf8_if_b64(val: Arc<Zeroizing<String>>, enc: SecretEncoding, label: &str) -> Result<Arc<Zeroizing<String>>> {
        if enc != SecretEncoding::Base64 { return Ok(val); }
        let mut bytes = decode_secret_bytes(&val, SecretEncoding::Base64, label)?;
        let s = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| { let mut b = e.into_bytes(); b.zeroize(); SandboxError::invalid_arg(format!("base64 '{label}' not UTF-8")) })?;
        Ok(Arc::new(Zeroizing::new(s)))
    }
    fn resolve_vref_str_arc(&self, vref: &VaultSecretRef, grace: Duration) -> Result<(Arc<Zeroizing<String>>, Instant)> {
        let (doc, ts) = self.fetch_vault_doc_with_grace(&vref.raw_path, vref.kv_version, vref.version, grace)?;
        let raw = doc.get_field_arc(&vref.field, &format!("vault://{}", vref.raw_path))?;
        Ok((Self::decode_utf8_if_b64(raw, vref.encoding, &vref.canonical_uri())?, ts))
    }

    /// Zero-clone fast-path resolver returning `Arc<Zeroizing<String>>` (~20 ns on cached `vault://` hits).
    pub fn resolve_str_arc(&self, raw: &str) -> Result<Arc<Zeroizing<String>>> {
        if !self.cache_ttl.is_zero() && is_vault_ref_str(raw)
            && let Some((val, exp)) = rw_read(&self.uri_cache).get(raw) && Instant::now() < *exp
        { return Ok(Arc::clone(val)); }
        match SecretRef::parse(raw)? {
            SecretRef::Literal(s) => Ok(Arc::new(s)),
            SecretRef::Vault(vref) => {
                let start_epoch = self.cache_epoch.load(Ordering::Acquire);
                let (out, ts) = self.resolve_vref_str_arc(&vref, Duration::ZERO)?;
                if !self.cache_ttl.is_zero() && self.cache_epoch.load(Ordering::Acquire) == start_epoch {
                    let mut w = rw_write(&self.uri_cache);
                    if self.cache_epoch.load(Ordering::Acquire) == start_epoch {
                        if w.len() >= MAX_URI_FAST_CACHE_ENTRIES && !w.contains_key(raw) {
                            w.retain(|_, (_, exp)| ts < *exp);
                            if w.len() >= MAX_URI_FAST_CACHE_ENTRIES { w.clear(); }
                        }
                        w.insert(raw.to_string(), (Arc::clone(&out), ts + self.cache_ttl));
                    }
                }
                Ok(out)
            }
            SecretRef::File(fref) => Self::decode_utf8_if_b64(self.file_store.resolve_arc(&fref)?, fref.encoding, &fref.path.display().to_string()),
        }
    }

    pub fn resolve_str(&self, raw: &str) -> Result<Zeroizing<String>> { Ok((*self.resolve_str_arc(raw)?).clone()) }
    pub fn resolve_vault_ref(&self, vref: &VaultSecretRef) -> Result<Zeroizing<String>> { self.resolve_vault_ref_with_grace(vref, Duration::ZERO) }
    pub fn resolve_vault_ref_with_grace(&self, vref: &VaultSecretRef, grace: Duration) -> Result<Zeroizing<String>> { Ok((*self.resolve_vref_str_arc(vref, grace)?.0).clone()) }
    pub fn resolve_vault_ref_bytes_with_grace(&self, vref: &VaultSecretRef, grace: Duration) -> Result<Zeroizing<Vec<u8>>> {
        let (doc, _) = self.fetch_vault_doc_with_grace(&vref.raw_path, vref.kv_version, vref.version, grace)?;
        vref.decode_value_bytes(&doc.get_field_arc(&vref.field, &format!("vault://{}", vref.raw_path))?)
    }
    pub fn resolve_bytes(&self, raw: &str) -> Result<Zeroizing<Vec<u8>>> { self.resolve_bytes_with_grace(raw, Duration::ZERO) }
    pub fn resolve_bytes_with_grace(&self, raw: &str, grace: Duration) -> Result<Zeroizing<Vec<u8>>> {
        match SecretRef::parse(raw)? {
            SecretRef::Literal(s) => Ok(Zeroizing::new(s.trim_end_matches(['\r', '\n']).as_bytes().to_vec())),
            SecretRef::Vault(vref) => self.resolve_vault_ref_bytes_with_grace(&vref, grace),
            SecretRef::File(fref) => self.file_store.resolve_bytes(&fref),
        }
    }

    fn validate_vref_with(
        &self,
        uri: &str,
        scope: &str,
        check_v2: impl FnOnce(&VaultSecretRef) -> bool,
        check_v1: impl FnOnce(&VaultSecretRef) -> bool,
    ) -> Result<VaultSecretRef> {
        if is_file_ref_str(uri) { return Err(SandboxError::cmd_denied(format!("file:// secret references are forbidden in {scope}"))); }
        let mut vref = VaultSecretRef::parse(uri)?;
        let eff_kv = self.eff_kv(vref.kv_version);
        match eff_kv {
            VaultKvVersion::V1 => {
                if !check_v1(&vref) {
                    return Err(SandboxError::cmd_denied(format!("Vault reference '{}' denied for {scope}", vref.canonical_uri())));
                }
            }
            VaultKvVersion::V2 => {
                if !check_v2(&vref) {
                    return Err(SandboxError::cmd_denied(format!("Vault reference '{}' denied for {scope}", vref.canonical_uri())));
                }
            }
            VaultKvVersion::Auto => {
                let (ok_v2, ok_v1) = (check_v2(&vref), check_v1(&vref));
                if !ok_v2 && !ok_v1 {
                    return Err(SandboxError::cmd_denied(format!("Vault reference '{}' denied for {scope}", vref.canonical_uri())));
                }
                // Narrow `Auto` whenever only one KV version's path matches the allowlist so
                // `/data/` stripping can NEVER silently fall back to KV v1 on an unauthorized path.
                if ok_v2 && !ok_v1 {
                    vref.kv_version = VaultKvVersion::V2;
                } else if !ok_v2 && ok_v1 {
                    vref.kv_version = VaultKvVersion::V1;
                }
            }
        }
        Ok(vref)
    }
    pub fn validate_vault_ref_allowed(&self, uri: &str, allowed: &[String], scope: &str) -> Result<VaultSecretRef> {
        let em = self.explicit_kv_mount();
        self.validate_vref_with(
            uri,
            scope,
            |v| vault_ref_matches_allowed_prefixes(&v.raw_path, VaultKvVersion::V2, em, allowed),
            |v| vault_ref_matches_allowed_prefixes(&v.raw_path, VaultKvVersion::V1, em, allowed),
        )
    }
    pub fn validate_keychain_vault_ref(&self, uri: &str) -> Result<VaultSecretRef> {
        let em = self.explicit_kv_mount();
        self.validate_vref_with(
            uri,
            "sandbox keychain",
            |v| self.compiled_kc_allowlist.matches_v2(&v.raw_path, em),
            |v| self.compiled_kc_allowlist.matches_v1(&v.raw_path),
        )
    }
    pub fn resolve_vault_ref_checked(&self, uri: &str, allowed: &[String], scope: &str) -> Result<Zeroizing<String>> { self.resolve_vault_ref_checked_with_grace(uri, allowed, scope, Duration::ZERO) }
    pub fn resolve_vault_ref_checked_with_grace(&self, uri: &str, allowed: &[String], scope: &str, grace: Duration) -> Result<Zeroizing<String>> {
        let vref = self.validate_vault_ref_allowed(uri, allowed, scope)?;
        let em = self.explicit_kv_mount();
        let allow_v2 = |p: &str| vault_ref_matches_allowed_prefixes(p, VaultKvVersion::V2, em, allowed);
        let allow_v1 = |p: &str| vault_ref_matches_allowed_prefixes(p, VaultKvVersion::V1, em, allowed);
        let (doc, _) = self.fetch_vault_doc_with_policy(&vref.raw_path, vref.kv_version, vref.version, grace, Some(&allow_v2), Some(&allow_v1))?;
        let raw = doc.get_field_arc(&vref.field, &format!("vault://{}", vref.raw_path))?;
        Ok((*Self::decode_utf8_if_b64(raw, vref.encoding, &vref.canonical_uri())?).clone())
    }
    pub fn resolve_vault_ref_bytes_checked_with_grace(&self, uri: &str, allowed: &[String], scope: &str, grace: Duration) -> Result<Zeroizing<Vec<u8>>> {
        let vref = self.validate_vault_ref_allowed(uri, allowed, scope)?;
        let em = self.explicit_kv_mount();
        let allow_v2 = |p: &str| vault_ref_matches_allowed_prefixes(p, VaultKvVersion::V2, em, allowed);
        let allow_v1 = |p: &str| vault_ref_matches_allowed_prefixes(p, VaultKvVersion::V1, em, allowed);
        let (doc, _) = self.fetch_vault_doc_with_policy(&vref.raw_path, vref.kv_version, vref.version, grace, Some(&allow_v2), Some(&allow_v1))?;
        vref.decode_value_bytes(&doc.get_field_arc(&vref.field, &format!("vault://{}", vref.raw_path))?)
    }
    pub fn resolve_keychain_vault_ref(&self, uri: &str) -> Result<Zeroizing<String>> {
        let vref = self.validate_keychain_vault_ref(uri)?;
        let em = self.explicit_kv_mount();
        let allow_v2 = |p: &str| self.compiled_kc_allowlist.matches_v2(p, em);
        let allow_v1 = |p: &str| self.compiled_kc_allowlist.matches_v1(p);
        let (doc, _) = self.fetch_vault_doc_with_policy(&vref.raw_path, vref.kv_version, vref.version, Duration::ZERO, Some(&allow_v2), Some(&allow_v1))?;
        let raw = doc.get_field_arc(&vref.field, &format!("vault://{}", vref.raw_path))?;
        Ok((*Self::decode_utf8_if_b64(raw, vref.encoding, &vref.canonical_uri())?).clone())
    }

    pub fn resolve_bundle_str(&self, key: &str) -> Result<Option<Zeroizing<String>>> { self.resolve_bundle_str_with_grace(key, Duration::ZERO) }
    pub fn resolve_bundle_str_with_grace(&self, key: &str, grace: Duration) -> Result<Option<Zeroizing<String>>> {
        if let Some(ref p) = self.secret_path && let Some(v) = self.fetch_vault_doc_with_grace(p, VaultKvVersion::Auto, None, grace)?.0.flat.get(key) {
            return Ok(Some((**v).clone()));
        }
        if let Some(ref f) = self.secret_file { return self.file_store.resolve_bundle_field(f, key); }
        Ok(None)
    }
    pub fn resolve_bundle_key_bytes_with_grace(&self, key: &str, grace: Duration) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(v) = self.resolve_bundle_str_with_grace(key, grace)? {
            let trimmed = v.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() { return Ok(Some(Zeroizing::new(trimmed.as_bytes().to_vec()))); }
        }
        let b64 = format!("{key}_b64");
        if let Some(v) = self.resolve_bundle_str_with_grace(&b64, grace)? && !v.trim().is_empty() {
            return Ok(Some(decode_secret_bytes(&v, SecretEncoding::Base64, &b64)?));
        }
        Ok(None)
    }
    pub fn resolve_optional(&self, explicit: Option<&str>, bundle_key: &str) -> Result<Option<Zeroizing<String>>> {
        match explicit.filter(|s| !s.trim().is_empty()) { Some(raw) => Ok(Some(self.resolve_str(raw)?)), None => self.resolve_bundle_str(bundle_key) }
    }
    pub fn resolve_otlp_header_value(&self, raw_val: &str) -> Result<Zeroizing<String>> {
        let t = raw_val.trim();
        let is_ref = |s: &str| is_vault_ref_str(s) || is_file_ref_str(s) || s.starts_with("literal:");
        if is_ref(t) { return self.resolve_str(t); }
        if let Some((pfx, rest)) = t.split_once(' ') && is_ref(rest.trim()) {
            return Ok(Zeroizing::new(format!("{pfx} {}", self.resolve_str(rest.trim())?.as_str())));
        }
        Ok(Zeroizing::new(t.to_string()))
    }
    pub fn resolve_otlp_headers_map(&self, headers: &mut BTreeMap<String, String>) -> Result<()> {
        for val in headers.values_mut() { *val = self.resolve_otlp_header_value(val)?.to_string(); }
        Ok(())
    }
}
