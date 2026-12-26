use crate::error::{OrchError, Result};
use base64::Engine;
use rsandbox::secret::{SecretResolver, VaultSecretRef, is_file_ref_str, is_vault_ref_str};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
const VAULT_KMS_B64_CACHE_TTL: Duration = Duration::from_secs(5);
const VAULT_KMS_B64_CACHE_MAX_ENTRIES: usize = 256;
pub const DEFAULT_VAULT_KMS_FIELD: &str = "key";
pub const DEFAULT_VAULT_KMS_STALE_GRACE_SECS: u64 = 300;

/// Pluggable Master KEK provider for `--encrypted` sandboxes managed by the orchestrator.
pub trait KeyProvider: Send + Sync {
    fn resolve_raw_key(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>>;

    fn resolve_key_b64(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<String>>> {
        Ok(self.resolve_raw_key(key_ref)?.map(|b| encode_b64_zeroizing(b.as_slice())))
    }

    /// Zero-blocking fast path returning an already-cached base64-encoded KEK from memory.
    /// Returns `None` when resolution may require blocking I/O (caller falls back to `spawn_blocking`).
    fn try_resolve_cached_b64(&self, _key_ref: Option<&str>) -> Option<Result<Option<Arc<Zeroizing<String>>>>> {
        None
    }

    /// Validates that `key_ref` is syntactically valid and permitted by controller KMS policy
    /// (called early during `upsert_profile`).
    fn validate_key_ref(&self, _key_ref: &str) -> Result<()> {
        Ok(())
    }
}

fn encode_b64_zeroizing(raw: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw))
}

#[derive(Default)]
pub struct LocalKeyProvider {
    default_key: Option<Zeroizing<Vec<u8>>>,
    default_key_b64: Option<Arc<Zeroizing<String>>>,
    named_keys: BTreeMap<String, Zeroizing<Vec<u8>>>,
    named_keys_b64: BTreeMap<String, Arc<Zeroizing<String>>>,
}

impl LocalKeyProvider {
    pub fn from_sources(key_file: Option<&Path>, env_key: Option<&str>) -> Result<Self> {
        let mut default_key = None;
        if let Some(p) = key_file {
            let meta = fs::metadata(p).map_err(|e| {
                OrchError::bad_request(format!("failed to stat --key-file '{}': {e}", p.display()))
            })?;
            if !meta.file_type().is_file() {
                return Err(OrchError::bad_request(format!("--key-file '{}' must be a regular file", p.display())));
            }
            if meta.len() > MAX_KEY_FILE_BYTES {
                return Err(OrchError::bad_request(format!(
                    "--key-file '{}' exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)", p.display()
                )));
            }
            let file = fs::File::open(p).map_err(|e| {
                OrchError::bad_request(format!("failed to read --key-file '{}': {e}", p.display()))
            })?;
            let mut raw = Zeroizing::new(Vec::new());
            file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut raw).map_err(|e| {
                OrchError::bad_request(format!("failed to read --key-file '{}': {e}", p.display()))
            })?;
            if raw.len() as u64 > MAX_KEY_FILE_BYTES {
                return Err(OrchError::bad_request(format!(
                    "--key-file '{}' exceeds maximum allowed size ({MAX_KEY_FILE_BYTES} bytes)", p.display()
                )));
            }
            while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') { raw.pop(); }
            if raw.is_empty() {
                return Err(OrchError::bad_request(format!("--key-file '{}' is empty", p.display())));
            }
            default_key = Some(raw);
        } else if let Some(s) = env_key {
            let t = s.trim_end_matches(['\r', '\n']);
            if !t.is_empty() { default_key = Some(Zeroizing::new(t.as_bytes().to_vec())); }
        }
        let default_key_b64 = default_key.as_ref().map(|b| Arc::new(encode_b64_zeroizing(b.as_slice())));
        Ok(Self { default_key, default_key_b64, named_keys: BTreeMap::new(), named_keys_b64: BTreeMap::new() })
    }

    pub fn with_named_key(mut self, name: impl Into<String>, key: Vec<u8>) -> Self {
        let name = name.into();
        let b64 = Arc::new(encode_b64_zeroizing(&key));
        self.named_keys.insert(name.clone(), Zeroizing::new(key));
        self.named_keys_b64.insert(name, b64);
        self
    }
}

impl KeyProvider for LocalKeyProvider {
    fn resolve_raw_key(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(kref) = key_ref {
            // Fail closed: explicit named key_ref must NEVER silently fall back to default_key.
            return self.named_keys.get(kref).cloned().map(Some).ok_or_else(|| {
                OrchError::forbidden(format!("encryption key reference '{kref}' is not configured in controller KMS"))
            });
        }
        Ok(self.default_key.clone())
    }

    fn try_resolve_cached_b64(&self, key_ref: Option<&str>) -> Option<Result<Option<Arc<Zeroizing<String>>>>> {
        if let Some(kref) = key_ref {
            return Some(self.named_keys_b64.get(kref).cloned().map(Some).ok_or_else(|| {
                OrchError::forbidden(format!("encryption key reference '{kref}' is not configured in controller KMS"))
            }));
        }
        Some(Ok(self.default_key_b64.clone()))
    }
}

#[derive(Debug, Clone)]
pub struct VaultKmsConfig {
    pub default_key_ref: Option<String>,
    pub kms_prefix: Option<String>,
    pub kms_field: String,
    pub kms_allowed_prefixes: Vec<String>,
    pub stale_grace: Duration,
}

impl Default for VaultKmsConfig {
    fn default() -> Self {
        Self { default_key_ref: None, kms_prefix: None, kms_field: DEFAULT_VAULT_KMS_FIELD.into(), kms_allowed_prefixes: Vec::new(), stale_grace: Duration::from_secs(DEFAULT_VAULT_KMS_STALE_GRACE_SECS) }
    }
}

type CachedB64Key = Option<Arc<Zeroizing<String>>>;
type VaultKmsB64Cache = HashMap<Option<String>, (Instant, CachedB64Key)>;

pub struct VaultKeyProvider {
    resolver: Arc<SecretResolver>,
    cfg: VaultKmsConfig,
    allowed_prefixes: Vec<String>,
    b64_cache: RwLock<VaultKmsB64Cache>,
}

impl VaultKeyProvider {
    pub fn new(resolver: Arc<SecretResolver>, mut cfg: VaultKmsConfig) -> Result<Self> {
        cfg.kms_prefix = cfg.kms_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty())
            .map(rsandbox::secret::validate_vault_secret_path).transpose().map_err(OrchError::from)?;
        cfg.kms_field = cfg.kms_field.trim().to_string();
        if cfg.kms_field.is_empty() { cfg.kms_field = DEFAULT_VAULT_KMS_FIELD.into(); }
        cfg.kms_allowed_prefixes = cfg.kms_allowed_prefixes.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        let mut allowed_prefixes = cfg.kms_allowed_prefixes.clone();
        if let Some(ref p) = cfg.kms_prefix { allowed_prefixes.push(p.clone()); }
        Ok(Self { resolver, cfg, allowed_prefixes, b64_cache: RwLock::new(HashMap::new()) })
    }

    fn resolve_target_vref(&self, raw_kref: &str) -> Result<VaultSecretRef> {
        let kref = raw_kref.trim();
        if kref.is_empty() { return Err(OrchError::bad_request("key_ref cannot be empty")); }
        if is_file_ref_str(kref) { return Err(OrchError::forbidden("file:// references are forbidden in SandboxProfile.key_ref")); }
        if is_vault_ref_str(kref) {
            return self.resolver.validate_vault_ref_allowed(kref, &self.allowed_prefixes, "controller KMS key_ref").map_err(OrchError::from);
        }
        let Some(ref prefix) = self.cfg.kms_prefix else {
            return Err(OrchError::forbidden(format!("encryption key reference '{kref}' is not configured in controller KMS")));
        };
        if kref.len() > 64 || !kref.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_')) {
            return Err(OrchError::bad_request(format!("invalid logical KMS key_ref '{kref}'")));
        }
        VaultSecretRef::parse(&format!("vault://{prefix}/{kref}#{}", self.cfg.kms_field)).map_err(OrchError::from)
    }
}

impl KeyProvider for VaultKeyProvider {
    fn validate_key_ref(&self, key_ref: &str) -> Result<()> { self.resolve_target_vref(key_ref).map(|_| ()) }

    fn resolve_raw_key(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(kref) = key_ref {
            let vref = self.resolve_target_vref(kref)?;
            let raw = self.resolver.resolve_vault_ref_bytes_with_grace(&vref, self.cfg.stale_grace).map_err(OrchError::from)?;
            if raw.is_empty() { return Err(OrchError::forbidden(format!("KMS key_ref '{kref}' resolved to empty key"))); }
            return Ok(Some(raw));
        }
        if let Some(ref def) = self.cfg.default_key_ref {
            let raw = self.resolver.resolve_bytes_with_grace(def, self.cfg.stale_grace).map_err(OrchError::from)?;
            if raw.is_empty() { return Err(OrchError::bad_request("default master key resolved to empty key")); }
            return Ok(Some(raw));
        }
        self.resolver.resolve_bundle_key_bytes_with_grace("master_key", self.cfg.stale_grace).map_err(OrchError::from)
    }

    fn resolve_key_b64(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<String>>> {
        let resolved = self.resolve_raw_key(key_ref)?.map(|b| Arc::new(encode_b64_zeroizing(b.as_slice())));
        if let Ok(mut cache) = self.b64_cache.write() {
            let now = Instant::now();
            if cache.len() >= VAULT_KMS_B64_CACHE_MAX_ENTRIES {
                cache.retain(|_, (ts, _)| now.saturating_duration_since(*ts) < VAULT_KMS_B64_CACHE_TTL);
                if cache.len() >= VAULT_KMS_B64_CACHE_MAX_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(key_ref.map(str::to_string), (now, resolved.clone()));
        }
        Ok(resolved.map(|arc| (*arc).clone()))
    }

    fn try_resolve_cached_b64(&self, key_ref: Option<&str>) -> Option<Result<Option<Arc<Zeroizing<String>>>>> {
        if key_ref.is_none() && self.cfg.default_key_ref.is_none() && !self.resolver.has_bundle_source() {
            return Some(Ok(None));
        }
        let cache = self.b64_cache.read().ok()?;
        let lookup_key = key_ref.map(str::to_string);
        let (ts, val) = cache.get(&lookup_key)?;
        if ts.elapsed() < VAULT_KMS_B64_CACHE_TTL {
            return Some(Ok(val.clone()));
        }
        None
    }
}

pub struct CompositeKeyProvider { local: LocalKeyProvider, vault: Option<VaultKeyProvider> }
impl CompositeKeyProvider { pub fn new(local: LocalKeyProvider, vault: Option<VaultKeyProvider>) -> Self { Self { local, vault } } }

impl KeyProvider for CompositeKeyProvider {
    fn validate_key_ref(&self, key_ref: &str) -> Result<()> {
        if self.local.named_keys.contains_key(key_ref) { return Ok(()); }
        self.vault.as_ref().map_or_else(|| Err(OrchError::forbidden(format!("encryption key reference '{key_ref}' is not configured in controller KMS"))), |v| v.validate_key_ref(key_ref))
    }

    fn resolve_raw_key(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(kref) = key_ref {
            if let Some(k) = self.local.named_keys.get(kref) { return Ok(Some(k.clone())); }
            return self.vault.as_ref().map_or_else(|| Err(OrchError::forbidden(format!("encryption key reference '{kref}' is not configured in controller KMS"))), |v| v.resolve_raw_key(Some(kref)));
        }
        if let Some(d) = self.local.resolve_raw_key(None)? { return Ok(Some(d)); }
        self.vault.as_ref().map_or(Ok(None), |v| v.resolve_raw_key(None))
    }

    fn resolve_key_b64(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<String>>> {
        if let Some(kref) = key_ref {
            if let Some(k) = self.local.named_keys_b64.get(kref) { return Ok(Some((**k).clone())); }
            return self.vault.as_ref().map_or_else(|| Err(OrchError::forbidden(format!("encryption key reference '{kref}' is not configured in controller KMS"))), |v| v.resolve_key_b64(Some(kref)));
        }
        if let Some(d) = self.local.default_key_b64.as_ref() { return Ok(Some((**d).clone())); }
        self.vault.as_ref().map_or(Ok(None), |v| v.resolve_key_b64(None))
    }

    fn try_resolve_cached_b64(&self, key_ref: Option<&str>) -> Option<Result<Option<Arc<Zeroizing<String>>>>> {
        if let Some(kref) = key_ref {
            if let Some(k) = self.local.named_keys_b64.get(kref) { return Some(Ok(Some(Arc::clone(k)))); }
            return match self.vault.as_ref() {
                Some(v) => v.try_resolve_cached_b64(Some(kref)),
                None => Some(Err(OrchError::forbidden(format!("encryption key reference '{kref}' is not configured in controller KMS")))),
            };
        }
        if let Some(d) = self.local.default_key_b64.as_ref() { return Some(Ok(Some(Arc::clone(d)))); }
        match self.vault.as_ref() {
            Some(v) => v.try_resolve_cached_b64(None),
            None => Some(Ok(None)),
        }
    }
}

pub fn resolve_external_keychain_kek_b64(explicit_ref: Option<&str>, resolver: &SecretResolver, stale_grace: Duration) -> Result<Option<Zeroizing<String>>> {
    let raw = if let Some(r) = explicit_ref.map(str::trim).filter(|s| !s.is_empty()) {
        let b = resolver.resolve_bytes_with_grace(r, stale_grace).map_err(OrchError::from)?;
        if b.is_empty() { return Err(OrchError::bad_request("--vault-default-keychain-key-ref resolved to empty key")); }
        Some(b)
    } else {
        resolver.resolve_bundle_key_bytes_with_grace("default_keychain_kek", stale_grace).map_err(OrchError::from)?
    };
    Ok(raw.map(|b| encode_b64_zeroizing(b.as_slice())))
}

fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = fs::File::open(dir) { let _ = d.sync_all(); }
    #[cfg(not(unix))]
    let _ = dir;
}

fn read_key_b64_min_len(key_path: &Path, min_len: usize) -> Result<Option<Zeroizing<String>>> {
    if !key_path.is_file() { return Ok(None); }
    let mut raw = Zeroizing::new(fs::read(key_path).map_err(|e| {
        OrchError::internal(format!("failed to read fallback keychain master key '{}': {e}", key_path.display()))
    })?);
    while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') { raw.pop(); }
    Ok((raw.len() >= min_len).then(|| encode_b64_zeroizing(raw.as_slice())))
}

pub fn read_keychain_kek_b64_if_exists(key_path: &Path) -> Result<Option<Zeroizing<String>>> {
    read_key_b64_min_len(key_path, 1)
}

fn persist_tmp_kek(tmp: tempfile::NamedTempFile, key_path: &Path, parent: &Path, hex_key: &str) -> Result<Zeroizing<String>> {
    tmp.persist(key_path).map_err(|pe| OrchError::from(pe.error))?;
    sync_parent_dir(parent);
    Ok(encode_b64_zeroizing(hex_key.as_bytes()))
}

/// Loads or atomically initializes a `0600` cluster-wide fallback KEK (base64-encoded).
pub fn load_or_init_keychain_kek_b64(key_path: &Path) -> Result<Zeroizing<String>> {
    if let Some(existing) = read_keychain_kek_b64_if_exists(key_path)? { return Ok(existing); }
    let parent = key_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let hex_key = Zeroizing::new(
        rsandbox::crypto::random_token_hex(32)
            .map_err(|e| OrchError::internal(format!("failed generating keychain master key: {e}")))?,
    );
    let mut tmp = tempfile::Builder::new().prefix(".keychain_kek_").tempfile_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    tmp.as_file_mut().write_all(hex_key.as_bytes())?;
    tmp.as_file().sync_all()?;

    match fs::hard_link(tmp.path(), key_path) {
        Ok(()) => {
            sync_parent_dir(parent);
            Ok(encode_b64_zeroizing(hex_key.as_bytes()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Some(w) = read_keychain_kek_b64_if_exists(key_path)? { return Ok(w); }
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(&parent.join(".keychain_master.lock"))?;
            if let Some(w) = read_keychain_kek_b64_if_exists(key_path)? { return Ok(w); }
            persist_tmp_kek(tmp, key_path, parent, &hex_key)
        }
        Err(e) if is_hardlink_unsupported(&e) => {
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(&parent.join(".keychain_master.lock"))?;
            if let Some(w) = read_keychain_kek_b64_if_exists(key_path)? { return Ok(w); }
            // Atomically publish the already-fsynced `0600` temp file via rename(2) under the lock
            // so concurrent readers never observe an empty or half-written KEK file on crash.
            persist_tmp_kek(tmp, key_path, parent, &hex_key)
        }
        Err(e) => Err(e.into()),
    }
}

fn is_hardlink_unsupported(err: &std::io::Error) -> bool {
    if matches!(err.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        return matches!(code, libc::EXDEV | libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS);
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::OrchErrorCode;
    use tempfile::TempDir;

    #[test]
    fn unknown_key_ref_fails_closed_and_empty_key_file_rejected() {
        let provider = LocalKeyProvider::from_sources(None, Some("default-cluster-kek"))
            .unwrap()
            .with_named_key("tenant-a", b"tenant-a-secret-key".to_vec());

        assert_eq!(provider.resolve_raw_key(None).unwrap().unwrap().as_slice(), b"default-cluster-kek");
        assert_eq!(provider.resolve_raw_key(Some("tenant-a")).unwrap().unwrap().as_slice(), b"tenant-a-secret-key");
        assert_eq!(provider.resolve_raw_key(Some("tenant-missing")).unwrap_err().code, OrchErrorCode::Forbidden);

        let tmp = TempDir::new().unwrap();
        let empty_key = tmp.path().join("empty.key");
        fs::write(&empty_key, "\n\r\n").unwrap();
        let err_empty = LocalKeyProvider::from_sources(Some(&empty_key), None).err().expect("empty key file must fail");
        assert_eq!(err_empty.code, OrchErrorCode::BadRequest);
    }
}
