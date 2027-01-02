use crate::config::EncryptionConfig;
use crate::error::{Result, SandboxError};
use base64::Engine;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use zeroize::{Zeroize, Zeroizing};

pub const ENCRYPTION_ALGORITHM_V1: &str = "aes-256-gcm-v1";
pub const CIPHER_MAGIC: &[u8; 8] = b"RSBXENC1";
pub const KEYCHAIN_MAGIC: &[u8; 6] = b"RSBKC1";
pub const KEYCHAIN_VAULT_MAGIC: &[u8; 6] = b"RSBKV1";
pub const CHUNK_SIZE: usize = 64 * 1024;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const CHUNK_HDR_LEN: usize = 5;
const MAX_KEY_FD_BYTES: u64 = 64 * 1024;

/// Exact framed `RSBXENC1` ciphertext byte length for a plaintext of `plain_bytes`.
pub const fn encrypted_framed_size(plain_bytes: u64) -> u64 {
    let chunks = if plain_bytes == 0 { 1 } else { plain_bytes.div_ceil(CHUNK_SIZE as u64) };
    ((CIPHER_MAGIC.len() + NONCE_LEN) as u64)
        .saturating_add(chunks.saturating_mul((CHUNK_HDR_LEN + TAG_LEN) as u64))
        .saturating_add(plain_bytes)
}

/// Constant-time byte slice equality for Bearer tokens and MAC tags (hides length and content).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    static CT_EQ_KEY: OnceLock<ring::hmac::Key> = OnceLock::new();
    let key = CT_EQ_KEY.get_or_init(|| {
        let mut seed = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut seed);
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &seed)
    });
    ring::hmac::verify(key, b, ring::hmac::sign(key, a).as_ref()).is_ok()
}

fn fill_random(buf: &mut [u8], ctx: &str) -> Result<()> {
    SystemRandom::new().fill(buf).map_err(|_| SandboxError::crypto_auth(ctx))
}

fn read_retry<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

pub struct HashingReader<R> { inner: R, hasher: Sha256, bytes: u64 }
impl<R: Read> HashingReader<R> {
    pub fn new(inner: R) -> Self { Self { inner, hasher: Sha256::new(), bytes: 0 } }
    pub fn finalize_hex(self) -> (u64, String) { (self.bytes, hex::encode(self.hasher.finalize())) }
}
impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = read_retry(&mut self.inner, buf)?;
        if n > 0 { self.hasher.update(&buf[..n]); self.bytes += n as u64; }
        Ok(n)
    }
}

pub struct HashingWriter<W> { inner: W, hasher: Sha256, bytes: u64 }
impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self { Self { inner, hasher: Sha256::new(), bytes: 0 } }
    pub fn into_inner_and_hex(self) -> (W, u64, String) { (self.inner, self.bytes, hex::encode(self.hasher.finalize())) }
}
impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 { self.hasher.update(&buf[..n]); self.bytes += n as u64; }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}

pub fn random_token_hex(byte_len: usize) -> Result<String> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    fill_random(&mut buf, "CSPRNG failed to generate random token")?;
    Ok(hex::encode(buf.as_slice()))
}

struct HkdfLen(usize);
impl hkdf::KeyType for HkdfLen { fn len(&self) -> usize { self.0 } }

fn hkdf_fill(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8], ctx: &str) -> Result<()> {
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(ikm)
        .expand(&[info], HkdfLen(out.len())).map_err(|_| SandboxError::crypto_auth(format!("{ctx} expand failed")))?
        .fill(out).map_err(|_| SandboxError::crypto_auth(format!("{ctx} fill failed")))
}

fn aead_seal_blob(aead: &LessSafeKey, prefix: &[u8], aad: &[u8], plaintext: &[u8], err_msg: impl Into<String>) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce, "CSPRNG nonce generation failed")?;
    let mut buf = Zeroizing::new(plaintext.to_vec());
    aead.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut *buf)
        .map_err(|_| SandboxError::crypto_auth(err_msg))?;
    let mut out = Vec::with_capacity(prefix.len() + NONCE_LEN + buf.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    Ok(out)
}

fn aead_open_blob(aead: &LessSafeKey, nonce_and_ct: &[u8], aad: &[u8], err_fn: impl FnOnce() -> String) -> Result<Zeroizing<Vec<u8>>> {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_and_ct[..NONCE_LEN]);
    let mut buf = Zeroizing::new(nonce_and_ct[NONCE_LEN..].to_vec());
    let plain_len = aead.open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf)
        .map_err(|_| SandboxError::crypto_auth(err_fn()))?.len();
    buf.truncate(plain_len);
    Ok(buf)
}

#[derive(Clone)]
pub struct Secret32([u8; 32]);

impl Secret32 {
    fn random(ctx: &str) -> Result<Self> { let mut s = Self([0u8; 32]); fill_random(&mut s.0, ctx)?; Ok(s) }
    fn derive_hkdf(salt: &[u8], ikm: &[u8], info: &[u8], ctx: &str) -> Result<Self> {
        let mut out = Self([0u8; 32]);
        hkdf_fill(salt, ikm, info, &mut out.0, ctx)?;
        Ok(out)
    }
    fn aead_key(&self, ctx: &str) -> Result<LessSafeKey> {
        Ok(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &self.0).map_err(|_| SandboxError::crypto_auth(ctx))?))
    }
    pub fn as_bytes(&self) -> &[u8; 32] { &self.0 }
    pub fn zeroize_now(&mut self) { self.0.zeroize(); }
}

impl Drop for Secret32 { fn drop(&mut self) { self.0.zeroize(); } }
impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Secret32([REDACTED])") }
}

fn read_bounded_key_material<R: Read>(reader: R, label: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(Vec::new());
    reader.take(MAX_KEY_FD_BYTES + 1).read_to_end(&mut raw).map_err(|e| SandboxError::crypto_key(format!("failed to read {label}: {e}")))?;
    if raw.len() as u64 > MAX_KEY_FD_BYTES {
        return Err(SandboxError::invalid_arg(format!("{label} exceeds maximum allowed size ({MAX_KEY_FD_BYTES} bytes)")));
    }
    while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') { raw.pop(); }
    Ok(raw)
}

#[derive(Clone, Debug)]
pub struct Kek { key: Secret32, fingerprint: String }

impl Kek {
    pub fn from_raw_material(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() { return Err(SandboxError::crypto_key("master key material cannot be empty")); }
        let key = Secret32::derive_hkdf(b"rsandbox-kek-v1", raw, b"envelope-aes-256-gcm", "HKDF")?;
        let mut fp = [0u8; 4];
        hkdf_fill(b"rsandbox-kek-fp-v1", key.as_bytes(), b"fingerprint", &mut fp, "HKDF fp")?;
        Ok(Self { key, fingerprint: hex::encode(fp) })
    }

    pub fn load_from_sources(key_file: Option<&Path>, env_key: Option<&str>) -> Result<Option<Self>> {
        Self::load_from_all_sources(None, key_file, env_key)
    }

    pub fn load_from_all_sources(key_fd: Option<i32>, key_file: Option<&Path>, env_key: Option<&str>) -> Result<Option<Self>> {
        if let Some(fd) = key_fd { return Self::load_from_fd(fd).map(Some); }
        if let Some(path) = key_file {
            let label = format!("--key-file '{}'", path.display());
            let file = fs::File::open(path).map_err(|e| SandboxError::crypto_key(format!("failed to read {label}: {e}")))?;
            let meta = file.metadata().map_err(|e| SandboxError::crypto_key(format!("failed to stat {label}: {e}")))?;
            if !meta.file_type().is_file() { return Err(SandboxError::invalid_arg(format!("{label} must be a regular file"))); }
            return Self::from_raw_material(&read_bounded_key_material(file, &label)?).map(Some);
        }
        if let Some(trimmed) = env_key.map(|s| s.trim_end_matches(['\r', '\n'])).filter(|s| !s.is_empty()) {
            return Self::from_raw_material(trimmed.as_bytes()).map(Some);
        }
        Ok(None)
    }

    pub fn load_from_all_sources_with_resolver(
        key_fd: Option<i32>,
        key_file: Option<&Path>,
        key_ref: Option<&str>,
        env_key: Option<&str>,
        resolver: &crate::secret::SecretResolver,
    ) -> Result<Option<Self>> {
        if key_fd.is_some() || key_file.is_some() {
            return Self::load_from_all_sources(key_fd, key_file, None);
        }
        if let Some(kref) = key_ref.map(str::trim).filter(|s| !s.is_empty()) {
            let raw = resolver.resolve_bytes(kref)?;
            return Self::from_raw_material(&raw).map(Some);
        }
        if let Some(raw_env) = env_key.filter(|s| !s.trim_end_matches(['\r', '\n']).is_empty()) {
            let raw = resolver.resolve_bytes(raw_env)?;
            return Self::from_raw_material(&raw).map(Some);
        }
        if let Some(bundle_raw) = resolver.resolve_bundle_key_bytes_with_grace("master_key", std::time::Duration::ZERO)? {
            return Self::from_raw_material(&bundle_raw).map(Some);
        }
        Ok(None)
    }

    pub fn load_from_fd(fd: i32) -> Result<Self> {
        use std::os::fd::FromRawFd;
        if fd <= 2 { return Err(SandboxError::invalid_arg("--key-fd must be > 2 (cannot reuse stdin/stdout/stderr)")); }
        #[cfg(unix)]
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err(SandboxError::invalid_arg(format!("invalid --key-fd {fd}: must be an open file descriptor > 2")));
        }
        let file = unsafe { fs::File::from_raw_fd(fd) };
        Self::from_raw_material(&read_bounded_key_material(file, &format!("master key from --key-fd {fd}"))?)
    }

    pub fn fingerprint(&self) -> &str { &self.fingerprint }

    pub fn load_or_init_default(fallback_path: &Path) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let load_existing = || Self::load_from_sources(Some(fallback_path), None)?
            .ok_or_else(|| SandboxError::crypto_key(format!("keychain fallback key file '{}' is empty", fallback_path.display())));
        if fallback_path.is_file() { return load_existing(); }
        let parent = fallback_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut raw = Zeroizing::new([0u8; 32]);
        fill_random(&mut *raw, "CSPRNG failed generating keychain master key")?;
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(*raw));
        drop(raw);

        let mut tmp = tempfile::Builder::new().prefix(".keychain_kek_").tempfile_in(parent)
            .map_err(|e| SandboxError::io("create temp keychain master key file", e))?;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| SandboxError::io("chmod temp keychain master key file", e))?;
        tmp.as_file_mut().write_all(encoded.as_bytes()).map_err(|e| SandboxError::io("write temp keychain master key file", e))?;
        tmp.as_file().sync_all().map_err(|e| SandboxError::io("sync temp keychain master key file", e))?;

        match fs::hard_link(tmp.path(), fallback_path) {
            Ok(()) => {
                drop(tmp);
                if let Ok(dir_f) = fs::File::open(parent) { let _ = dir_f.sync_all(); }
                Self::from_raw_material(encoded.as_bytes())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => { drop(tmp); load_existing() }
            Err(e) => { drop(tmp); Err(SandboxError::io("publish keychain master key file", e)) }
        }
    }

    fn aead_key(&self) -> Result<LessSafeKey> { self.key.aead_key("invalid KEK length") }
}

/// Per-sandbox random 256-bit Data Encryption Key (DEK) with cached AES-256-GCM key schedule.
#[derive(Clone)]
pub struct Dek { key: Secret32, aead: Option<Arc<LessSafeKey>> }

impl std::fmt::Debug for Dek {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Dek").field("key", &self.key).finish() }
}
impl Drop for Dek { fn drop(&mut self) { self.zeroize_now(); } }

impl Dek {
    fn from_secret(key: Secret32) -> Result<Self> {
        let aead = Arc::new(key.aead_key("invalid DEK length")?);
        Ok(Self { key, aead: Some(aead) })
    }
    pub fn generate() -> Result<Self> { Self::from_secret(Secret32::random("CSPRNG failed to generate sandbox DEK")?) }
    pub fn zeroize_now(&mut self) { self.aead = None; self.key.zeroize_now(); }

    pub fn derive_volume_key(&self, volume_id: &str) -> Result<Self> {
        if volume_id.trim().is_empty() { return Err(SandboxError::invalid_arg("volume_id cannot be empty")); }
        Self::from_secret(Secret32::derive_hkdf(b"rsandbox-vol-dek-v1", self.key.as_bytes(), format!("vol:{volume_id}").as_bytes(), "HKDF volume key")?)
    }

    pub fn derive_keychain_cipher(&self, sandbox_id: &str) -> Result<KeychainCipher> {
        let key = Secret32::derive_hkdf(b"rsandbox-keychain-key-v1", self.key.as_bytes(), format!("keychain:{sandbox_id}").as_bytes(), "HKDF keychain key")?;
        let aead = key.aead_key("invalid keychain key length")?;
        Ok(KeychainCipher { key, aead: Some(aead) })
    }

    pub fn wrap(&self, kek: &Kek, sandbox_id: &str) -> Result<EncryptionConfig> {
        let blob = aead_seal_blob(&kek.aead_key()?, &[], format!("dek:{sandbox_id}").as_bytes(), self.key.as_bytes(), "failed to wrap DEK")?;
        Ok(EncryptionConfig {
            algorithm: ENCRYPTION_ALGORITHM_V1.into(),
            wrapped_dek_b64: base64::engine::general_purpose::STANDARD.encode(blob),
            key_fingerprint: kek.fingerprint().to_string(),
        })
    }

    pub fn unwrap(enc_cfg: &EncryptionConfig, kek: &Kek, sandbox_id: &str) -> Result<Self> {
        if enc_cfg.algorithm != ENCRYPTION_ALGORITHM_V1 {
            return Err(SandboxError::crypto_auth(format!("unsupported encryption algorithm '{}'", enc_cfg.algorithm)));
        }
        let blob = base64::engine::general_purpose::STANDARD.decode(&enc_cfg.wrapped_dek_b64)
            .map_err(|_| SandboxError::crypto_auth("corrupted base64 in wrapped_dek_b64"))?;
        if blob.len() != NONCE_LEN + 32 + TAG_LEN {
            return Err(SandboxError::crypto_auth("invalid wrapped DEK payload length"));
        }
        let plain = aead_open_blob(&kek.aead_key()?, &blob, format!("dek:{sandbox_id}").as_bytes(), || {
            let fp_hint = if kek.fingerprint() != enc_cfg.key_fingerprint {
                format!(" (key fingerprint mismatch: supplied {}, expected {})", kek.fingerprint(), enc_cfg.key_fingerprint)
            } else { String::new() };
            format!("failed to decrypt sandbox '{sandbox_id}' DEK: wrong master key or tampered config{fp_hint}")
        })?;
        if plain.len() != 32 { return Err(SandboxError::crypto_auth("unwrapped DEK length mismatch")); }
        let mut key = Secret32([0u8; 32]);
        key.0.copy_from_slice(&plain);
        Self::from_secret(key)
    }

    fn aead_key(&self) -> Result<Arc<LessSafeKey>> {
        self.aead.as_ref().cloned().ok_or_else(|| SandboxError::crypto_auth("DEK has been zeroized"))
    }
}

pub struct KeychainCipher { key: Secret32, aead: Option<LessSafeKey> }

impl Clone for KeychainCipher {
    fn clone(&self) -> Self {
        let key = self.key.clone();
        let aead = self.aead.as_ref().and_then(|_| key.aead_key("invalid keychain key length").ok());
        Self { key, aead }
    }
}
impl std::fmt::Debug for KeychainCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("KeychainCipher").field("key", &self.key).finish() }
}
impl Drop for KeychainCipher { fn drop(&mut self) { self.zeroize_now(); } }

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeychainValueSource {
    Literal,
    Vault,
}

#[derive(Clone, PartialEq, Eq)]
pub enum KeychainStoredValue {
    Literal(Zeroizing<String>),
    VaultRef(String),
}

impl std::fmt::Debug for KeychainStoredValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Literal(_) => f.write_str("KeychainStoredValue::Literal([REDACTED])"),
            Self::VaultRef(uri) => f.debug_tuple("KeychainStoredValue::VaultRef").field(uri).finish(),
        }
    }
}

pub fn detect_keychain_source(blob: &[u8]) -> Option<KeychainValueSource> {
    if blob.len() >= KEYCHAIN_MAGIC.len() {
        if &blob[..KEYCHAIN_MAGIC.len()] == KEYCHAIN_MAGIC {
            return Some(KeychainValueSource::Literal);
        }
        if &blob[..KEYCHAIN_VAULT_MAGIC.len()] == KEYCHAIN_VAULT_MAGIC {
            return Some(KeychainValueSource::Vault);
        }
    }
    None
}

impl KeychainCipher {
    pub fn zeroize_now(&mut self) { self.aead = None; self.key.zeroize_now(); }
    fn aead_key(&self) -> Result<&LessSafeKey> { self.aead.as_ref().ok_or_else(|| SandboxError::crypto_auth("keychain cipher has been zeroized")) }
    fn domain_aad(sandbox_id: &str, key_name: &str) -> Vec<u8> { format!("rsandbox-keychain-v1\0{sandbox_id}\0{key_name}").into_bytes() }
    fn vault_ref_domain_aad(sandbox_id: &str, key_name: &str) -> Vec<u8> {
        format!("rsandbox-keychain-v1\0{sandbox_id}\0{key_name}\0vault_ref").into_bytes()
    }

    pub fn encrypt_value(&self, sandbox_id: &str, key_name: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        aead_seal_blob(self.aead_key()?, KEYCHAIN_MAGIC, &Self::domain_aad(sandbox_id, key_name), plaintext, format!("failed to encrypt keychain entry '{key_name}'"))
    }

    pub fn encrypt_vault_ref(&self, sandbox_id: &str, key_name: &str, vault_uri: &str) -> Result<Vec<u8>> {
        aead_seal_blob(
            self.aead_key()?,
            KEYCHAIN_VAULT_MAGIC,
            &Self::vault_ref_domain_aad(sandbox_id, key_name),
            vault_uri.as_bytes(),
            format!("failed to encrypt keychain Vault reference '{key_name}'"),
        )
    }

    pub fn encrypt_stored(&self, sandbox_id: &str, key_name: &str, stored: &KeychainStoredValue) -> Result<Vec<u8>> {
        match stored {
            KeychainStoredValue::Literal(val) => self.encrypt_value(sandbox_id, key_name, val.as_bytes()),
            KeychainStoredValue::VaultRef(uri) => self.encrypt_vault_ref(sandbox_id, key_name, uri),
        }
    }

    pub fn decrypt_stored(&self, sandbox_id: &str, key_name: &str, blob: &[u8]) -> Result<KeychainStoredValue> {
        if blob.len() < KEYCHAIN_MAGIC.len() + NONCE_LEN + TAG_LEN {
            return Err(SandboxError::crypto_auth(format!("corrupted keychain ciphertext header for '{key_name}'")));
        }
        let (is_vault, aad) = if &blob[..KEYCHAIN_MAGIC.len()] == KEYCHAIN_MAGIC {
            (false, Self::domain_aad(sandbox_id, key_name))
        } else if &blob[..KEYCHAIN_VAULT_MAGIC.len()] == KEYCHAIN_VAULT_MAGIC {
            (true, Self::vault_ref_domain_aad(sandbox_id, key_name))
        } else {
            return Err(SandboxError::crypto_auth(format!("corrupted keychain ciphertext header for '{key_name}'")));
        };
        let plain = aead_open_blob(self.aead_key()?, &blob[KEYCHAIN_MAGIC.len()..], &aad, || {
            format!("keychain AEAD authentication failed for '{sandbox_id}/{key_name}' (wrong key or tampered ciphertext)")
        })?;
        let text = String::from_utf8(plain.to_vec()).map_err(|e| {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            SandboxError::crypto_auth(format!("keychain entry '{key_name}' decrypted to invalid UTF-8"))
        })?;
        Ok(if is_vault {
            KeychainStoredValue::VaultRef(text)
        } else {
            KeychainStoredValue::Literal(Zeroizing::new(text))
        })
    }

    pub fn decrypt_value(&self, sandbox_id: &str, key_name: &str, blob: &[u8]) -> Result<String> {
        match self.decrypt_stored(sandbox_id, key_name, blob)? {
            KeychainStoredValue::Literal(s) => Ok(s.to_string()),
            KeychainStoredValue::VaultRef(_) => Err(SandboxError::crypto_auth(format!(
                "keychain entry '{key_name}' is a Vault reference and cannot be decrypted as a literal value"
            ))),
        }
    }
}

pub fn sha256_reader<R: Read>(reader: R) -> Result<String> {
    let (mut hr, mut buf) = (HashingReader::new(reader), [0u8; 64 * 1024]);
    while read_retry(&mut hr, &mut buf)? > 0 {}
    Ok(hr.finalize_hex().1)
}
pub fn sha256_file(path: &Path) -> Result<String> { sha256_reader(fs::File::open(path)?) }

fn derive_chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_idx: u64) -> Nonce {
    let mut nonce = *base_nonce;
    for (i, b) in chunk_idx.to_le_bytes().into_iter().enumerate() { nonce[4 + i] ^= b; }
    Nonce::assume_unique_for_key(nonce)
}

fn with_single_chunk_aad<T>(domain_aad: &str, f: impl FnOnce(Aad<&[u8]>) -> T) -> T {
    const SUFFIX: &[u8] = b":0:1";
    let mut stack = [0u8; 256];
    let n = domain_aad.len();
    if n + SUFFIX.len() <= stack.len() {
        stack[..n].copy_from_slice(domain_aad.as_bytes());
        stack[n..n + SUFFIX.len()].copy_from_slice(SUFFIX);
        f(Aad::from(&stack[..n + SUFFIX.len()]))
    } else {
        f(Aad::from(format!("{domain_aad}:0:1").as_bytes()))
    }
}

pub fn encrypt_stream<R: Read, W: Write>(dek: &Dek, domain_aad: &str, reader: R, writer: W) -> Result<u64> {
    Ok(EncryptWriter::new(dek, domain_aad, writer)?.encrypt_from_reader(reader)?.0)
}

pub fn encrypt_stream_with_hashes<R: Read, W: Write>(dek: &Dek, domain_aad: &str, reader: R, writer: W) -> Result<(u64, String, String)> {
    let (mut hr, mut hw) = (HashingReader::new(reader), HashingWriter::new(writer));
    let plain_size = encrypt_stream(dek, domain_aad, &mut hr, &mut hw)?;
    Ok((plain_size, hr.finalize_hex().1, hw.into_inner_and_hex().2))
}

pub fn decrypt_stream<R: Read, W: Write>(dek: &Dek, domain_aad: &str, reader: R, writer: W) -> Result<u64> {
    decrypt_stream_buf(dek, domain_aad, BufReader::with_capacity(CHUNK_SIZE + 64, reader), writer)
}

fn decrypt_stream_buf<R: BufRead, W: Write>(dek: &Dek, domain_aad: &str, reader: R, mut writer: W) -> Result<u64> {
    let mut decoder = FrameDecoder::new(dek, domain_aad, reader)?;
    let mut total = 0u64;
    while let Some(plain) = decoder.next_chunk()? { writer.write_all(plain)?; total += plain.len() as u64; }
    Ok(total)
}

pub fn encrypt_bytes(dek: &Dek, domain_aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    if plaintext.len() <= CHUNK_SIZE {
        let mut base_nonce = [0u8; NONCE_LEN];
        fill_random(&mut base_nonce, "CSPRNG base nonce failed")?;
        let aead = dek.aead_key()?;
        let hdr_len = CIPHER_MAGIC.len() + NONCE_LEN + CHUNK_HDR_LEN;
        let mut out = Vec::with_capacity(hdr_len + plaintext.len() + TAG_LEN);
        out.extend_from_slice(CIPHER_MAGIC);
        out.extend_from_slice(&base_nonce);
        out.push(1u8);
        out.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        out.extend_from_slice(plaintext);
        let tag = with_single_chunk_aad(domain_aad, |aad| {
            aead.seal_in_place_separate_tag(Nonce::assume_unique_for_key(base_nonce), aad, &mut out[hdr_len..hdr_len + plaintext.len()])
        }).map_err(|_| SandboxError::crypto_auth("AEAD chunk seal failed"))?;
        out.extend_from_slice(tag.as_ref());
        return Ok(out);
    }
    let mut out = Vec::with_capacity(encrypted_framed_size(plaintext.len() as u64) as usize);
    encrypt_stream(dek, domain_aad, Cursor::new(plaintext), &mut out)?;
    Ok(out)
}

pub fn decrypt_bytes(dek: &Dek, domain_aad: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let hdr_len = CIPHER_MAGIC.len() + NONCE_LEN + CHUNK_HDR_LEN;
    if ciphertext.len() >= hdr_len + TAG_LEN && &ciphertext[..8] == CIPHER_MAGIC && ciphertext[20] == 1 {
        let plain_len = u32::from_le_bytes(ciphertext[21..25].try_into().unwrap()) as usize;
        if plain_len <= CHUNK_SIZE && ciphertext.len() == hdr_len + plain_len + TAG_LEN {
            let mut base_nonce = [0u8; NONCE_LEN];
            base_nonce.copy_from_slice(&ciphertext[8..20]);
            let aead = dek.aead_key()?;
            let mut out = ciphertext[hdr_len..].to_vec();
            return match with_single_chunk_aad(domain_aad, |aad| aead.open_in_place(Nonce::assume_unique_for_key(base_nonce), aad, &mut out)) {
                Ok(_) => { out.truncate(plain_len); Ok(out) }
                Err(_) => {
                    out.zeroize();
                    Err(SandboxError::crypto_auth(format!("AEAD authentication failed for '{domain_aad}' chunk 0 (tampered or swapped ciphertext)")))
                }
            };
        }
    }
    let mut out = Vec::with_capacity(ciphertext.len());
    decrypt_stream_buf(dek, domain_aad, Cursor::new(ciphertext), &mut out)?;
    Ok(out)
}

fn init_aad_buf(domain_aad: &str) -> (String, usize) {
    let mut aad = String::with_capacity(domain_aad.len() + 24);
    aad.push_str(domain_aad);
    aad.push(':');
    let n = aad.len();
    (aad, n)
}

struct FrameDecoder<R: BufRead> {
    reader: R,
    aead: Arc<LessSafeKey>,
    base_nonce: [u8; NONCE_LEN],
    aad_buf: String,
    aad_prefix_len: usize,
    chunk_idx: u64,
    plain_buf: Zeroizing<Vec<u8>>,
    plain_len: usize,
    done: bool,
}

impl<R: BufRead> FrameDecoder<R> {
    fn new(dek: &Dek, domain_aad: &str, mut reader: R) -> Result<Self> {
        let mut header = [0u8; 8 + NONCE_LEN];
        reader.read_exact(&mut header).map_err(|_| SandboxError::crypto_auth("encrypted object is truncated or missing RSBXENC1 header"))?;
        if &header[..8] != CIPHER_MAGIC { return Err(SandboxError::crypto_auth("invalid ciphertext header magic (expected RSBXENC1)")); }
        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&header[8..]);
        let (aad_buf, aad_prefix_len) = init_aad_buf(domain_aad);
        Ok(Self { reader, aead: dek.aead_key()?, base_nonce, aad_buf, aad_prefix_len, chunk_idx: 0, plain_buf: Zeroizing::new(Vec::new()), plain_len: 0, done: false })
    }

    fn next_chunk(&mut self) -> Result<Option<&[u8]>> {
        if self.done { return Ok(None); }
        let mut hdr = [0u8; CHUNK_HDR_LEN];
        self.reader.read_exact(&mut hdr).map_err(|_| SandboxError::crypto_auth("unexpected EOF before final authenticated chunk"))?;
        let is_final = match hdr[0] { 0 => false, 1 => true, _ => return Err(SandboxError::crypto_auth("corrupted RSBXENC1 chunk flag")) };
        let plain_len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if plain_len > CHUNK_SIZE { return Err(SandboxError::crypto_auth(format!("RSBXENC1 chunk length {plain_len} exceeds max {CHUNK_SIZE}"))); }
        self.plain_buf.resize(plain_len + TAG_LEN, 0);
        self.reader.read_exact(&mut self.plain_buf).map_err(|_| SandboxError::crypto_auth("truncated RSBXENC1 chunk body"))?;
        self.aad_buf.truncate(self.aad_prefix_len);
        let _ = write!(&mut self.aad_buf, "{}:{}", self.chunk_idx, u8::from(is_final));
        let plain = self.aead.open_in_place(derive_chunk_nonce(&self.base_nonce, self.chunk_idx), Aad::from(self.aad_buf.as_bytes()), &mut self.plain_buf)
            .map_err(|_| SandboxError::crypto_auth(format!(
                "AEAD authentication failed for '{}' chunk {} (tampered or swapped ciphertext)",
                &self.aad_buf[..self.aad_prefix_len.saturating_sub(1)], self.chunk_idx
            )))?;
        self.plain_len = plain.len();
        if is_final {
            if read_retry(&mut self.reader, &mut [0u8; 1])? != 0 {
                return Err(SandboxError::crypto_auth("unexpected trailing bytes after final RSBXENC1 chunk"));
            }
            self.done = true;
        } else {
            self.chunk_idx = self.chunk_idx.checked_add(1).ok_or_else(|| SandboxError::crypto_auth("chunk counter overflow"))?;
        }
        Ok(Some(&self.plain_buf[..self.plain_len]))
    }
}

pub struct DecryptReader<R: Read> { decoder: FrameDecoder<BufReader<R>>, plain_pos: usize }

impl<R: Read> DecryptReader<R> {
    pub fn new(dek: &Dek, domain_aad: &str, reader: R) -> Result<Self> {
        Ok(Self { decoder: FrameDecoder::new(dek, domain_aad, BufReader::with_capacity(CHUNK_SIZE + 64, reader))?, plain_pos: 0 })
    }
    pub fn finish_auth(mut self) -> Result<()> {
        while !self.decoder.done && self.decoder.next_chunk()?.is_some() {}
        Ok(())
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() { return Ok(0); }
        while self.plain_pos >= self.decoder.plain_len {
            match self.decoder.next_chunk() {
                Ok(Some(_)) => self.plain_pos = 0,
                Ok(None) => return Ok(0),
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
            }
        }
        let take = (self.decoder.plain_len - self.plain_pos).min(buf.len());
        buf[..take].copy_from_slice(&self.decoder.plain_buf[self.plain_pos..self.plain_pos + take]);
        self.plain_pos += take;
        Ok(take)
    }
}

pub struct EncryptWriter<W: Write> {
    writer: W,
    aead: Arc<LessSafeKey>,
    base_nonce: [u8; NONCE_LEN],
    aad_buf: String,
    aad_prefix_len: usize,
    chunk_idx: u64,
    frame_buf: Zeroizing<Vec<u8>>,
    filled: usize,
    finished: bool,
    failed: bool,
}

impl<W: Write> EncryptWriter<W> {
    pub fn new(dek: &Dek, domain_aad: &str, mut writer: W) -> Result<Self> {
        let mut base_nonce = [0u8; NONCE_LEN];
        fill_random(&mut base_nonce, "CSPRNG base nonce failed")?;
        let mut header = [0u8; 8 + NONCE_LEN];
        header[..8].copy_from_slice(CIPHER_MAGIC);
        header[8..].copy_from_slice(&base_nonce);
        writer.write_all(&header)?;
        let (aad_buf, aad_prefix_len) = init_aad_buf(domain_aad);
        Ok(Self {
            writer, aead: dek.aead_key()?, base_nonce, aad_buf, aad_prefix_len, chunk_idx: 0,
            frame_buf: Zeroizing::new(vec![0u8; CHUNK_HDR_LEN + CHUNK_SIZE + TAG_LEN.max(1)]),
            filled: 0, finished: false, failed: false,
        })
    }

    fn flush_chunk(&mut self, plain_len: usize, is_final: bool) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("EncryptWriter is poisoned after a previous write error"));
        }
        // Mark failed BEFORE mutating `frame_buf` in-place or sealing with `chunk_idx` so any
        // retry or drop-time `try_finish()` can NEVER reuse the AES-256-GCM nonce or corrupt `carry`.
        self.failed = true;
        let carry = (!is_final && self.filled > plain_len).then(|| self.frame_buf[CHUNK_HDR_LEN + plain_len]);
        self.aad_buf.truncate(self.aad_prefix_len);
        let _ = write!(&mut self.aad_buf, "{}:{}", self.chunk_idx, u8::from(is_final));
        let tag = self.aead.seal_in_place_separate_tag(
            derive_chunk_nonce(&self.base_nonce, self.chunk_idx),
            Aad::from(self.aad_buf.as_bytes()),
            &mut self.frame_buf[CHUNK_HDR_LEN..CHUNK_HDR_LEN + plain_len],
        ).map_err(|_| io::Error::other("AEAD chunk seal failed"))?;
        self.frame_buf[0] = u8::from(is_final);
        self.frame_buf[1..5].copy_from_slice(&(plain_len as u32).to_le_bytes());
        self.frame_buf[CHUNK_HDR_LEN + plain_len..CHUNK_HDR_LEN + plain_len + TAG_LEN].copy_from_slice(tag.as_ref());
        self.writer.write_all(&self.frame_buf[..CHUNK_HDR_LEN + plain_len + TAG_LEN])?;
        if let Some(b) = carry { self.frame_buf[CHUNK_HDR_LEN] = b; self.filled = 1; } else { self.filled = 0; }
        if !is_final {
            self.chunk_idx = self.chunk_idx.checked_add(1).ok_or_else(|| io::Error::other("ciphertext chunk counter overflow"))?;
        }
        self.failed = false;
        Ok(())
    }

    pub fn encrypt_from_reader<R: Read>(mut self, mut reader: R) -> Result<(u64, W)> {
        let mut total_plain = 0u64;
        loop {
            while self.filled < CHUNK_SIZE + 1 {
                let n = read_retry(&mut reader, &mut self.frame_buf[CHUNK_HDR_LEN + self.filled..CHUNK_HDR_LEN + CHUNK_SIZE + 1])?;
                if n == 0 { break; }
                self.filled += n;
            }
            if self.filled > CHUNK_SIZE {
                total_plain += CHUNK_SIZE as u64;
                self.flush_chunk(CHUNK_SIZE, false)?;
            } else {
                total_plain += self.filled as u64;
                return Ok((total_plain, self.finish()?));
            }
        }
    }

    pub fn finish(mut self) -> Result<W> {
        if self.failed {
            return Err(io::Error::other("EncryptWriter is poisoned after a previous write error").into());
        }
        if !self.finished {
            while self.filled > CHUNK_SIZE { self.flush_chunk(CHUNK_SIZE, false)?; }
            let remaining = self.filled;
            self.flush_chunk(remaining, true)?;
            self.writer.flush()?;
            self.finished = true;
        }
        Ok(self.writer)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        if self.failed { return Err(io::Error::other("EncryptWriter is poisoned after a previous write error")); }
        if self.finished { return Err(io::Error::new(io::ErrorKind::BrokenPipe, "cannot write to finished EncryptWriter")); }
        let total = buf.len();
        while !buf.is_empty() {
            let take = ((CHUNK_SIZE + 1) - self.filled).min(buf.len());
            self.frame_buf[CHUNK_HDR_LEN + self.filled..CHUNK_HDR_LEN + self.filled + take].copy_from_slice(&buf[..take]);
            self.filled += take;
            buf = &buf[take..];
            if self.filled > CHUNK_SIZE { self.flush_chunk(CHUNK_SIZE, false)?; }
        }
        Ok(total)
    }
    fn flush(&mut self) -> io::Result<()> { self.writer.flush() }
}

pub fn file_domain_aad(sandbox_id: &str, rel_path: &str) -> String { format!("file:{sandbox_id}:{rel_path}") }
pub fn manifest_domain_aad(sandbox_id: &str, revision: u64) -> String { format!("manifest:{sandbox_id}:rev={revision}") }
pub fn local_index_domain_aad(sandbox_id: &str) -> String { format!("local-index:{sandbox_id}") }
pub fn upper_domain_aad(sandbox_id: &str) -> String { format!("upper:{sandbox_id}") }
pub fn snapshot_index_domain_aad(sandbox_id: &str, snap_name: &str) -> String { format!("snap-index:{sandbox_id}:{snap_name}") }
