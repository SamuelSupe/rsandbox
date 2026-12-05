use crate::config::EncryptionConfig;
use crate::error::{ErrorCode, Result, SandboxError};
use base64::Engine;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

pub const ENCRYPTION_ALGORITHM_V1: &str = "aes-256-gcm-v1";
pub const CIPHER_MAGIC: &[u8; 8] = b"RSBXENC1";
pub const KEYCHAIN_MAGIC: &[u8; 6] = b"RSBKC1";
pub const CHUNK_SIZE: usize = 64 * 1024;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const CHUNK_HDR_LEN: usize = 5;
const MAX_KEY_FD_BYTES: u64 = 64 * 1024;

/// Returns the exact framed `RSBXENC1` ciphertext byte length for a plaintext of `plain_bytes`.
pub const fn encrypted_framed_size(plain_bytes: u64) -> u64 {
    let chunks = if plain_bytes == 0 {
        1
    } else {
        plain_bytes.div_ceil(CHUNK_SIZE as u64)
    };
    (CIPHER_MAGIC.len() + NONCE_LEN) as u64
        + chunks.saturating_mul((CHUNK_HDR_LEN + TAG_LEN) as u64)
        + plain_bytes
}

/// Constant-time byte slice equality for Bearer tokens and MAC tags (hides both length and content).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    static CT_EQ_KEY: OnceLock<ring::hmac::Key> = OnceLock::new();
    let key = CT_EQ_KEY.get_or_init(|| {
        let mut seed = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut seed);
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &seed)
    });
    let tag = ring::hmac::sign(key, a);
    ring::hmac::verify(key, b, tag.as_ref()).is_ok()
}

fn fill_random(buf: &mut [u8], ctx: &str) -> Result<()> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, ctx))
}

fn read_retry<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

/// Reader adapter that hashes every byte read with SHA-256 in a single pass.
pub struct HashingReader<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
}

impl<R: Read> HashingReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    pub fn finalize_hex(self) -> (u64, String) {
        (self.bytes, hex::encode(self.hasher.finalize()))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = read_retry(&mut self.inner, buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes += n as u64;
        }
        Ok(n)
    }
}

/// Writer adapter that hashes every byte written with SHA-256 in a single pass.
pub struct HashingWriter<W> {
    inner: W,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    pub fn into_inner_and_hex(self) -> (W, u64, String) {
        (self.inner, self.bytes, hex::encode(self.hasher.finalize()))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes += n as u64;
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Generates a CSPRNG random hex string of `byte_len * 2` characters.
pub fn random_token_hex(byte_len: usize) -> Result<String> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    fill_random(&mut buf, "CSPRNG failed to generate random token")?;
    Ok(hex::encode(buf.as_slice()))
}

struct HkdfLen(usize);
impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// 32-byte secret key material automatically wiped from memory on drop.
#[derive(Clone)]
pub struct Secret32([u8; 32]);

impl Secret32 {
    fn random(ctx: &str) -> Result<Self> {
        let mut s = Self([0u8; 32]);
        fill_random(&mut s.0, ctx)?;
        Ok(s)
    }

    fn derive_hkdf(salt_bytes: &[u8], ikm: &[u8], info: &[u8], ctx: &str) -> Result<Self> {
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt_bytes);
        let prk = salt.extract(ikm);
        let mut out = Self([0u8; 32]);
        prk.expand(&[info], HkdfLen(32))
            .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, format!("{ctx} expand failed")))?
            .fill(&mut out.0)
            .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, format!("{ctx} fill failed")))?;
        Ok(out)
    }

    fn aead_key(&self, ctx: &str) -> Result<LessSafeKey> {
        let unbound = UnboundKey::new(&AES_256_GCM, &self.0)
            .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, ctx))?;
        Ok(LessSafeKey::new(unbound))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn zeroize_now(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Secret32 {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret32([REDACTED])")
    }
}

/// Master Key Encryption Key (KEK) derived via HKDF-SHA256.
#[derive(Clone, Debug)]
pub struct Kek {
    key: Secret32,
    fingerprint: String,
}

impl Kek {
    pub fn from_raw_material(raw: &[u8]) -> Result<Self> {
        if raw.is_empty() {
            return Err(SandboxError::new(
                ErrorCode::CryptoKeyRequired,
                "master key material cannot be empty",
            ));
        }

        let key = Secret32::derive_hkdf(b"rsandbox-kek-v1", raw, b"envelope-aes-256-gcm", "HKDF")?;

        let fp_salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"rsandbox-kek-fp-v1");
        let fp_prk = fp_salt.extract(key.as_bytes());
        let mut fp_bytes = [0u8; 4];
        fp_prk
            .expand(&[b"fingerprint"], HkdfLen(4))
            .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, "HKDF fp expand failed"))?
            .fill(&mut fp_bytes)
            .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, "HKDF fp fill failed"))?;

        Ok(Self {
            key,
            fingerprint: hex::encode(fp_bytes),
        })
    }

    pub fn load_from_sources(key_file: Option<&Path>, env_key: Option<&str>) -> Result<Option<Self>> {
        Self::load_from_all_sources(None, key_file, env_key)
    }

    pub fn load_from_all_sources(
        key_fd: Option<i32>,
        key_file: Option<&Path>,
        env_key: Option<&str>,
    ) -> Result<Option<Self>> {
        if let Some(fd) = key_fd {
            return Self::load_from_fd(fd).map(Some);
        }

        if let Some(path) = key_file {
            let file = fs::File::open(path).map_err(|e| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!("failed to read --key-file '{}': {e}", path.display()),
                )
            })?;
            let meta = file.metadata().map_err(|e| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!("failed to stat --key-file '{}': {e}", path.display()),
                )
            })?;
            if !meta.file_type().is_file() {
                return Err(SandboxError::invalid_arg(format!(
                    "--key-file '{}' must be a regular file",
                    path.display()
                )));
            }
            let mut raw = Zeroizing::new(Vec::new());
            file.take(MAX_KEY_FD_BYTES + 1)
                .read_to_end(&mut raw)
                .map_err(|e| {
                    SandboxError::new(
                        ErrorCode::CryptoKeyRequired,
                        format!("failed to read --key-file '{}': {e}", path.display()),
                    )
                })?;
            if raw.len() as u64 > MAX_KEY_FD_BYTES {
                return Err(SandboxError::invalid_arg(format!(
                    "--key-file '{}' exceeds maximum allowed size ({MAX_KEY_FD_BYTES} bytes)",
                    path.display()
                )));
            }
            while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                raw.pop();
            }
            return Self::from_raw_material(&raw).map(Some);
        }

        if let Some(s) = env_key {
            let trimmed = s.trim_end_matches(['\r', '\n']);
            if !trimmed.is_empty() {
                return Self::from_raw_material(trimmed.as_bytes()).map(Some);
            }
        }

        Ok(None)
    }

    /// Reads master KEK material from an inherited pipe file descriptor (e.g. `--key-fd 3`),
    /// closes the FD immediately, and zeroizes all temporary buffers.
    pub fn load_from_fd(fd: i32) -> Result<Self> {
        use std::os::fd::FromRawFd;
        if fd <= 2 {
            return Err(SandboxError::invalid_arg(
                "--key-fd must be > 2 (cannot reuse stdin/stdout/stderr)",
            ));
        }
        // SAFETY: Caller explicitly handed ownership of this inherited FD via `--key-fd`.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        let mut raw = Zeroizing::new(Vec::new());
        file.take(MAX_KEY_FD_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|e| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!("failed to read master key from --key-fd {fd}: {e}"),
                )
            })?;
        if raw.len() as u64 > MAX_KEY_FD_BYTES {
            return Err(SandboxError::invalid_arg(format!(
                "--key-fd {fd} payload exceeds maximum allowed size ({MAX_KEY_FD_BYTES} bytes)"
            )));
        }
        while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
            raw.pop();
        }
        Self::from_raw_material(&raw)
    }

    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Loads a fallback master key from `fallback_path`, or atomically generates & persists a new
    /// `0600` 32-byte random key when none exists (safe under concurrent initialization).
    pub fn load_or_init_default(fallback_path: &Path) -> Result<Self> {
        use std::os::unix::fs::PermissionsExt;

        let load_existing = || -> Result<Self> {
            Self::load_from_sources(Some(fallback_path), None)?.ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!(
                        "keychain fallback key file '{}' is empty",
                        fallback_path.display()
                    ),
                )
            })
        };

        if fallback_path.is_file() {
            return load_existing();
        }

        let parent = fallback_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut raw = Zeroizing::new([0u8; 32]);
        fill_random(&mut *raw, "CSPRNG failed generating keychain master key")?;
        let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(*raw));
        drop(raw);

        // Write, chmod 0600, and fsync into a unique temp file first, then publish atomically
        // via hard_link so concurrent cold-start processes never observe a 0-byte or partial file.
        let mut tmp = tempfile::Builder::new()
            .prefix(".keychain_kek_")
            .tempfile_in(parent)
            .map_err(|e| SandboxError::io("create temp keychain master key file", e))?;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| SandboxError::io("chmod temp keychain master key file", e))?;
        tmp.as_file_mut()
            .write_all(encoded.as_bytes())
            .map_err(|e| SandboxError::io("write temp keychain master key file", e))?;
        tmp.as_file()
            .sync_all()
            .map_err(|e| SandboxError::io("sync temp keychain master key file", e))?;

        match fs::hard_link(tmp.path(), fallback_path) {
            Ok(()) => {
                drop(tmp); // unlinks temporary path, leaving only `fallback_path`
                if let Ok(dir_f) = fs::File::open(parent) {
                    let _ = dir_f.sync_all();
                }
                Self::from_raw_material(encoded.as_bytes())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                drop(tmp);
                load_existing()
            }
            Err(e) => {
                drop(tmp);
                Err(SandboxError::io("publish keychain master key file", e))
            }
        }
    }

    fn aead_key(&self) -> Result<LessSafeKey> {
        self.key.aead_key("invalid KEK length")
    }
}

/// Per-sandbox random 256-bit Data Encryption Key (DEK).
#[derive(Clone, Debug)]
pub struct Dek {
    key: Secret32,
}

impl Dek {
    pub fn generate() -> Result<Self> {
        Ok(Self {
            key: Secret32::random("CSPRNG failed to generate sandbox DEK")?,
        })
    }

    pub fn zeroize_now(&mut self) {
        self.key.zeroize_now();
    }

    /// Derives an isolated 256-bit subkey for an encrypted mounted data volume via HKDF-SHA256.
    pub fn derive_volume_key(&self, volume_id: &str) -> Result<Self> {
        if volume_id.trim().is_empty() {
            return Err(SandboxError::invalid_arg("volume_id cannot be empty"));
        }
        let info = format!("vol:{volume_id}");
        Ok(Self {
            key: Secret32::derive_hkdf(
                b"rsandbox-vol-dek-v1",
                self.key.as_bytes(),
                info.as_bytes(),
                "HKDF volume key",
            )?,
        })
    }

    /// Derives a domain-separated 256-bit `AES-256-GCM` cipher exclusively for `__rsandbox_keychain`.
    pub fn derive_keychain_cipher(&self, sandbox_id: &str) -> Result<KeychainCipher> {
        let info = format!("keychain:{sandbox_id}");
        let key = Secret32::derive_hkdf(
            b"rsandbox-keychain-key-v1",
            self.key.as_bytes(),
            info.as_bytes(),
            "HKDF keychain key",
        )?;
        let aead = key.aead_key("invalid keychain key length")?;
        Ok(KeychainCipher {
            key,
            aead: Some(aead),
        })
    }

    pub fn wrap(&self, kek: &Kek, sandbox_id: &str) -> Result<EncryptionConfig> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        fill_random(&mut nonce_bytes, "CSPRNG nonce generation failed")?;

        let aead = kek.aead_key()?;
        let aad_str = format!("dek:{sandbox_id}");
        let mut buf = Zeroizing::new(self.key.as_bytes().to_vec());
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_str.as_bytes()),
            &mut *buf,
        )
        .map_err(|_| SandboxError::new(ErrorCode::CryptoAuthFailed, "failed to wrap DEK"))?;

        let mut blob = Vec::with_capacity(NONCE_LEN + buf.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&buf);

        Ok(EncryptionConfig {
            algorithm: ENCRYPTION_ALGORITHM_V1.to_string(),
            wrapped_dek_b64: base64::engine::general_purpose::STANDARD.encode(blob),
            key_fingerprint: kek.fingerprint().to_string(),
        })
    }

    pub fn unwrap(enc_cfg: &EncryptionConfig, kek: &Kek, sandbox_id: &str) -> Result<Self> {
        if enc_cfg.algorithm != ENCRYPTION_ALGORITHM_V1 {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                format!("unsupported encryption algorithm '{}'", enc_cfg.algorithm),
            ));
        }

        let blob = base64::engine::general_purpose::STANDARD
            .decode(&enc_cfg.wrapped_dek_b64)
            .map_err(|_| {
                SandboxError::new(
                    ErrorCode::CryptoAuthFailed,
                    "corrupted base64 in wrapped_dek_b64",
                )
            })?;
        if blob.len() != NONCE_LEN + 32 + TAG_LEN {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "invalid wrapped DEK payload length",
            ));
        }

        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&blob[..NONCE_LEN]);
        let mut ciphertext = Zeroizing::new(blob[NONCE_LEN..].to_vec());

        let aead = kek.aead_key()?;
        let aad_str = format!("dek:{sandbox_id}");
        let plain = aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad_str.as_bytes()),
                &mut ciphertext,
            )
            .map_err(|_| {
                let fp_hint = if kek.fingerprint() != enc_cfg.key_fingerprint {
                    format!(
                        " (key fingerprint mismatch: supplied {}, expected {})",
                        kek.fingerprint(),
                        enc_cfg.key_fingerprint
                    )
                } else {
                    String::new()
                };
                SandboxError::new(
                    ErrorCode::CryptoAuthFailed,
                    format!("failed to decrypt sandbox '{sandbox_id}' DEK: wrong master key or tampered config{fp_hint}"),
                )
            })?;

        if plain.len() != 32 {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "unwrapped DEK length mismatch",
            ));
        }
        let mut key = Secret32([0u8; 32]);
        key.0.copy_from_slice(plain);
        Ok(Self { key })
    }

    fn aead_key(&self) -> Result<LessSafeKey> {
        self.key.aead_key("invalid DEK length")
    }
}

/// Domain-separated `AES-256-GCM` field-level cipher for values stored in `__rsandbox_keychain`.
/// Format: `RSBKC1` (6B) || `nonce` (12B) || `ciphertext || tag` (16B).
/// AAD binds `(sandbox_id, key_name)` to prevent cross-sandbox or cross-key ciphertext swapping.
pub struct KeychainCipher {
    key: Secret32,
    aead: Option<LessSafeKey>,
}

impl Clone for KeychainCipher {
    fn clone(&self) -> Self {
        let key = self.key.clone();
        let aead = self
            .aead
            .as_ref()
            .and_then(|_| key.aead_key("invalid keychain key length").ok());
        Self { key, aead }
    }
}

impl std::fmt::Debug for KeychainCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeychainCipher")
            .field("key", &self.key)
            .finish()
    }
}

impl Drop for KeychainCipher {
    fn drop(&mut self) {
        self.aead = None;
        self.key.zeroize_now();
    }
}

impl KeychainCipher {
    pub fn zeroize_now(&mut self) {
        self.aead = None;
        self.key.zeroize_now();
    }

    fn aead_key(&self) -> Result<&LessSafeKey> {
        self.aead.as_ref().ok_or_else(|| {
            SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "keychain cipher has been zeroized",
            )
        })
    }

    fn domain_aad(sandbox_id: &str, key_name: &str) -> Vec<u8> {
        let mut aad = Vec::with_capacity(24 + sandbox_id.len() + key_name.len());
        aad.extend_from_slice(b"rsandbox-keychain-v1\0");
        aad.extend_from_slice(sandbox_id.as_bytes());
        aad.push(0);
        aad.extend_from_slice(key_name.as_bytes());
        aad
    }

    pub fn encrypt_value(
        &self,
        sandbox_id: &str,
        key_name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut nonce_bytes = [0u8; NONCE_LEN];
        fill_random(&mut nonce_bytes, "CSPRNG failed generating keychain nonce")?;
        let aead = self.aead_key()?;
        let aad = Self::domain_aad(sandbox_id, key_name);
        let mut buf = Zeroizing::new(plaintext.to_vec());
        aead.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad.as_slice()),
            &mut *buf,
        )
        .map_err(|_| {
            SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                format!("failed to encrypt keychain entry '{key_name}'"),
            )
        })?;

        let mut out = Vec::with_capacity(KEYCHAIN_MAGIC.len() + NONCE_LEN + buf.len());
        out.extend_from_slice(KEYCHAIN_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(out)
    }

    pub fn decrypt_value(
        &self,
        sandbox_id: &str,
        key_name: &str,
        blob: &[u8],
    ) -> Result<String> {
        if blob.len() < KEYCHAIN_MAGIC.len() + NONCE_LEN + TAG_LEN
            || &blob[..KEYCHAIN_MAGIC.len()] != KEYCHAIN_MAGIC
        {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                format!("corrupted keychain ciphertext header for '{key_name}'"),
            ));
        }
        let mut nonce_bytes = [0u8; NONCE_LEN];
        nonce_bytes.copy_from_slice(&blob[KEYCHAIN_MAGIC.len()..KEYCHAIN_MAGIC.len() + NONCE_LEN]);
        let mut ct = Zeroizing::new(blob[KEYCHAIN_MAGIC.len() + NONCE_LEN..].to_vec());
        let aead = self.aead_key()?;
        let aad = Self::domain_aad(sandbox_id, key_name);
        let plain_len = aead
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad.as_slice()),
                &mut ct,
            )
            .map_err(|_| {
                SandboxError::new(
                    ErrorCode::CryptoAuthFailed,
                    format!(
                        "keychain AEAD authentication failed for '{sandbox_id}/{key_name}' (wrong key or tampered ciphertext)"
                    ),
                )
            })?
            .len();

        let mut plain = Vec::with_capacity(plain_len);
        plain.extend_from_slice(&ct[..plain_len]);
        String::from_utf8(plain).map_err(|e| {
            let mut bytes = e.into_bytes();
            bytes.zeroize();
            SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                format!("keychain entry '{key_name}' decrypted to invalid UTF-8"),
            )
        })
    }
}

/// Computes lowercase hex SHA-256 over any `Read` stream using a 64 KiB stack/heap buffer.
pub fn sha256_reader<R: Read>(reader: R) -> Result<String> {
    let mut hr = HashingReader::new(reader);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = read_retry(&mut hr, &mut buf)?;
        if n == 0 {
            break;
        }
    }
    Ok(hr.finalize_hex().1)
}

/// Computes lowercase hex SHA-256 of a local file on disk.
pub fn sha256_file(path: &Path) -> Result<String> {
    let f = fs::File::open(path)?;
    sha256_reader(f)
}

fn derive_chunk_nonce(base_nonce: &[u8; NONCE_LEN], chunk_idx: u64) -> Nonce {
    let mut nonce = *base_nonce;
    let ctr = chunk_idx.to_le_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= ctr[i];
    }
    Nonce::assume_unique_for_key(nonce)
}

/// Streams plaintext from `reader` and writes framed `RSBXENC1` AEAD ciphertext to `writer`.
/// Every 64KiB chunk authenticates `(domain_aad, chunk_idx, is_final)` to prevent
/// cross-file ciphertext swapping, chunk reordering, or truncation.
pub fn encrypt_stream<R: Read, W: Write>(
    dek: &Dek,
    domain_aad: &str,
    reader: R,
    writer: W,
) -> Result<u64> {
    let enc = EncryptWriter::new(dek, domain_aad, writer)?;
    let (total_plain, _) = enc.encrypt_from_reader(reader)?;
    Ok(total_plain)
}

/// Single-pass `encrypt_stream` returning `(plain_size, plain_sha256_hex, cipher_sha256_hex)`.
pub fn encrypt_stream_with_hashes<R: Read, W: Write>(
    dek: &Dek,
    domain_aad: &str,
    reader: R,
    writer: W,
) -> Result<(u64, String, String)> {
    let mut hr = HashingReader::new(reader);
    let mut hw = HashingWriter::new(writer);
    let plain_size = encrypt_stream(dek, domain_aad, &mut hr, &mut hw)?;
    let (_, plain_sha256) = hr.finalize_hex();
    let (_, _, cipher_sha256) = hw.into_inner_and_hex();
    Ok((plain_size, plain_sha256, cipher_sha256))
}

/// Streams framed `RSBXENC1` ciphertext from `reader`, authenticating every chunk's GCM tag & AAD,
/// and writes plaintext to `writer`. Fails on any tampering, cross-path swap, truncation, or trailing bytes.
pub fn decrypt_stream<R: Read, W: Write>(
    dek: &Dek,
    domain_aad: &str,
    reader: R,
    writer: W,
) -> Result<u64> {
    let reader = BufReader::with_capacity(CHUNK_SIZE + 64, reader);
    decrypt_stream_buf(dek, domain_aad, reader, writer)
}

fn decrypt_stream_buf<R: std::io::BufRead, W: Write>(
    dek: &Dek,
    domain_aad: &str,
    reader: R,
    mut writer: W,
) -> Result<u64> {
    let mut decoder = FrameDecoder::new(dek, domain_aad, reader)?;
    let mut total_plain = 0u64;
    while let Some(plain) = decoder.next_chunk()? {
        writer.write_all(plain)?;
        total_plain += plain.len() as u64;
    }
    Ok(total_plain)
}

pub fn encrypt_bytes(dek: &Dek, domain_aad: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(plaintext.len() + 64);
    encrypt_stream(dek, domain_aad, Cursor::new(plaintext), &mut out)?;
    Ok(out)
}

pub fn decrypt_bytes(dek: &Dek, domain_aad: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(ciphertext.len());
    // Pass Cursor<&[u8]> directly to avoid allocating a 64 KiB BufReader for in-memory blobs.
    decrypt_stream_buf(dek, domain_aad, Cursor::new(ciphertext), &mut out)?;
    Ok(out)
}

/// Shared zeroizing `RSBXENC1` chunk frame decoder powering both `decrypt_stream` and `DecryptReader`.
struct FrameDecoder<R: std::io::BufRead> {
    reader: R,
    aead: LessSafeKey,
    base_nonce: [u8; NONCE_LEN],
    aad_buf: String,
    aad_prefix_len: usize,
    chunk_idx: u64,
    plain_buf: Zeroizing<Vec<u8>>,
    plain_len: usize,
    done: bool,
}

impl<R: std::io::BufRead> FrameDecoder<R> {
    fn new(dek: &Dek, domain_aad: &str, mut reader: R) -> Result<Self> {
        let mut header = [0u8; 8 + NONCE_LEN];
        reader.read_exact(&mut header).map_err(|_| {
            SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "encrypted object is truncated or missing RSBXENC1 header",
            )
        })?;
        if &header[..8] != CIPHER_MAGIC {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "invalid ciphertext header magic (expected RSBXENC1)",
            ));
        }
        let mut base_nonce = [0u8; NONCE_LEN];
        base_nonce.copy_from_slice(&header[8..]);
        let aead = dek.aead_key()?;
        let mut aad_buf = String::with_capacity(domain_aad.len() + 24);
        aad_buf.push_str(domain_aad);
        aad_buf.push(':');
        let aad_prefix_len = aad_buf.len();
        Ok(Self {
            reader,
            aead,
            base_nonce,
            aad_buf,
            aad_prefix_len,
            chunk_idx: 0,
            plain_buf: Zeroizing::new(Vec::new()),
            plain_len: 0,
            done: false,
        })
    }

    fn next_chunk(&mut self) -> Result<Option<&[u8]>> {
        if self.done {
            return Ok(None);
        }
        let mut hdr = [0u8; CHUNK_HDR_LEN];
        self.reader.read_exact(&mut hdr).map_err(|_| {
            SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                "unexpected EOF before final authenticated chunk",
            )
        })?;
        let is_final = match hdr[0] {
            0 => false,
            1 => true,
            _ => {
                return Err(SandboxError::new(
                    ErrorCode::CryptoAuthFailed,
                    "corrupted RSBXENC1 chunk flag",
                ));
            }
        };
        let plain_len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if plain_len > CHUNK_SIZE {
            return Err(SandboxError::new(
                ErrorCode::CryptoAuthFailed,
                format!("RSBXENC1 chunk length {plain_len} exceeds max {CHUNK_SIZE}"),
            ));
        }

        self.plain_buf.resize(plain_len + TAG_LEN, 0);
        self.reader.read_exact(&mut self.plain_buf).map_err(|_| {
            SandboxError::new(ErrorCode::CryptoAuthFailed, "truncated RSBXENC1 chunk body")
        })?;

        self.aad_buf.truncate(self.aad_prefix_len);
        let _ = write!(&mut self.aad_buf, "{}:{}", self.chunk_idx, u8::from(is_final));
        let nonce = derive_chunk_nonce(&self.base_nonce, self.chunk_idx);
        let plain = self
            .aead
            .open_in_place(nonce, Aad::from(self.aad_buf.as_bytes()), &mut self.plain_buf)
            .map_err(|_| {
                let domain = &self.aad_buf[..self.aad_prefix_len.saturating_sub(1)];
                SandboxError::new(
                    ErrorCode::CryptoAuthFailed,
                    format!(
                        "AEAD authentication failed for '{domain}' chunk {} (tampered or swapped ciphertext)",
                        self.chunk_idx
                    ),
                )
            })?;
        self.plain_len = plain.len();

        if is_final {
            let mut trailing = [0u8; 1];
            if read_retry(&mut self.reader, &mut trailing)? != 0 {
                return Err(SandboxError::new(
                    ErrorCode::CryptoAuthFailed,
                    "unexpected trailing bytes after final RSBXENC1 chunk",
                ));
            }
            self.done = true;
        } else {
            self.chunk_idx = self.chunk_idx.checked_add(1).ok_or_else(|| {
                SandboxError::new(ErrorCode::CryptoAuthFailed, "chunk counter overflow")
            })?;
        }
        Ok(Some(&self.plain_buf[..self.plain_len]))
    }
}

/// Single-threaded streaming `RSBXENC1` AEAD decryptor implementing [`Read`].
/// Safe to use inside `CLONE_NEWPID` Stage 1 processes without spawning helper threads or
/// staging decrypted archives on tmpfs/disk.
pub struct DecryptReader<R: Read> {
    decoder: FrameDecoder<BufReader<R>>,
    plain_pos: usize,
}

impl<R: Read> DecryptReader<R> {
    pub fn new(dek: &Dek, domain_aad: &str, reader: R) -> Result<Self> {
        let buf_reader = BufReader::with_capacity(CHUNK_SIZE + 64, reader);
        let decoder = FrameDecoder::new(dek, domain_aad, buf_reader)?;
        Ok(Self {
            decoder,
            plain_pos: 0,
        })
    }

    fn refill(&mut self) -> io::Result<bool> {
        match self.decoder.next_chunk() {
            Ok(Some(_)) => {
                self.plain_pos = 0;
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(e) => Err(io::Error::new(io::ErrorKind::InvalidData, e)),
        }
    }

    /// Ensures the final authenticated chunk and EOF have been verified even if the consumer
    /// stopped reading early (e.g. after tar end-of-archive markers).
    pub fn finish_auth(mut self) -> Result<()> {
        while !self.decoder.done {
            if self.decoder.next_chunk()?.is_none() {
                break;
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.plain_pos >= self.decoder.plain_len {
            if !self.refill()? {
                return Ok(0);
            }
        }
        let avail = self.decoder.plain_len - self.plain_pos;
        let take = avail.min(buf.len());
        buf[..take].copy_from_slice(&self.decoder.plain_buf[self.plain_pos..self.plain_pos + take]);
        self.plain_pos += take;
        Ok(take)
    }
}

/// Single-threaded streaming `RSBXENC1` AEAD encryptor implementing [`Write`].
/// Call [`EncryptWriter::finish`] to emit the final authenticated chunk.
pub struct EncryptWriter<W: Write> {
    writer: W,
    aead: LessSafeKey,
    base_nonce: [u8; NONCE_LEN],
    aad_buf: String,
    aad_prefix_len: usize,
    chunk_idx: u64,
    frame_buf: Zeroizing<Vec<u8>>,
    filled: usize,
    finished: bool,
}

impl<W: Write> EncryptWriter<W> {
    pub fn new(dek: &Dek, domain_aad: &str, mut writer: W) -> Result<Self> {
        let mut base_nonce = [0u8; NONCE_LEN];
        fill_random(&mut base_nonce, "CSPRNG base nonce failed")?;

        let mut header = [0u8; 8 + NONCE_LEN];
        header[..8].copy_from_slice(CIPHER_MAGIC);
        header[8..].copy_from_slice(&base_nonce);
        writer.write_all(&header)?;

        let aead = dek.aead_key()?;
        let mut aad_buf = String::with_capacity(domain_aad.len() + 24);
        aad_buf.push_str(domain_aad);
        aad_buf.push(':');
        let aad_prefix_len = aad_buf.len();

        Ok(Self {
            writer,
            aead,
            base_nonce,
            aad_buf,
            aad_prefix_len,
            chunk_idx: 0,
            frame_buf: Zeroizing::new(vec![0u8; CHUNK_HDR_LEN + CHUNK_SIZE + TAG_LEN.max(1)]),
            filled: 0,
            finished: false,
        })
    }

    fn flush_chunk(&mut self, plain_len: usize, is_final: bool) -> io::Result<()> {
        let carry = if !is_final && self.filled > plain_len {
            Some(self.frame_buf[CHUNK_HDR_LEN + plain_len])
        } else {
            None
        };

        self.aad_buf.truncate(self.aad_prefix_len);
        let _ = write!(&mut self.aad_buf, "{}:{}", self.chunk_idx, u8::from(is_final));
        let nonce = derive_chunk_nonce(&self.base_nonce, self.chunk_idx);

        let tag = self
            .aead
            .seal_in_place_separate_tag(
                nonce,
                Aad::from(self.aad_buf.as_bytes()),
                &mut self.frame_buf[CHUNK_HDR_LEN..CHUNK_HDR_LEN + plain_len],
            )
            .map_err(|_| io::Error::other("AEAD chunk seal failed"))?;

        self.frame_buf[0] = u8::from(is_final);
        self.frame_buf[1..5].copy_from_slice(&(plain_len as u32).to_le_bytes());
        self.frame_buf[CHUNK_HDR_LEN + plain_len..CHUNK_HDR_LEN + plain_len + TAG_LEN]
            .copy_from_slice(tag.as_ref());
        self.writer
            .write_all(&self.frame_buf[..CHUNK_HDR_LEN + plain_len + TAG_LEN])?;

        if let Some(b) = carry {
            self.frame_buf[CHUNK_HDR_LEN] = b;
            self.filled = 1;
        } else {
            self.filled = 0;
        }
        if !is_final {
            self.chunk_idx = self
                .chunk_idx
                .checked_add(1)
                .ok_or_else(|| io::Error::other("ciphertext chunk counter overflow"))?;
        }
        Ok(())
    }

    /// Zero-copy streaming path directly filling `self.frame_buf` from `reader` and finalizing.
    pub fn encrypt_from_reader<R: Read>(mut self, mut reader: R) -> Result<(u64, W)> {
        let mut total_plain = 0u64;
        loop {
            while self.filled < CHUNK_SIZE + 1 {
                let n = read_retry(
                    &mut reader,
                    &mut self.frame_buf[CHUNK_HDR_LEN + self.filled..CHUNK_HDR_LEN + CHUNK_SIZE + 1],
                )?;
                if n == 0 {
                    break;
                }
                self.filled += n;
            }
            if self.filled > CHUNK_SIZE {
                total_plain += CHUNK_SIZE as u64;
                self.flush_chunk(CHUNK_SIZE, false)?;
            } else {
                total_plain += self.filled as u64;
                let w = self.finish()?;
                return Ok((total_plain, w));
            }
        }
    }

    pub fn finish(mut self) -> Result<W> {
        if !self.finished {
            while self.filled > CHUNK_SIZE {
                self.flush_chunk(CHUNK_SIZE, false)?;
            }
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
        if self.finished {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "cannot write to finished EncryptWriter",
            ));
        }
        let total = buf.len();
        while !buf.is_empty() {
            let space = (CHUNK_SIZE + 1) - self.filled;
            let take = space.min(buf.len());
            self.frame_buf[CHUNK_HDR_LEN + self.filled..CHUNK_HDR_LEN + self.filled + take]
                .copy_from_slice(&buf[..take]);
            self.filled += take;
            buf = &buf[take..];
            if self.filled > CHUNK_SIZE {
                self.flush_chunk(CHUNK_SIZE, false)?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

pub fn file_domain_aad(sandbox_id: &str, rel_path: &str) -> String {
    format!("file:{sandbox_id}:{rel_path}")
}

pub fn manifest_domain_aad(sandbox_id: &str, revision: u64) -> String {
    format!("manifest:{sandbox_id}:rev={revision}")
}

pub fn local_index_domain_aad(sandbox_id: &str) -> String {
    format!("local-index:{sandbox_id}")
}

pub fn upper_domain_aad(sandbox_id: &str) -> String {
    format!("upper:{sandbox_id}")
}

pub fn snapshot_index_domain_aad(sandbox_id: &str, snap_name: &str) -> String {
    format!("snap-index:{sandbox_id}:{snap_name}")
}
