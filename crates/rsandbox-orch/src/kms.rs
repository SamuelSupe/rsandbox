use crate::error::{OrchError, Result};
use base64::Engine;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// Pluggable Master KEK provider for `--encrypted` sandboxes managed by the orchestrator.
pub trait KeyProvider: Send + Sync {
    /// Resolves raw KEK bytes for a given optional `key_ref` (e.g. profile/tenant key name).
    fn resolve_raw_key(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>>;

    fn resolve_key_b64(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<String>>> {
        match self.resolve_raw_key(key_ref)? {
            Some(bytes) => Ok(Some(Zeroizing::new(
                base64::engine::general_purpose::STANDARD.encode(bytes.as_slice()),
            ))),
            None => Ok(None),
        }
    }
}

/// Default in-memory key provider backed by an optional default KEK (from `--key-file` /
/// `RSANDBOX_MASTER_KEY`) and optional per-key-ref map.
#[derive(Default)]
pub struct LocalKeyProvider {
    default_key: Option<Zeroizing<Vec<u8>>>,
    named_keys: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

impl LocalKeyProvider {
    pub fn from_sources(key_file: Option<&Path>, env_key: Option<&str>) -> Result<Self> {
        let mut default_key = None;
        if let Some(p) = key_file {
            let mut raw = Zeroizing::new(fs::read(p).map_err(|e| {
                OrchError::bad_request(format!("failed to read --key-file '{}': {e}", p.display()))
            })?);
            while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                raw.pop();
            }
            if raw.is_empty() {
                return Err(OrchError::bad_request(format!(
                    "--key-file '{}' is empty",
                    p.display()
                )));
            }
            default_key = Some(raw);
        } else if let Some(s) = env_key {
            let t = s.trim();
            if !t.is_empty() {
                default_key = Some(Zeroizing::new(t.as_bytes().to_vec()));
            }
        }
        Ok(Self {
            default_key,
            named_keys: BTreeMap::new(),
        })
    }

    pub fn with_named_key(mut self, name: impl Into<String>, key: Vec<u8>) -> Self {
        self.named_keys.insert(name.into(), Zeroizing::new(key));
        self
    }
}

impl KeyProvider for LocalKeyProvider {
    fn resolve_raw_key(&self, key_ref: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if let Some(kref) = key_ref {
            // Fail closed: an explicit named key reference MUST exist in `named_keys` and NEVER
            // silently fall back to the cluster default key (prevents tenant key isolation bypass).
            if let Some(v) = self.named_keys.get(kref) {
                return Ok(Some(v.clone()));
            }
            return Err(OrchError::forbidden(format!(
                "encryption key reference '{kref}' is not configured in controller KMS"
            )));
        }
        Ok(self.default_key.clone())
    }
}

const GENERATED_KEK_HEX_LEN: usize = 64;

fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn read_key_b64_min_len(key_path: &Path, min_len: usize) -> Result<Option<Zeroizing<String>>> {
    if !key_path.is_file() {
        return Ok(None);
    }
    let mut raw = Zeroizing::new(fs::read(key_path).map_err(|e| {
        OrchError::internal(format!(
            "failed to read fallback keychain master key '{}': {e}",
            key_path.display()
        ))
    })?);
    while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        raw.pop();
    }
    if raw.len() < min_len {
        return Ok(None);
    }
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_slice());
    Ok(Some(Zeroizing::new(b64)))
}

/// Reads an existing non-empty fallback keychain master key file and returns it base64-encoded.
pub fn read_keychain_kek_b64_if_exists(key_path: &Path) -> Result<Option<Zeroizing<String>>> {
    read_key_b64_min_len(key_path, 1)
}

/// Loads or initializes a persistent `0600` cluster-wide fallback KEK (base64-encoded) used to
/// wrap/unwrap per-sandbox `keychain_encryption` keys on non-`--encrypted` sandboxes when no
/// explicit `RSANDBOX_MASTER_KEY` / `--key-file` is configured in KMS.
/// Uses atomic `NamedTempFile` + `hard_link` so concurrent cold starts never clobber each other's key.
pub fn load_or_init_keychain_kek_b64(key_path: &Path) -> Result<Zeroizing<String>> {
    if let Some(existing) = read_keychain_kek_b64_if_exists(key_path)? {
        return Ok(existing);
    }
    let parent = key_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let hex_key = Zeroizing::new(
        rsandbox::crypto::random_token_hex(32).map_err(|e| {
            OrchError::internal(format!("failed generating keychain master key: {e}"))
        })?,
    );
    let mut tmp = tempfile::Builder::new()
        .prefix(".keychain_kek_")
        .tempfile_in(parent)?;
    {
        use std::io::Write;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.as_file_mut().write_all(hex_key.as_bytes())?;
        tmp.as_file().sync_all()?;
    }
    match fs::hard_link(tmp.path(), key_path) {
        Ok(()) => {
            sync_parent_dir(parent);
            let b64 = base64::engine::general_purpose::STANDARD.encode(hex_key.as_bytes());
            Ok(Zeroizing::new(b64))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Some(winner) = read_keychain_kek_b64_if_exists(key_path)? {
                return Ok(winner);
            }
            // Previous file existed but was 0 bytes (e.g., interrupted legacy write): serialize
            // replacement under `.keychain_master.lock` and re-check so two starters cannot race.
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(
                &parent.join(".keychain_master.lock"),
            )?;
            if let Some(winner) = read_keychain_kek_b64_if_exists(key_path)? {
                return Ok(winner);
            }
            tmp.persist(key_path).map_err(|pe| OrchError::from(pe.error))?;
            sync_parent_dir(parent);
            let b64 = base64::engine::general_purpose::STANDARD.encode(hex_key.as_bytes());
            Ok(Zeroizing::new(b64))
        }
        Err(e) if is_hardlink_unsupported(&e) => {
            // Fallback for filesystems that disallow hard links (e.g. FUSE/9p/FAT):
            // serialize creation/replacement under `.keychain_master.lock` so concurrent starters
            // never clobber each other's key.
            let _lock = rsandbox::storage::SandboxLock::exclusive_blocking(
                &parent.join(".keychain_master.lock"),
            )?;
            if let Some(winner) = read_keychain_kek_b64_if_exists(key_path)? {
                return Ok(winner);
            }
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(key_path) {
                Ok(mut f) => {
                    use std::io::Write;
                    f.write_all(hex_key.as_bytes())?;
                    f.sync_all()?;
                    sync_parent_dir(parent);
                    let b64 = base64::engine::general_purpose::STANDARD.encode(hex_key.as_bytes());
                    Ok(Zeroizing::new(b64))
                }
                Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => {
                    for _ in 0..40 {
                        if let Some(winner) =
                            read_key_b64_min_len(key_path, GENERATED_KEK_HEX_LEN)?
                        {
                            return Ok(winner);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    if let Some(winner) = read_keychain_kek_b64_if_exists(key_path)? {
                        return Ok(winner);
                    }
                    tmp.persist(key_path).map_err(|pe| OrchError::from(pe.error))?;
                    sync_parent_dir(parent);
                    let b64 = base64::engine::general_purpose::STANDARD.encode(hex_key.as_bytes());
                    Ok(Zeroizing::new(b64))
                }
                Err(ce) => Err(ce.into()),
            }
        }
        Err(e) => Err(e.into()),
    }
}

fn is_hardlink_unsupported(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        return matches!(
            code,
            libc::EXDEV | libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS
        );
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

        // Default key works when key_ref is None
        assert_eq!(
            provider.resolve_raw_key(None).unwrap().unwrap().as_slice(),
            b"default-cluster-kek"
        );
        // Configured named key resolves properly
        assert_eq!(
            provider
                .resolve_raw_key(Some("tenant-a"))
                .unwrap()
                .unwrap()
                .as_slice(),
            b"tenant-a-secret-key"
        );
        // Unknown key_ref MUST fail closed (never fall back to default_key!)
        let err = provider.resolve_raw_key(Some("tenant-missing")).unwrap_err();
        assert_eq!(err.code, OrchErrorCode::Forbidden);

        // Empty --key-file rejected
        let tmp = TempDir::new().unwrap();
        let empty_key = tmp.path().join("empty.key");
        fs::write(&empty_key, "\n\r\n").unwrap();
        let err_empty = LocalKeyProvider::from_sources(Some(&empty_key), None)
            .err()
            .expect("empty key file must fail");
        assert_eq!(err_empty.code, OrchErrorCode::BadRequest);
    }
}
