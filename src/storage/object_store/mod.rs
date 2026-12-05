pub mod local_bucket;
pub mod s3;
pub mod sync;
pub mod volume_write;

use crate::config::{ObjectStoreBackendConfig, S3ConnectionConfig};
use crate::crypto::HashingWriter;
use crate::error::{ErrorCode, Result, SandboxError};
use std::collections::BTreeSet;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ObjectMeta {
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
}

/// Streams `src` into `dst` while computing its SHA-256 digest and byte count in a single pass.
pub(crate) fn copy_file_and_sha256<W: Write>(src: &Path, dst: W) -> Result<(u64, String)> {
    let mut reader = std::fs::File::open(src)?;
    let mut hw = HashingWriter::new(BufWriter::with_capacity(64 * 1024, dst));
    std::io::copy(&mut reader, &mut hw)?;
    hw.flush()?;
    let (_, size, sha256) = hw.into_inner_and_hex();
    Ok((size, sha256))
}

pub trait ObjectStore: Send + Sync {
    fn backend_kind(&self) -> &'static str;
    fn describe_uri(&self) -> String;
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta>;
    /// Publishes only if the existing ETag matches, or the key is absent for None.
    fn put_conditional(&self, _key: &str, _body: &[u8], _etag: Option<&str>) -> Result<ObjectMeta> {
        Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            "backend does not support conditional publication",
        ))
    }
    fn put_file_conditional(
        &self,
        _key: &str,
        _path: &Path,
        _expected: Option<&str>,
    ) -> Result<ObjectMeta> {
        Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            "backend does not support conditional file publication",
        ))
    }
    /// Variant of [`Self::put_file_conditional`] accepting an already-computed SHA-256 digest
    /// to avoid redundantly re-hashing the local file.
    fn put_file_conditional_with_sha256(
        &self,
        key: &str,
        path: &Path,
        expected: Option<&str>,
        _known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.put_file_conditional(key, path, expected)
    }
    /// Reports whether this backend enforces `If-Match` on `delete_conditional`.
    fn supports_conditional_delete(&self) -> Result<bool> {
        Ok(true)
    }
    fn delete_conditional(&self, _key: &str, _expected: &str) -> Result<()> {
        Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            "backend does not support conditional deletion",
        ))
    }
    fn put_file(&self, key: &str, local_path: &Path) -> Result<ObjectMeta>;
    /// Variant of [`Self::put_file`] accepting an already-computed SHA-256 digest
    /// to avoid redundantly re-hashing the local file.
    fn put_file_with_sha256(
        &self,
        key: &str,
        local_path: &Path,
        _known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.put_file(key, local_path)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    /// Atomically reads an object's bytes along with its ETag in a single round-trip when supported.
    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        let etag = self.head(key)?.and_then(|m| m.etag);
        Ok(self.get(key)?.map(|b| (b, etag)))
    }
    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool>;
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>>;
    fn delete(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>>;
    /// Lists unique delimited prefixes directly under `prefix` (e.g. `list_prefixes("sandboxes/", "/")`
    /// returns `["sandboxes/sbx_1/", ...]`), avoiding full recursive object scans when supported.
    fn list_prefixes(&self, prefix: &str, delimiter: &str) -> Result<Vec<String>> {
        default_list_prefixes(self, prefix, delimiter)
    }
}

pub(crate) fn default_list_prefixes<S: ObjectStore + ?Sized>(
    store: &S,
    prefix: &str,
    delimiter: &str,
) -> Result<Vec<String>> {
    let norm_prefix = prefix.trim_start_matches('/');
    let mut seen = BTreeSet::new();
    for obj in store.list(prefix)? {
        if let Some(rest) = obj.key.strip_prefix(norm_prefix)
            && let Some((seg, _)) = rest.split_once(delimiter)
            && !seg.is_empty()
        {
            seen.insert(format!("{norm_prefix}{seg}{delimiter}"));
        }
    }
    Ok(seen.into_iter().collect())
}

pub fn parse_object_store_config(
    store_url: &str,
    s3_endpoint: Option<String>,
    s3_region: String,
    s3_access_key: Option<String>,
    s3_secret_key: Option<String>,
    s3_path_style: bool,
) -> Result<ObjectStoreBackendConfig> {
    let trimmed = store_url.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() || !rest.starts_with('/') {
            return Err(SandboxError::invalid_arg(format!(
                "file:// store URL must use an absolute path (got '{trimmed}')"
            )));
        }
        return Ok(ObjectStoreBackendConfig::LocalBucket {
            root: PathBuf::from(rest),
            prefix: String::new(),
        });
    }

    if let Some(rest) = trimmed.strip_prefix("s3://") {
        let rest = rest.trim_matches('/');
        if rest.is_empty() {
            return Err(SandboxError::invalid_arg(
                "s3:// URL must specify a bucket name (e.g. s3://my-bucket/prefix)",
            ));
        }
        let (bucket, prefix) = match rest.split_once('/') {
            Some((b, p)) => (b.to_string(), p.trim_matches('/').to_string()),
            None => (rest.to_string(), String::new()),
        };

        let access_key = s3_access_key
            .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
            .unwrap_or_default();
        let secret_key = s3_secret_key
            .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
            .unwrap_or_default();
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(SandboxError::invalid_arg(
                "S3 credentials missing: set RSANDBOX_S3_ACCESS_KEY / RSANDBOX_S3_SECRET_KEY (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)",
            ));
        }
        let session_token = std::env::var("AWS_SESSION_TOKEN").ok().filter(|s| !s.is_empty());

        return Ok(ObjectStoreBackendConfig::S3(S3ConnectionConfig {
            bucket,
            prefix,
            endpoint: s3_endpoint,
            region: s3_region,
            access_key,
            secret_key,
            session_token,
            path_style: s3_path_style,
        }));
    }

    Err(SandboxError::new(
        ErrorCode::InvalidArgument,
        format!("unsupported --store-url scheme in '{trimmed}' (supported: s3://..., file:///...)"),
    ))
}

pub fn build_object_store(cfg: &ObjectStoreBackendConfig) -> Result<Box<dyn ObjectStore>> {
    match cfg {
        ObjectStoreBackendConfig::LocalBucket { root, prefix } => Ok(Box::new(
            local_bucket::LocalBucketStore::new(root.clone(), prefix.clone())?,
        )),
        ObjectStoreBackendConfig::S3(s3_cfg) => Ok(Box::new(s3::S3ObjectStore::new(s3_cfg.clone())?)),
    }
}

pub(crate) fn normalize_object_key(prefix: &str, key: &str) -> Result<String> {
    let k = key.trim_matches('/');
    if k.contains('\0') {
        return Err(SandboxError::invalid_arg("object key contains NUL"));
    }
    for seg in k.split('/') {
        if seg == ".." || seg == "." {
            return Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!("invalid segment in object key '{key}'"),
            ));
        }
    }
    if prefix.is_empty() {
        Ok(k.to_string())
    } else if k.is_empty() {
        Ok(prefix.trim_matches('/').to_string())
    } else {
        Ok(format!("{}/{k}", prefix.trim_matches('/')))
    }
}

/// Normalizes an object listing prefix while preserving trailing directory boundaries (`/`).
/// Also appends `/` after a non-empty store prefix when `key_prefix` is empty so tenant/store
/// prefixes cannot match sibling prefixes (e.g. `tenant/` vs `tenant2/`).
pub(crate) fn normalize_list_prefix(prefix: &str, key_prefix: &str) -> Result<String> {
    if key_prefix.contains('\0') {
        return Err(SandboxError::invalid_arg("object key prefix contains NUL"));
    }
    let trailing_slash = key_prefix.ends_with('/');
    let trimmed = key_prefix.trim_matches('/');
    for seg in trimmed.split('/') {
        if seg == ".." || seg == "." {
            return Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!("invalid segment in object key prefix '{key_prefix}'"),
            ));
        }
    }
    let p = prefix.trim_matches('/');
    let mut out = if p.is_empty() {
        trimmed.to_string()
    } else if trimmed.is_empty() {
        format!("{p}/")
    } else {
        format!("{p}/{trimmed}")
    };
    if trailing_slash && !trimmed.is_empty() {
        out.push('/');
    }
    Ok(out)
}

pub(crate) fn strip_store_prefix(prefix: &str, full_key: &str) -> Option<String> {
    let p = prefix.trim_matches('/');
    if p.is_empty() {
        return Some(full_key.trim_start_matches('/').to_string());
    }
    let with_slash = format!("{p}/");
    full_key
        .strip_prefix(&with_slash)
        .map(|s| s.to_string())
}
