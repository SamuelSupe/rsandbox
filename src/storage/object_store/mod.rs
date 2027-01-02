pub mod local_bucket;
pub mod s3;
pub mod sync;
pub mod volume_write;

use crate::config::{ObjectStoreBackendConfig, S3ConnectionConfig};
use crate::crypto::HashingWriter;
use crate::error::{Result, SandboxError};
use std::collections::BTreeSet;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ObjectMeta { pub key: String, pub size: u64, pub etag: Option<String> }

/// Streams `reader` into `dst` while computing its SHA-256 digest and byte count in a single pass.
pub(crate) fn copy_reader_and_sha256<R: std::io::Read, W: Write>(mut reader: R, dst: W) -> Result<(u64, String)> {
    let mut hw = HashingWriter::new(BufWriter::with_capacity(64 * 1024, dst));
    std::io::copy(&mut reader, &mut hw)?;
    hw.flush()?;
    let (_, size, sha256) = hw.into_inner_and_hex();
    Ok((size, sha256))
}

/// Streams `src` (opened with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, lifting `0o400` safely on
/// `EACCES`) into `dst` while computing its SHA-256 digest and byte count in a single pass (`ST-03`).
pub(crate) fn copy_file_and_sha256<W: Write>(src: &Path, dst: W) -> Result<(u64, String)> {
    let reader = crate::storage::confined::open_host_regular_file_nofollow_lifting_mode(src)?;
    copy_reader_and_sha256(reader, dst)
}

pub trait ObjectStore: Send + Sync {
    fn backend_kind(&self) -> &'static str;
    fn describe_uri(&self) -> String;
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta>;
    /// Publishes only if the existing ETag matches, or the key is absent for None.
    fn put_conditional(&self, _key: &str, _body: &[u8], _etag: Option<&str>) -> Result<ObjectMeta> {
        Err(SandboxError::obj_store("backend does not support conditional publication"))
    }
    fn put_file_conditional(&self, _key: &str, _path: &Path, _expected: Option<&str>) -> Result<ObjectMeta> {
        Err(SandboxError::obj_store("backend does not support conditional file publication"))
    }
    fn put_file_conditional_with_sha256(&self, key: &str, path: &Path, expected: Option<&str>, _known_sha256: Option<&str>) -> Result<ObjectMeta> {
        self.put_file_conditional(key, path, expected)
    }
    fn supports_conditional_delete(&self) -> Result<bool> { Ok(true) }
    fn delete_conditional(&self, _key: &str, _expected: &str) -> Result<()> {
        Err(SandboxError::obj_store("backend does not support conditional deletion"))
    }
    fn put_file(&self, key: &str, local_path: &Path) -> Result<ObjectMeta>;
    fn put_file_with_sha256(&self, key: &str, local_path: &Path, _known_sha256: Option<&str>) -> Result<ObjectMeta> {
        self.put_file(key, local_path)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        let etag = self.head(key)?.and_then(|m| m.etag);
        Ok(self.get(key)?.map(|b| (b, etag)))
    }
    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool>;
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>>;
    fn delete(&self, key: &str) -> Result<()>;
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>>;
    fn list_prefixes(&self, prefix: &str, delimiter: &str) -> Result<Vec<String>> { default_list_prefixes(self, prefix, delimiter) }
}

pub(crate) fn default_list_prefixes<S: ObjectStore + ?Sized>(store: &S, prefix: &str, delimiter: &str) -> Result<Vec<String>> {
    let (norm_prefix, mut seen) = (prefix.trim_start_matches('/'), BTreeSet::new());
    for obj in store.list(prefix)? {
        if let Some(rest) = obj.key.strip_prefix(norm_prefix) && let Some((seg, _)) = rest.split_once(delimiter) && !seg.is_empty() {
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
    parse_object_store_config_with_session(
        store_url, s3_endpoint, s3_region, s3_access_key, s3_secret_key, None, s3_path_style,
    )
}

pub(crate) fn validate_s3_bucket(bucket: &str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > 255
        || bucket.starts_with('.')
        || bucket.ends_with('.')
        || bucket.contains("..")
        || !bucket.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::invalid_arg(format!(
            "invalid S3 bucket name '{bucket}': only ASCII alphanumeric, '-', '_', and '.' are allowed"
        )));
    }
    Ok(())
}

pub(crate) fn validate_s3_region(region: &str) -> Result<()> {
    if region.is_empty()
        || region.len() > 64
        || region.starts_with('-')
        || region.ends_with('-')
        || !region.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SandboxError::invalid_arg(format!(
            "invalid S3 region '{region}': only ASCII alphanumeric, '-', and '_' are allowed"
        )));
    }
    Ok(())
}

pub fn parse_object_store_config_with_session(
    store_url: &str,
    s3_endpoint: Option<String>,
    s3_region: String,
    s3_access_key: Option<String>,
    s3_secret_key: Option<String>,
    s3_session_token: Option<String>,
    s3_path_style: bool,
) -> Result<ObjectStoreBackendConfig> {
    let trimmed = store_url.trim();
    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() || !rest.starts_with('/') {
            return Err(SandboxError::invalid_arg(format!("file:// store URL must use an absolute path (got '{trimmed}')")));
        }
        return Ok(ObjectStoreBackendConfig::LocalBucket { root: PathBuf::from(rest), prefix: String::new() });
    }
    if let Some(rest) = trimmed.strip_prefix("s3://") {
        if rest.starts_with('/') {
            return Err(SandboxError::invalid_arg("s3:// URL must specify a non-empty bucket name before '/' (e.g. s3://my-bucket/prefix)"));
        }
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() {
            return Err(SandboxError::invalid_arg("s3:// URL must specify a bucket name (e.g. s3://my-bucket/prefix)"));
        }
        let (bucket, prefix) = rest.split_once('/').map_or_else(|| (rest.to_string(), String::new()), |(b, p)| (b.to_string(), p.trim_matches('/').to_string()));
        validate_s3_bucket(&bucket)?;
        validate_s3_region(&s3_region)?;
        if let Some(ref ep) = s3_endpoint {
            s3::validate_s3_endpoint_url(ep)?;
        }
        let access_key = s3_access_key.or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok()).unwrap_or_default();
        let secret_key = s3_secret_key.or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok()).unwrap_or_default();
        if access_key.is_empty() || secret_key.is_empty() {
            return Err(SandboxError::invalid_arg("S3 credentials missing: set RSANDBOX_S3_ACCESS_KEY / RSANDBOX_S3_SECRET_KEY (or AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY)"));
        }
        let session_token = s3_session_token
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok().filter(|s| !s.is_empty()));
        return Ok(ObjectStoreBackendConfig::S3(S3ConnectionConfig {
            bucket, prefix, endpoint: s3_endpoint, region: s3_region, access_key, secret_key, session_token, path_style: s3_path_style,
        }));
    }
    Err(SandboxError::invalid_arg(format!("unsupported --store-url scheme in '{trimmed}' (supported: s3://..., file:///...)")))
}

pub fn build_object_store(cfg: &ObjectStoreBackendConfig) -> Result<Box<dyn ObjectStore>> {
    build_object_store_with_s3_provider(cfg, None)
}

pub fn build_object_store_with_s3_provider(
    cfg: &ObjectStoreBackendConfig,
    s3_creds_provider: Option<crate::config::S3CredentialsProvider>,
) -> Result<Box<dyn ObjectStore>> {
    match cfg {
        ObjectStoreBackendConfig::LocalBucket { root, prefix } => Ok(Box::new(local_bucket::LocalBucketStore::new(root.clone(), prefix.clone())?)),
        ObjectStoreBackendConfig::S3(s3_cfg) => Ok(Box::new(s3::S3ObjectStore::new_with_credentials_provider(s3_cfg.clone(), s3_creds_provider)?)),
    }
}

fn validate_key_segments(raw: &str, trimmed: &str, label: &str) -> Result<()> {
    if raw.contains('\0') { return Err(SandboxError::invalid_arg(format!("{label} contains NUL"))); }
    if trimmed.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(SandboxError::path_escape(format!("invalid segment in {label} '{raw}'")));
    }
    Ok(())
}

pub(crate) fn normalize_object_key(prefix: &str, key: &str) -> Result<String> {
    let (k, p) = (key.trim_matches('/'), prefix.trim_matches('/'));
    validate_key_segments(key, k, "object key")?;
    Ok(match (p.is_empty(), k.is_empty()) {
        (true, _) => k.to_string(),
        (false, true) => p.to_string(),
        (false, false) => format!("{p}/{k}"),
    })
}

/// Normalizes an S3 object key while preserving trailing slashes (folder markers like `dir/`)
/// and interior consecutive slashes (`a//b`) so distinct S3 object keys never alias.
pub(crate) fn normalize_s3_object_key(prefix: &str, key: &str) -> Result<String> {
    let (k, p) = (key.trim_start_matches('/'), prefix.trim_matches('/'));
    validate_key_segments(key, k, "object key")?;
    Ok(match (p.is_empty(), k.is_empty()) {
        (true, _) => k.to_string(),
        (false, true) => p.to_string(),
        (false, false) => format!("{p}/{k}"),
    })
}

/// Normalizes an object listing prefix while preserving trailing directory boundaries (`/`).
pub(crate) fn normalize_list_prefix(prefix: &str, key_prefix: &str) -> Result<String> {
    let (trailing_slash, trimmed, p) = (key_prefix.ends_with('/'), key_prefix.trim_matches('/'), prefix.trim_matches('/'));
    validate_key_segments(key_prefix, trimmed, "object key prefix")?;
    let mut out = match (p.is_empty(), trimmed.is_empty()) {
        (true, _) => trimmed.to_string(),
        (false, true) => format!("{p}/"),
        (false, false) => format!("{p}/{trimmed}"),
    };
    if trailing_slash && !trimmed.is_empty() { out.push('/'); }
    Ok(out)
}

pub(crate) fn strip_store_prefix(prefix: &str, full_key: &str) -> Option<String> {
    let p = prefix.trim_matches('/');
    if p.is_empty() { Some(full_key.trim_start_matches('/').to_string()) } else { full_key.strip_prefix(&format!("{p}/")).map(str::to_string) }
}
