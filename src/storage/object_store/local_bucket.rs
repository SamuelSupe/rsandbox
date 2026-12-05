use crate::error::{ErrorCode, Result, SandboxError};
use crate::storage::object_store::{
    ObjectMeta, ObjectStore, default_list_prefixes, normalize_list_prefix, normalize_object_key,
    strip_store_prefix,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const ETAG_CACHE_MAX_ENTRIES: usize = 4096;

struct StagedTempGuard(Option<PathBuf>);

impl Drop for StagedTempGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct FileEtagSig {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
}

impl FileEtagSig {
    fn from_meta(m: &fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        }
    }
}

pub struct LocalBucketStore {
    root: PathBuf,
    prefix: String,
    etag_cache: Mutex<HashMap<PathBuf, (FileEtagSig, String)>>,
}

impl LocalBucketStore {
    pub fn new(root: PathBuf, prefix: String) -> Result<Self> {
        fs::create_dir_all(&root)
            .map_err(|e| SandboxError::io(format!("init file:// bucket {}", root.display()), e))?;
        Ok(Self {
            root,
            prefix,
            etag_cache: Mutex::new(HashMap::new()),
        })
    }

    fn cache_etag(&self, path: &Path, meta: &fs::Metadata, etag: String) {
        let mut cache = self.etag_cache.lock().unwrap_or_else(|e| e.into_inner());
        if cache.len() >= ETAG_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(path.to_path_buf(), (FileEtagSig::from_meta(meta), etag));
    }

    fn lookup_cached_etag(&self, path: &Path, meta: &fs::Metadata) -> Option<String> {
        let sig = FileEtagSig::from_meta(meta);
        let cache = self.etag_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache
            .get(path)
            .filter(|(cached_sig, _)| *cached_sig == sig)
            .map(|(_, etag)| etag.clone())
    }

    fn key_to_fs_path(&self, key: &str) -> Result<(String, PathBuf)> {
        let full_key = normalize_object_key(&self.prefix, key)?;
        if full_key.is_empty() {
            return Err(SandboxError::invalid_arg("object key cannot be empty"));
        }
        let mut p = self.root.clone();
        for seg in full_key.split('/') {
            p.push(seg);
        }
        Ok((full_key, p))
    }

    fn stage_bytes_temp(&self, path: &Path, body: &[u8]) -> Result<PathBuf> {
        for attempt in 0..2 {
            let parent = path.parent().unwrap_or(&self.root);
            fs::create_dir_all(parent)?;
            let tmp_res = tempfile::Builder::new()
                .prefix(".objtmp_")
                .tempfile_in(parent);
            let mut tmp = match tmp_res {
                Ok(t) => t,
                Err(e) if attempt == 0 && e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if let Err(e) = std::io::Write::write_all(tmp.as_file_mut(), body) {
                if attempt == 0 && e.kind() == ErrorKind::NotFound {
                    continue;
                }
                return Err(e.into());
            }
            let (_file, kept_path) = tmp.keep().map_err(|e| e.error)?;
            return Ok(kept_path);
        }
        unreachable!()
    }

    fn stage_file_temp(
        &self,
        path: &Path,
        local_path: &Path,
        known_sha256: Option<&str>,
    ) -> Result<(PathBuf, u64, String)> {
        for attempt in 0..2 {
            let parent = path.parent().unwrap_or(&self.root);
            fs::create_dir_all(parent)?;
            let tmp_res = tempfile::Builder::new()
                .prefix(".objtmp_")
                .tempfile_in(parent);
            let mut tmp = match tmp_res {
                Ok(t) => t,
                Err(e) if attempt == 0 && e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let copy_res: std::io::Result<(u64, String)> = (|| {
                if let Some(sha) = known_sha256 {
                    let mut src = fs::File::open(local_path)?;
                    let size = std::io::copy(&mut src, tmp.as_file_mut())?;
                    Ok((size, sha.to_string()))
                } else {
                    let src = fs::File::open(local_path)?;
                    let mut hr = crate::crypto::HashingReader::new(src);
                    let mut bw = std::io::BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
                    let size = std::io::copy(&mut hr, &mut bw)?;
                    std::io::Write::flush(&mut bw)?;
                    let (_, sha) = hr.finalize_hex();
                    Ok((size, sha))
                }
            })();
            match copy_res {
                Ok((size, sha)) => {
                    let (_file, kept_path) = tmp.keep().map_err(|e| e.error)?;
                    return Ok((kept_path, size, sha));
                }
                Err(e) => {
                    if attempt == 0 && e.kind() == ErrorKind::NotFound && local_path.exists() {
                        continue;
                    }
                    return Err(e.into());
                }
            }
        }
        unreachable!()
    }

    fn commit_temp_rename(tmp: &Path, path: &Path) -> Result<()> {
        for attempt in 0..2 {
            match fs::rename(tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) if attempt == 0 && e.kind() == ErrorKind::NotFound => {
                    if let Some(parent) = path.parent() {
                        fs::create_dir_all(parent)?;
                    }
                }
                Err(e) => {
                    let _ = fs::remove_file(tmp);
                    return Err(e.into());
                }
            }
        }
        unreachable!()
    }

    fn write_bytes_atomic(&self, path: &Path, body: &[u8]) -> Result<()> {
        let tmp = self.stage_bytes_temp(path, body)?;
        Self::commit_temp_rename(&tmp, path)
    }

    fn write_file_atomic(
        &self,
        path: &Path,
        local_path: &Path,
        known_sha256: Option<&str>,
    ) -> Result<(u64, String)> {
        let (tmp, size, sha) = self.stage_file_temp(path, local_path, known_sha256)?;
        Self::commit_temp_rename(&tmp, path)?;
        Ok((size, sha))
    }
}

impl ObjectStore for LocalBucketStore {
    fn backend_kind(&self) -> &'static str {
        "file"
    }

    fn describe_uri(&self) -> String {
        if self.prefix.is_empty() {
            format!("file://{}", self.root.display())
        } else {
            format!("file://{}/{}", self.root.display(), self.prefix)
        }
    }

    fn put(&self, key: &str, body: &[u8], _content_type: Option<&str>) -> Result<ObjectMeta> {
        let (_, path) = self.key_to_fs_path(key)?;
        self.write_bytes_atomic(&path, body)?;

        let etag = hex::encode(Sha256::digest(body));
        if let Ok(m) = fs::symlink_metadata(&path) {
            self.cache_etag(&path, &m, etag.clone());
        }
        Ok(ObjectMeta {
            key: key.trim_matches('/').to_string(),
            size: body.len() as u64,
            etag: Some(etag),
        })
    }

    fn put_conditional(&self, key: &str, body: &[u8], etag: Option<&str>) -> Result<ObjectMeta> {
        let (_, path) = self.key_to_fs_path(key)?;
        // Stage temp file and compute SHA-256 BEFORE taking the global CAS lock so I/O never
        // blocks unrelated concurrent conditional writes.
        let new_etag = hex::encode(Sha256::digest(body));
        let mut tmp_guard = StagedTempGuard(Some(self.stage_bytes_temp(&path, body)?));
        let _guard =
            crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        if self.head(key)?.and_then(|m| m.etag).as_deref() != etag {
            return Err(SandboxError::new(
                crate::error::ErrorCode::SyncConflict,
                "object changed during publication",
            ));
        }
        let tmp = tmp_guard.0.take().expect("staged temp present");
        Self::commit_temp_rename(&tmp, &path)?;
        if let Ok(m) = fs::symlink_metadata(&path) {
            self.cache_etag(&path, &m, new_etag.clone());
        }
        Ok(ObjectMeta {
            key: key.trim_matches('/').to_string(),
            size: body.len() as u64,
            etag: Some(new_etag),
        })
    }

    fn put_file_conditional(
        &self,
        key: &str,
        path: &Path,
        expected: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.put_file_conditional_with_sha256(key, path, expected, None)
    }

    fn put_file_conditional_with_sha256(
        &self,
        key: &str,
        local_path: &Path,
        expected: Option<&str>,
        known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        let (_, dst_path) = self.key_to_fs_path(key)?;
        // Copy and hash into sibling temp file AND pre-warm existing ETag cache BEFORE taking
        // `.rsandbox-cas.lock` so full-file hashing never stalls other sandboxes under the global lock.
        let (tmp, size, etag) = self.stage_file_temp(&dst_path, local_path, known_sha256)?;
        let _ = self.head(key);
        let mut tmp_guard = StagedTempGuard(Some(tmp));
        let _guard =
            crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        if self.head(key)?.and_then(|m| m.etag).as_deref() != expected {
            return Err(SandboxError::new(
                crate::error::ErrorCode::SyncConflict,
                "volume changed during write",
            ));
        }
        let tmp = tmp_guard.0.take().expect("staged temp present");
        Self::commit_temp_rename(&tmp, &dst_path)?;
        if let Ok(m) = fs::symlink_metadata(&dst_path) {
            self.cache_etag(&dst_path, &m, etag.clone());
        }
        Ok(ObjectMeta {
            key: key.trim_matches('/').to_string(),
            size,
            etag: Some(etag),
        })
    }

    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> {
        let _guard =
            crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        if self.head(key)?.and_then(|m| m.etag).as_deref() != Some(expected) {
            return Err(SandboxError::new(
                crate::error::ErrorCode::SyncConflict,
                "volume changed during delete",
            ));
        }
        self.delete(key)
    }

    fn put_file(&self, key: &str, local_path: &Path) -> Result<ObjectMeta> {
        self.put_file_with_sha256(key, local_path, None)
    }

    fn put_file_with_sha256(
        &self,
        key: &str,
        local_path: &Path,
        known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        let (_, path) = self.key_to_fs_path(key)?;
        let (size, etag) = self.write_file_atomic(&path, local_path, known_sha256)?;
        if let Ok(m) = fs::symlink_metadata(&path) {
            self.cache_etag(&path, &m, etag.clone());
        }
        Ok(ObjectMeta {
            key: key.trim_matches('/').to_string(),
            size,
            etag: Some(etag),
        })
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (_, path) = self.key_to_fs_path(key)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::NotFound | ErrorKind::IsADirectory | ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        let Some(bytes) = self.get(key)? else {
            return Ok(None);
        };
        let etag = hex::encode(Sha256::digest(&bytes));
        Ok(Some((bytes, Some(etag))))
    }

    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool> {
        let (_, path) = self.key_to_fs_path(key)?;
        let mut src = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::NotFound | ErrorKind::IsADirectory | ErrorKind::NotADirectory
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e.into()),
        };
        if !src.metadata()?.is_file() {
            return Ok(false);
        }
        let parent = local_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".rsbx_get_")
            .tempfile_in(parent)?;
        std::io::copy(&mut src, tmp.as_file_mut())?;
        tmp.persist(local_path).map_err(|e| e.error)?;
        Ok(true)
    }

    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let (_, path) = self.key_to_fs_path(key)?;
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::NotFound | ErrorKind::IsADirectory | ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Ok(None);
        }
        let size = meta.len();
        let etag = if let Some(cached) = self.lookup_cached_etag(&path, &meta) {
            cached
        } else {
            let computed = crate::crypto::sha256_reader(file)?;
            self.cache_etag(&path, &meta, computed.clone());
            computed
        };
        Ok(Some(ObjectMeta {
            key: key.trim_matches('/').to_string(),
            size,
            etag: Some(etag),
        }))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let (_, path) = self.key_to_fs_path(key)?;
        self.etag_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&path);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    crate::storage::prune_empty_dirs(&self.root, parent);
                }
                Ok(())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::NotFound | ErrorKind::IsADirectory | ErrorKind::NotADirectory
                ) =>
            {
                Ok(())
            }
            Err(e) if path.is_dir() => {
                let _ = e;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let full_prefix = normalize_list_prefix(&self.prefix, prefix)?;
        let mut all = Vec::new();
        if !self.root.exists() {
            return Ok(all);
        }
        let start_dir = if let Some((dir_part, _)) = full_prefix.rsplit_once('/') {
            if dir_part.is_empty() {
                self.root.clone()
            } else {
                let mut d = self.root.clone();
                for seg in dir_part.split('/') {
                    if !seg.is_empty() {
                        d.push(seg);
                    }
                }
                if !d.is_dir() {
                    return Ok(all);
                }
                d
            }
        } else {
            self.root.clone()
        };
        walk_files(&self.root, &start_dir, &self.prefix, &full_prefix, &mut all)?;
        all.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(all)
    }

    fn list_prefixes(&self, prefix: &str, delimiter: &str) -> Result<Vec<String>> {
        let full_prefix = normalize_list_prefix(&self.prefix, prefix)?;
        if delimiter == "/" && (full_prefix.is_empty() || full_prefix.ends_with('/')) {
            let mut dir = self.root.clone();
            for seg in full_prefix.trim_end_matches('/').split('/') {
                if !seg.is_empty() {
                    dir.push(seg);
                }
            }
            let rd = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        e.to_string(),
                    ));
                }
            };
            let logical_prefix = strip_store_prefix(&self.prefix, &full_prefix).unwrap_or_default();
            let mut out = BTreeSet::new();
            for entry in rd {
                let entry = entry?;
                let fname = entry.file_name();
                let fname_str = fname.to_string_lossy();
                if fname_str.contains(".objtmp_") || fname_str == ".rsandbox-cas.lock" {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(entry.path())
                    && meta.is_dir()
                {
                    out.insert(format!("{logical_prefix}{fname_str}/"));
                }
            }
            return Ok(out.into_iter().collect());
        }
        default_list_prefixes(self, prefix, delimiter)
    }
}

fn walk_files(
    root: &Path,
    cur: &Path,
    store_prefix: &str,
    filter_full_prefix: &str,
    out: &mut Vec<ObjectMeta>,
) -> Result<()> {
    let entries = match fs::read_dir(cur) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SandboxError::new(ErrorCode::ObjectStoreError, e.to_string())),
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if fname_str.starts_with(".objtmp_")
            || fname_str.contains(".objtmp_")
            || fname_str == ".rsandbox-cas.lock"
        {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if meta.is_dir() {
            walk_files(root, &path, store_prefix, filter_full_prefix, out)?;
        } else if meta.is_file() {
            let rel = crate::storage::rel_to_str(path.strip_prefix(root).unwrap_or(&path))?;
            if rel.starts_with(filter_full_prefix)
                && let Some(logical_key) = strip_store_prefix(store_prefix, &rel)
            {
                out.push(ObjectMeta {
                    key: logical_key,
                    size: meta.len(),
                    etag: None,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::sync::SyncEngine;

    #[test]
    fn list_and_delete_preserve_directory_prefix_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let store = LocalBucketStore::new(tmp.path().to_path_buf(), String::new()).unwrap();
        store.put("sandboxes/sbx_1/workspace/a.txt", b"one", None).unwrap();
        store.put("sandboxes/sbx_10/workspace/b.txt", b"ten", None).unwrap();

        let listed = store.list("sandboxes/sbx_1/").unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].key, "sandboxes/sbx_1/workspace/a.txt");

        let deleted = SyncEngine::delete_remote_sandbox("sbx_1", None, &store).unwrap();
        assert_eq!(deleted, 1);
        assert!(store.get("sandboxes/sbx_1/workspace/a.txt").unwrap().is_none());
        assert_eq!(
            store.get("sandboxes/sbx_10/workspace/b.txt").unwrap().as_deref(),
            Some(&b"ten"[..]),
            "deleting sbx_1 must NEVER delete sibling sbx_10!"
        );

        // Tenant/store prefix boundary: store prefix "tenant" must not list "tenant2/..."
        let t1 = LocalBucketStore::new(tmp.path().to_path_buf(), "tenant".to_string()).unwrap();
        let t2 = LocalBucketStore::new(tmp.path().to_path_buf(), "tenant2".to_string()).unwrap();
        t1.put("k1", b"v1", None).unwrap();
        t2.put("k2", b"v2", None).unwrap();
        let t1_all = t1.list("").unwrap();
        assert_eq!(t1_all.len(), 1);
        assert_eq!(t1_all[0].key, "k1");
    }
}
