use crate::error::{Result, SandboxError};
use crate::storage::object_store::{ObjectMeta, ObjectStore, default_list_prefixes, normalize_list_prefix, normalize_object_key, strip_store_prefix};
use crate::util::lock_unpoisoned;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const ETAG_CACHE_MAX_ENTRIES: usize = 65_536;

struct StagedTempGuard(Option<PathBuf>);
impl Drop for StagedTempGuard {
    fn drop(&mut self) { if let Some(p) = self.0.take() { let _ = fs::remove_file(p); } }
}

#[derive(Clone, PartialEq, Eq)]
struct FileEtagSig { dev: u64, ino: u64, size: u64, mtime_sec: i64, mtime_nsec: i64, ctime_sec: i64, ctime_nsec: i64 }
impl FileEtagSig {
    fn from_meta(m: &fs::Metadata) -> Self {
        Self { dev: m.dev(), ino: m.ino(), size: m.len(), mtime_sec: m.mtime(), mtime_nsec: m.mtime_nsec(), ctime_sec: m.ctime(), ctime_nsec: m.ctime_nsec() }
    }
}

#[inline]
fn is_missing_io(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::IsADirectory | ErrorKind::NotADirectory)
}

pub struct LocalBucketStore {
    root: PathBuf,
    prefix: String,
    etag_cache: Mutex<HashMap<PathBuf, (FileEtagSig, String)>>,
}

impl LocalBucketStore {
    pub fn new(root: PathBuf, prefix: String) -> Result<Self> {
        fs::create_dir_all(&root).map_err(|e| SandboxError::io(format!("init file:// bucket {}", root.display()), e))?;
        Ok(Self { root, prefix, etag_cache: Mutex::new(HashMap::new()) })
    }

    fn cache_etag(&self, path: &Path, meta: &fs::Metadata, etag: String) {
        let mut cache = lock_unpoisoned(&self.etag_cache);
        if cache.len() >= ETAG_CACHE_MAX_ENTRIES {
            let (keep, mut seen) = (ETAG_CACHE_MAX_ENTRIES / 2, 0usize);
            cache.retain(|_, _| { seen += 1; seen <= keep });
        }
        cache.insert(path.to_path_buf(), (FileEtagSig::from_meta(meta), etag));
    }

    fn lookup_cached_etag(&self, path: &Path, meta: &fs::Metadata) -> Option<String> {
        let sig = FileEtagSig::from_meta(meta);
        lock_unpoisoned(&self.etag_cache).get(path).filter(|(s, _)| *s == sig).map(|(_, e)| e.clone())
    }

    fn key_to_fs_path(&self, key: &str) -> Result<(String, PathBuf)> {
        let full_key = normalize_object_key(&self.prefix, key)?;
        if full_key.is_empty() { return Err(SandboxError::invalid_arg("object key cannot be empty")); }
        let mut p = self.root.clone();
        for seg in full_key.split('/') { p.push(seg); }
        Ok((full_key, p))
    }

    fn stage_temp<T, F>(&self, path: &Path, can_retry_write: impl Fn() -> bool, mut write_fn: F) -> Result<(PathBuf, T)>
    where F: FnMut(&mut fs::File) -> std::io::Result<T> {
        let parent = path.parent().unwrap_or(&self.root);
        for attempt in 0..8 {
            if let Err(e) = fs::create_dir_all(parent) {
                if attempt < 7 && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::AlreadyExists) {
                    continue;
                }
                return Err(e.into());
            }
            let mut tmp = match tempfile::Builder::new().prefix(".objtmp_").tempfile_in(parent) {
                Ok(t) => t,
                Err(e) if attempt < 7 && matches!(e.kind(), ErrorKind::NotFound | ErrorKind::AlreadyExists) => continue,
                Err(e) => return Err(e.into()),
            };
            match write_fn(tmp.as_file_mut()) {
                Ok(val) => {
                    tmp.as_file().sync_data()?;
                    return Ok((tmp.keep().map_err(|e| e.error)?.1, val));
                }
                Err(e) if attempt < 7 && e.kind() == ErrorKind::NotFound && can_retry_write() => continue,
                Err(e) => return Err(e.into()),
            }
        }
        unreachable!()
    }

    fn stage_bytes_temp(&self, path: &Path, body: &[u8]) -> Result<PathBuf> {
        Ok(self.stage_temp(path, || true, |f| std::io::Write::write_all(f, body))?.0)
    }

    fn stage_file_temp(&self, path: &Path, local_path: &Path, known_sha256: Option<&str>) -> Result<(PathBuf, u64, String)> {
        let (kept, (size, sha)) = self.stage_temp(path, || local_path.exists(), |f| {
            let mut src = fs::File::open(local_path)?;
            if let Some(sha) = known_sha256 {
                Ok((std::io::copy(&mut src, f)?, sha.to_string()))
            } else {
                let (mut hr, mut bw) = (crate::crypto::HashingReader::new(src), std::io::BufWriter::with_capacity(64 * 1024, f));
                let size = std::io::copy(&mut hr, &mut bw)?;
                std::io::Write::flush(&mut bw)?;
                Ok((size, hr.finalize_hex().1))
            }
        })?;
        Ok((kept, size, sha))
    }

    fn commit_temp_rename(tmp: &Path, path: &Path) -> Result<()> {
        for attempt in 0..2 {
            match fs::rename(tmp, path) {
                Ok(()) => {
                    if let Some(parent) = path.parent() {
                        crate::storage::sync_dir(parent)?;
                    }
                    return Ok(());
                }
                Err(e) if attempt == 0 && e.kind() == ErrorKind::NotFound => {
                    if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
                }
                Err(e) => { let _ = fs::remove_file(tmp); return Err(e.into()); }
            }
        }
        unreachable!()
    }

    fn finish_commit(&self, key: &str, tmp: &Path, path: &Path, size: u64, etag: String) -> Result<ObjectMeta> {
        // Open our own staged temp inode BEFORE renaming so fstat always observes our inode
        // even if another concurrent put() overwrites `path` immediately after rename.
        let own_file = fs::File::open(tmp).ok();
        Self::commit_temp_rename(tmp, path)?;
        if let Some(f) = own_file && let Ok(m) = f.metadata() {
            self.cache_etag(path, &m, etag.clone());
        }
        Ok(ObjectMeta { key: key.trim_matches('/').to_string(), size, etag: Some(etag) })
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_conditional(
        &self, key: &str, dst_path: &Path, expected: Option<&str>, conflict_msg: &str,
        mut tmp_guard: StagedTempGuard, size: u64, etag: String,
    ) -> Result<ObjectMeta> {
        let _guard = crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        if self.head(key)?.and_then(|m| m.etag).as_deref() != expected {
            return Err(SandboxError::conflict(conflict_msg));
        }
        let tmp = tmp_guard.0.take().expect("staged temp present");
        self.finish_commit(key, &tmp, dst_path, size, etag)
    }

    fn delete_unlocked(&self, key: &str) -> Result<()> {
        let (_, path) = self.key_to_fs_path(key)?;
        lock_unpoisoned(&self.etag_cache).remove(&path);
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    let _ = crate::storage::sync_dir(parent);
                    crate::storage::prune_empty_dirs(&self.root, parent);
                }
                Ok(())
            }
            Err(e) if is_missing_io(&e) || path.is_dir() => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn open_regular(&self, key: &str) -> Result<Option<(PathBuf, fs::File, fs::Metadata)>> {
        let (_, path) = self.key_to_fs_path(key)?;
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if is_missing_io(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = file.metadata()?;
        Ok(meta.is_file().then_some((path, file, meta)))
    }
}

impl ObjectStore for LocalBucketStore {
    fn backend_kind(&self) -> &'static str { "file" }
    fn describe_uri(&self) -> String {
        if self.prefix.is_empty() { format!("file://{}", self.root.display()) } else { format!("file://{}/{}", self.root.display(), self.prefix) }
    }

    fn put(&self, key: &str, body: &[u8], _content_type: Option<&str>) -> Result<ObjectMeta> {
        let (_, path) = self.key_to_fs_path(key)?;
        let etag = hex::encode(Sha256::digest(body));
        let mut tmp_guard = StagedTempGuard(Some(self.stage_bytes_temp(&path, body)?));
        let _guard = crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        let tmp = tmp_guard.0.take().expect("staged temp present");
        self.finish_commit(key, &tmp, &path, body.len() as u64, etag)
    }

    fn put_conditional(&self, key: &str, body: &[u8], etag: Option<&str>) -> Result<ObjectMeta> {
        let (_, path) = self.key_to_fs_path(key)?;
        // Stage and hash BEFORE taking the global CAS lock so I/O never stalls concurrent writes.
        let new_etag = hex::encode(Sha256::digest(body));
        let tmp_guard = StagedTempGuard(Some(self.stage_bytes_temp(&path, body)?));
        self.commit_conditional(key, &path, etag, "object changed during publication", tmp_guard, body.len() as u64, new_etag)
    }

    fn put_file_conditional(&self, key: &str, path: &Path, expected: Option<&str>) -> Result<ObjectMeta> {
        self.put_file_conditional_with_sha256(key, path, expected, None)
    }

    fn put_file_conditional_with_sha256(&self, key: &str, local_path: &Path, expected: Option<&str>, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        let (_, dst_path) = self.key_to_fs_path(key)?;
        // Stage/hash and pre-warm ETag cache BEFORE taking `.rsandbox-cas.lock`.
        let (tmp, size, etag) = self.stage_file_temp(&dst_path, local_path, known_sha256)?;
        let _ = self.head(key);
        self.commit_conditional(key, &dst_path, expected, "volume changed during write", StagedTempGuard(Some(tmp)), size, etag)
    }

    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> {
        let _ = self.head(key);
        let _guard = crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        if self.head(key)?.and_then(|m| m.etag).as_deref() != Some(expected) {
            return Err(SandboxError::conflict("volume changed during delete"));
        }
        self.delete_unlocked(key)
    }

    fn put_file(&self, key: &str, local_path: &Path) -> Result<ObjectMeta> { self.put_file_with_sha256(key, local_path, None) }

    fn put_file_with_sha256(&self, key: &str, local_path: &Path, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        let (_, path) = self.key_to_fs_path(key)?;
        let (tmp, size, etag) = self.stage_file_temp(&path, local_path, known_sha256)?;
        let mut tmp_guard = StagedTempGuard(Some(tmp));
        let _guard = crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        let tmp = tmp_guard.0.take().expect("staged temp present");
        self.finish_commit(key, &tmp, &path, size, etag)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let (_, path) = self.key_to_fs_path(key)?;
        match fs::read(&path) { Ok(b) => Ok(Some(b)), Err(e) if is_missing_io(&e) => Ok(None), Err(e) => Err(e.into()) }
    }

    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        let Some((path, mut file, meta)) = self.open_regular(key)? else { return Ok(None) };
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        std::io::Read::read_to_end(&mut file, &mut bytes)?;
        let etag = self.lookup_cached_etag(&path, &meta).unwrap_or_else(|| {
            let computed = hex::encode(Sha256::digest(&bytes));
            self.cache_etag(&path, &meta, computed.clone());
            computed
        });
        Ok(Some((bytes, Some(etag))))
    }

    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool> {
        let Some((_, mut src, _)) = self.open_regular(key)? else { return Ok(false) };
        let parent = local_path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut tmp = tempfile::Builder::new().prefix(".rsbx_get_").tempfile_in(parent)?;
        std::io::copy(&mut src, tmp.as_file_mut())?;
        tmp.persist(local_path).map_err(|e| e.error)?;
        Ok(true)
    }

    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let Some((path, file, meta)) = self.open_regular(key)? else { return Ok(None) };
        let etag = match self.lookup_cached_etag(&path, &meta) {
            Some(cached) => cached,
            None => {
                let computed = crate::crypto::sha256_reader(file)?;
                self.cache_etag(&path, &meta, computed.clone());
                computed
            }
        };
        Ok(Some(ObjectMeta { key: key.trim_matches('/').to_string(), size: meta.len(), etag: Some(etag) }))
    }

    fn delete(&self, key: &str) -> Result<()> {
        let _guard = crate::storage::SandboxLock::exclusive_blocking(&self.root.join(".rsandbox-cas.lock"))?;
        self.delete_unlocked(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let (full_prefix, mut all) = (normalize_list_prefix(&self.prefix, prefix)?, Vec::new());
        if !self.root.exists() { return Ok(all); }
        let (start_dir, start_rel) = match full_prefix.rsplit_once('/') {
            Some((dir_part, _)) if !dir_part.is_empty() => {
                let mut d = self.root.clone();
                for seg in dir_part.split('/').filter(|s| !s.is_empty()) { d.push(seg); }
                if !d.is_dir() { return Ok(all); }
                (d, dir_part.to_string())
            }
            _ => (self.root.clone(), String::new()),
        };
        walk_files(&start_dir, &start_rel, &self.prefix, &full_prefix, &mut all)?;
        all.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(all)
    }

    fn list_prefixes(&self, prefix: &str, delimiter: &str) -> Result<Vec<String>> {
        let full_prefix = normalize_list_prefix(&self.prefix, prefix)?;
        if delimiter == "/" && (full_prefix.is_empty() || full_prefix.ends_with('/')) {
            let mut dir = self.root.clone();
            for seg in full_prefix.trim_end_matches('/').split('/').filter(|s| !s.is_empty()) { dir.push(seg); }
            let rd = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(SandboxError::obj_store(e.to_string())),
            };
            let logical_prefix = strip_store_prefix(&self.prefix, &full_prefix).unwrap_or_default();
            let mut out = BTreeSet::new();
            for entry in rd {
                let entry = entry?;
                let fname = entry.file_name();
                let s = fname.to_string_lossy();
                if s.contains(".objtmp_") || s == ".rsandbox-cas.lock" { continue; }
                if fs::symlink_metadata(entry.path()).is_ok_and(|m| m.is_dir()) { out.insert(format!("{logical_prefix}{s}/")); }
            }
            return Ok(out.into_iter().collect());
        }
        default_list_prefixes(self, prefix, delimiter)
    }
}

#[inline]
pub(crate) fn dir_can_match_prefix(dir_rel: &str, filter_full_prefix: &str) -> bool {
    if filter_full_prefix.is_empty() || dir_rel.is_empty() { return true; }
    if filter_full_prefix.len() <= dir_rel.len() { dir_rel.starts_with(filter_full_prefix) }
    else { filter_full_prefix.starts_with(dir_rel) && filter_full_prefix.as_bytes().get(dir_rel.len()) == Some(&b'/') }
}

fn walk_files(cur: &Path, cur_rel: &str, store_prefix: &str, filter_full_prefix: &str, out: &mut Vec<ObjectMeta>) -> Result<()> {
    let entries = match fs::read_dir(cur) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(SandboxError::obj_store(e.to_string())),
    };
    for entry in entries {
        let entry = match entry { Ok(e) => e, Err(e) if e.kind() == ErrorKind::NotFound => continue, Err(e) => return Err(e.into()) };
        let fname = entry.file_name();
        let s = fname.to_string_lossy();
        if s.contains(".objtmp_") || s == ".rsandbox-cas.lock" { continue; }
        let child_rel = if cur_rel.is_empty() { s.into_owned() } else { format!("{cur_rel}/{s}") };
        let ft = match entry.file_type() { Ok(ft) => ft, Err(e) if e.kind() == ErrorKind::NotFound => continue, Err(e) => return Err(e.into()) };
        if ft.is_dir() {
            if dir_can_match_prefix(&child_rel, filter_full_prefix) {
                walk_files(&entry.path(), &child_rel, store_prefix, filter_full_prefix, out)?;
            }
        } else if ft.is_file() && child_rel.starts_with(filter_full_prefix) && let Some(logical_key) = strip_store_prefix(store_prefix, &child_rel) {
            match fs::symlink_metadata(entry.path()) {
                Ok(m) if m.is_file() => out.push(ObjectMeta { key: logical_key, size: m.len(), etag: None }),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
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
        assert_eq!((listed.len(), listed[0].key.as_str()), (1, "sandboxes/sbx_1/workspace/a.txt"));
        assert_eq!(SyncEngine::delete_remote_sandbox("sbx_1", None, &store).unwrap(), 1);
        assert!(store.get("sandboxes/sbx_1/workspace/a.txt").unwrap().is_none());
        assert_eq!(store.get("sandboxes/sbx_10/workspace/b.txt").unwrap().as_deref(), Some(&b"ten"[..]));

        let t1 = LocalBucketStore::new(tmp.path().to_path_buf(), "tenant".into()).unwrap();
        let t2 = LocalBucketStore::new(tmp.path().to_path_buf(), "tenant2".into()).unwrap();
        t1.put("k1", b"v1", None).unwrap();
        t2.put("k2", b"v2", None).unwrap();
        let t1_all = t1.list("").unwrap();
        assert_eq!((t1_all.len(), t1_all[0].key.as_str()), (1, "k1"));
    }

    #[test]
    fn st08_concurrent_delete_and_put_conditional_linearizability() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalBucketStore::new(tmp.path().to_path_buf(), String::new()).unwrap());
        let key = "cas/fence.json";

        for round in 0..200 {
            let initial = format!("v0-{round}");
            let meta = store.put(key, initial.as_bytes(), None).unwrap();
            let etag = meta.etag.unwrap();
            let barrier = Arc::new(Barrier::new(2));

            let s_del = Arc::clone(&store);
            let b_del = Arc::clone(&barrier);
            let t_del = std::thread::spawn(move || {
                b_del.wait();
                s_del.delete(key)
            });

            let s_put = Arc::clone(&store);
            let b_put = Arc::clone(&barrier);
            let expected = etag.clone();
            let updated = format!("v1-{round}");
            let t_put = std::thread::spawn(move || {
                b_put.wait();
                s_put.put_conditional(key, updated.as_bytes(), Some(&expected))
            });

            t_del.join().unwrap().unwrap();
            let put_res = t_put.join().unwrap();
            let final_val = store.get(key).unwrap();
            match put_res {
                // If put_conditional won first, delete ran second -> object must be absent.
                // If delete ran first, put_conditional(Some(etag)) MUST have seen absence and failed!
                Ok(_) => assert!(
                    final_val.is_none(),
                    "round {round}: put_conditional succeeded AND object survived delete (CAS/delete race!)"
                ),
                Err(e) => {
                    assert_eq!(e.code, crate::error::ErrorCode::SyncConflict, "round {round}: unexpected error: {e:?}");
                    assert!(final_val.is_none(), "round {round}: object resurrected after delete");
                }
            }
        }
    }
}
