use crate::crypto::{
    CHUNK_SIZE, DecryptReader, Dek, HashingReader, decrypt_bytes, decrypt_stream, encrypt_bytes,
    encrypt_stream_with_hashes, encrypted_framed_size, file_domain_aad, local_index_domain_aad,
    sha256_reader,
};
use crate::error::{Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::confined::open_confined_regular_file_lifting_mode;
use crate::storage::fs_ops::{
    FsEntryInfo, FsReadOutput, FsStatOutput, FsWriteOutput, MAX_FS_READ_BYTES, finish_fs_patch,
    format_fs_read_output, open_regular_file_nofollow,
    parse_octal_mode, validate_host_cp_in_source, validate_line_range, workspace_rel_path,
};
use crate::storage::object_store::sync::run_parallel_items_bounded;
use crate::storage::patch::{
    FsGlobEntry, FsGlobOptions, FsGlobOutput, FsGrepMatch, FsGrepOptions, FsGrepOutput,
    FsPatchOutput, FsPatchSpec, MAX_FS_PATCH_BYTES, MAX_GLOB_RESULTS, MAX_GREP_DURATION,
    MAX_GREP_FILE_BYTES, MAX_GREP_MATCHES, MAX_GREP_OUTPUT_BYTES, MAX_GREP_TOTAL_SCAN_BYTES,
    compile_glob_matcher, compile_grep_regex, grep_match_bytes, grep_text_bytes_with_budget,
    matches_grep_glob_filter,
};
use crate::storage::{SandboxLayout, copy_file_atomic, prune_empty_dirs, rel_to_str, sync_dir, validate_safe_rel, validate_safe_symlink_target};
use crate::util::lock_unpoisoned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::ops::Bound;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncryptedEntryMeta {
    File { plain_size: u64, plain_sha256: String, cipher_sha256: String, mode: u32 },
    Dir { mode: u32 },
    Symlink { target: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TmpfsFileSig {
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mode: u32,
    cached_at_sec: i64,
    cached_at_nsec: i64,
    trusted_quiescent: bool,
}
type TmpfsStatMap = HashMap<String, TmpfsFileSig>;

fn now_unix_timespec() -> (i64, i64) {
    match SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i64),
        Err(_) => (0, 0),
    }
}

fn ts_lt_minus_ns(sec: i64, nsec: i64, ref_sec: i64, ref_nsec: i64, margin_ns: i64) -> bool {
    let (mut cut_s, mut cut_ns) = (ref_sec, ref_nsec - margin_ns);
    if cut_ns < 0 {
        cut_s = cut_s.saturating_sub(1);
        cut_ns += 1_000_000_000;
    }
    (sec, nsec) < (cut_s, cut_ns)
}

impl TmpfsFileSig {
    fn from_meta(m: &fs::Metadata, mode: u32, cached_at: (i64, i64), trusted_quiescent: bool) -> Self {
        Self {
            ino: m.ino(),
            len: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            mode,
            cached_at_sec: cached_at.0,
            cached_at_nsec: cached_at.1,
            trusted_quiescent,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn matches_fields_safely(
        &self,
        ino: u64,
        len: u64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
        mode: u32,
    ) -> bool {
        if self.ino != ino
            || self.len != len
            || self.mtime_sec != mtime_sec
            || self.mtime_nsec != mtime_nsec
            || self.ctime_sec != ctime_sec
            || self.ctime_nsec != ctime_nsec
            || self.mode != mode
        {
            return false;
        }
        if self.trusted_quiescent {
            return true;
        }
        const MARGIN_NS: i64 = 20_000_000;
        ts_lt_minus_ns(self.mtime_sec, self.mtime_nsec, self.cached_at_sec, self.cached_at_nsec, MARGIN_NS)
            && ts_lt_minus_ns(self.ctime_sec, self.ctime_nsec, self.cached_at_sec, self.cached_at_nsec, MARGIN_NS)
    }

    #[cfg(not(target_os = "linux"))]
    fn matches_safely(&self, m: &fs::Metadata, mode: u32) -> bool {
        self.matches_fields_safely(m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), mode)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EncryptedWorkspaceIndex {
    pub entries: BTreeMap<String, EncryptedEntryMeta>,
    #[serde(skip)]
    tmpfs_stats: TmpfsStatMap,
}

impl PartialEq for EncryptedWorkspaceIndex {
    fn eq(&self, other: &Self) -> bool { self.entries == other.entries }
}
impl Eq for EncryptedWorkspaceIndex {}

impl EncryptedWorkspaceIndex {
    pub fn estimated_ciphertext_bytes(&self) -> u64 {
        self.entries.values().map(|m| match m {
            EncryptedEntryMeta::File { plain_size, .. } => encrypted_framed_size(*plain_size),
            _ => 0,
        }).fold(0u64, u64::saturating_add)
    }
}

pub fn recover_flush(layout: &SandboxLayout) -> Result<()> { recover_flush_paths(&layout.workspace_dir(), &layout.encrypted_index_path()) }
pub(crate) fn has_pending_flush(layout: &SandboxLayout) -> bool {
    let ct_root = layout.workspace_dir();
    let idx_path = layout.encrypted_index_path();
    append_path_suffix(&idx_path, ".pending").exists()
        || idx_path.with_extension("pending").exists()
        || append_path_suffix(&ct_root, ".previous").exists()
        || append_path_suffix(&ct_root, ".delta_bak").exists()
        || append_path_suffix(&ct_root, ".delta_added.json").exists()
        || append_path_suffix(&ct_root, ".staging").exists()
}
pub fn encode_encrypted_index_bytes(scope_id: &str, dek: &Dek, index: &EncryptedWorkspaceIndex) -> Result<Vec<u8>> {
    let pt = Zeroizing::new(serde_json::to_vec(index)?);
    encrypt_bytes(dek, &local_index_domain_aad(scope_id), &pt)
}
pub fn load_encrypted_index(layout: &SandboxLayout, dek: &Dek) -> Result<EncryptedWorkspaceIndex> {
    recover_flush(layout)?;
    let index = layout.encrypted_index_path();
    // Direct SQLite initialization can precede sandbox creation. A configured sandbox always
    // has an index, even when it contains only directories and no ciphertext files.
    if !index.try_exists()? && !layout.config_path().try_exists()? && fs::read_dir(layout.workspace_dir())?.next().is_none() {
        return Ok(EncryptedWorkspaceIndex::default());
    }
    crate::storage::check_workspace(&layout.root, true)?;
    read_encrypted_index_at(&layout.id, &index, dek)
}
pub fn load_encrypted_index_at(scope_id: &str, idx_path: &Path, dek: &Dek) -> Result<EncryptedWorkspaceIndex> {
    if !idx_path.try_exists()? { return Ok(EncryptedWorkspaceIndex::default()); }
    read_encrypted_index_at(scope_id, idx_path, dek)
}
pub(crate) fn read_encrypted_index_at(scope_id: &str, idx_path: &Path, dek: &Dek) -> Result<EncryptedWorkspaceIndex> {
    let pt = Zeroizing::new(decrypt_bytes(dek, &local_index_domain_aad(scope_id), &fs::read(idx_path)?)?);
    Ok(serde_json::from_slice(&pt)?)
}
pub fn save_encrypted_index(layout: &SandboxLayout, dek: &Dek, index: &EncryptedWorkspaceIndex) -> Result<()> {
    save_encrypted_index_at(&layout.id, &layout.encrypted_index_path(), dek, index)
}
pub fn save_encrypted_index_at(scope_id: &str, idx_path: &Path, dek: &Dek, index: &EncryptedWorkspaceIndex) -> Result<()> {
    let pt = Zeroizing::new(serde_json::to_vec(index)?);
    let ct = encrypt_bytes(dek, &local_index_domain_aad(scope_id), &pt)?;
    let parent = idx_path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_tmp_").tempfile_in(parent)?;
    tmp.as_file_mut().write_all(&ct)?;
    tmp.as_file().sync_data()?;
    tmp.persist(idx_path).map_err(|e| e.error)?;
    sync_dir(parent)?;
    Ok(())
}

/// Streaming reader wrapper that computes SHA-256 of ciphertext bytes as they flow through
/// decryption and verifies equality against `expected_cipher_sha256` at EOF (ST-02).
struct VerifyingCipherReader<R> {
    inner: R,
    hasher: Sha256,
    expected_sha256: String,
    label: String,
    verified: bool,
}

impl<R: Read> VerifyingCipherReader<R> {
    fn new(inner: R, expected_sha256: &str, label: impl Into<String>) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            expected_sha256: expected_sha256.to_string(),
            label: label.into(),
            verified: false,
        }
    }
}

impl<R: Read> Read for VerifyingCipherReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            return Ok(n);
        }
        if !self.verified {
            self.verified = true;
            let actual = hex::encode(self.hasher.finalize_reset());
            if actual != self.expected_sha256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    SandboxError::crypto_auth(format!(
                        "ciphertext digest mismatch for '{}' (possible per-file rollback): expected {}, got {actual}",
                        self.label, self.expected_sha256
                    )),
                ));
            }
        }
        Ok(0)
    }
}

fn decrypt_stream_verified<R: Read, W: Write>(
    dek: &Dek,
    aad: &str,
    reader: R,
    writer: W,
    expected_cipher_sha256: &str,
    label: &str,
) -> Result<u64> {
    let mut hr = HashingReader::new(reader);
    let n = decrypt_stream(dek, aad, &mut hr, writer)?;
    let actual_sha = hr.finalize_hex().1;
    if actual_sha != expected_cipher_sha256 {
        return Err(SandboxError::crypto_auth(format!(
            "ciphertext digest mismatch for '{label}' (possible per-file rollback): expected {expected_cipher_sha256}, got {actual_sha}"
        )));
    }
    Ok(n)
}

fn decrypt_file_atomic(
    dek: &Dek,
    aad: &str,
    src_ct: &Path,
    dst_plain: &Path,
    mode: u32,
    expected_cipher_sha256: &str,
    label: &str,
) -> Result<()> {
    let parent = dst_plain.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_dec_").tempfile_in(parent)?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        decrypt_stream_verified(dek, aad, fs::File::open(src_ct)?, &mut writer, expected_cipher_sha256, label)?;
        writer.flush()?;
    }
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(dst_plain).map_err(|e| e.error)?;
    Ok(())
}

pub fn populate_tmpfs_from_encrypted_cache(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path) -> Result<EncryptedWorkspaceIndex> {
    recover_flush(layout)?;
    crate::storage::check_workspace(&layout.root, true)?;
    populate_tmpfs_from_encrypted_dir(&layout.id, &layout.workspace_dir(), &layout.encrypted_index_path(), dek, tmpfs_dir)
}

fn recover_encrypted_dir(ct_root: &Path, index_path: &Path, has_baseline: bool) -> Result<()> {
    recover_flush_paths(ct_root, index_path)?;
    // Empty volumes can be initialized on their first write. Existing ciphertext or a
    // nonempty mounted generation is evidence that the index was lost instead.
    if !index_path.try_exists()? && (has_baseline || (ct_root.try_exists()? && fs::read_dir(ct_root)?.next().is_some())) {
        return Err(SandboxError::crypto_auth(format!("missing encrypted index '{}'", index_path.display())));
    }
    if has_baseline && !ct_root.is_dir() {
        return Err(SandboxError::io_err(format!("missing ciphertext directory '{}'", ct_root.display())));
    }
    Ok(())
}

pub fn populate_tmpfs_from_encrypted_dir(scope_id: &str, ct_root: &Path, index_path: &Path, dek: &Dek, tmpfs_dir: &Path) -> Result<EncryptedWorkspaceIndex> {
    recover_encrypted_dir(ct_root, index_path, false)?;
    let mut index = load_encrypted_index_at(scope_id, index_path, dek)?;
    fs::create_dir_all(tmpfs_dir)?;
    for (rel, meta) in &index.entries {
        validate_safe_rel(rel)?;
        if let EncryptedEntryMeta::Dir { mode } = meta {
            let dst = tmpfs_dir.join(rel);
            fs::create_dir_all(&dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode((*mode & 0o777) | 0o700))?;
        }
    }

    let file_items: Vec<(String, u32, String)> = index.entries.iter().filter_map(|(r, m)| match m {
        EncryptedEntryMeta::File { mode, cipher_sha256, .. } => Some((r.clone(), *mode, cipher_sha256.clone())),
        _ => None,
    }).collect();
    let stats_map: Mutex<TmpfsStatMap> = Mutex::new(HashMap::with_capacity(file_items.len()));
    let backdate = SystemTime::now().checked_sub(Duration::from_secs(2));
    run_parallel_items_bounded(&file_items, 8, |(rel, mode, cipher_sha256)| {
        let src_ct = ct_root.join(rel);
        if !src_ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted cache file for '{scope_id}/{rel}'"))); }
        let dst = tmpfs_dir.join(rel);
        if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
        let mut dst_f = fs::File::create(&dst)?;
        let eff_mode = (*mode & 0o777) | 0o600;
        dst_f.set_permissions(fs::Permissions::from_mode(eff_mode))?;
        let dec_res: Result<()> = (|| {
            let mut bw = BufWriter::with_capacity(64 * 1024, &mut dst_f);
            decrypt_stream_verified(
                dek,
                &file_domain_aad(scope_id, rel),
                fs::File::open(&src_ct)?,
                &mut bw,
                cipher_sha256,
                &format!("{scope_id}/{rel}"),
            )?;
            bw.flush()?;
            Ok(())
        })();
        if let Err(e) = dec_res {
            drop(dst_f);
            let _ = fs::remove_file(&dst);
            return Err(e);
        }
        if let Some(past) = backdate { let _ = dst_f.set_modified(past); }
        if let Ok(m) = dst_f.metadata() {
            lock_unpoisoned(&stats_map).insert(rel.clone(), TmpfsFileSig::from_meta(&m, eff_mode & 0o0777, now_unix_timespec(), true));
        }
        Ok(())
    })?;
    index.tmpfs_stats = stats_map.into_inner().unwrap_or_default();

    for (rel, meta) in &index.entries {
        if let EncryptedEntryMeta::Symlink { target } = meta {
            validate_safe_symlink_target(rel, target)?;
            let dst = tmpfs_dir.join(rel);
            if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
            symlink(target, &dst)?;
        }
    }
    Ok(index)
}

pub fn flush_tmpfs_to_encrypted_cache(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<()> {
    flush_tmpfs_to_encrypted_cache_returning_index(layout, dek, tmpfs_dir, prev_index).map(|_| ())
}

fn open_anchored_tmpfs_dir(tmpfs_root: &Path, rel: &str) -> Result<(Option<fs::File>, PathBuf)> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let mut dir_f = fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC).open(tmpfs_root)?;
        if !rel.is_empty() {
            for comp in rel.split('/') {
                if comp.is_empty() || comp == "." || comp == ".." {
                    return Err(SandboxError::path_escape(format!("unsafe relative path component in '{rel}'")));
                }
                let cname = CString::new(comp.as_bytes()).map_err(|_| SandboxError::invalid_arg("NUL in path component"))?;
                let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
                let open_res = match crate::image::linux_open_dir_at_lifting_mode(dir_f.as_raw_fd(), &cname, 0o700, 0o700) {
                    Ok((next_f, _)) => Ok(next_f),
                    Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                        let _ = unsafe { libc::fchmod(dir_f.as_raw_fd(), 0o700) };
                        crate::image::linux_open_dir_at_lifting_mode(dir_f.as_raw_fd(), &cname, 0o700, 0o700).map(|(f, _)| f)
                    }
                    Err(e) => Err(e),
                };
                if let Ok(next_f) = open_res {
                    dir_f = next_f;
                    continue;
                }
                let err = open_res.unwrap_err();
                if matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) {
                    let _ = unsafe { libc::fchmod(dir_f.as_raw_fd(), 0o700) };
                    unsafe { libc::unlinkat(dir_f.as_raw_fd(), cname.as_ptr(), 0) };
                } else if err.kind() != io::ErrorKind::NotFound { return Err(err.into()); }
                let _ = unsafe { libc::fchmod(dir_f.as_raw_fd(), 0o700) };
                if unsafe { libc::mkdirat(dir_f.as_raw_fd(), cname.as_ptr(), 0o700) } < 0
                    && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
                {
                    return Err(io::Error::last_os_error().into());
                }
                let retry_fd = unsafe { libc::openat(dir_f.as_raw_fd(), cname.as_ptr(), flags) };
                if retry_fd < 0 { return Err(io::Error::last_os_error().into()); }
                dir_f = unsafe { fs::File::from_raw_fd(retry_fd) };
            }
        }
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", dir_f.as_raw_fd()));
        Ok((Some(dir_f), fd_path))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut cur = tmpfs_root.to_path_buf();
        if !rel.is_empty() {
            for comp in rel.split('/') {
                if comp.is_empty() || comp == "." || comp == ".." {
                    return Err(SandboxError::path_escape(format!("unsafe relative path component in '{rel}'")));
                }
                cur.push(comp);
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_dir() => {
                        let mode = m.permissions().mode() & 0o777;
                        if (mode & 0o700) != 0o700 {
                            let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(mode | 0o700));
                        }
                    }
                    Ok(_) => { let _ = fs::remove_file(&cur); fs::create_dir(&cur)?; }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok((None, cur))
    }
}

/// Iteratively deletes all descendants inside `root_dir_fd` using O(1) live directory FDs
/// (preventing `EMFILE` and stack overflow on deeply nested guest trees, `ST-07`).
#[cfg(target_os = "linux")]
fn remove_dir_contents_fd(root_dir_fd: libc::c_int) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    const MAX_REMOVE_DEPTH: usize = 4096;
    let open_rel_dir = |segs: &[CString]| -> Result<Option<fs::File>> {
        let mut cur_fd = root_dir_fd;
        let mut held: Option<fs::File> = None;
        for seg in segs {
            let _ = unsafe { libc::fchmod(cur_fd, 0o700) };
            match crate::image::linux_open_dir_at_lifting_mode(cur_fd, seg, 0o700, 0o700) {
                Ok((next_f, _)) => {
                    cur_fd = next_f.as_raw_fd();
                    held = Some(next_f);
                }
                Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) => {
                    return Ok(None);
                }
                Err(err) => return Err(err.into()),
            }
        }
        Ok(held)
    };

    // `(relative_path_segments, ready_to_rmdir_children_done)`
    let mut stack: Vec<(Vec<CString>, bool)> = vec![(Vec::new(), false)];
    while let Some((segs, post_order)) = stack.pop() {
        if segs.len() > MAX_REMOVE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "encrypted workspace directory nesting exceeds maximum removal depth ({MAX_REMOVE_DEPTH})"
            )));
        }
        if post_order {
            if let Some((leaf, parent_segs)) = segs.split_last() {
                let held_parent = open_rel_dir(parent_segs)?;
                let parent_fd = held_parent.as_ref().map_or(root_dir_fd, AsRawFd::as_raw_fd);
                if held_parent.is_some() || parent_segs.is_empty() {
                    let _ = unsafe { libc::fchmod(parent_fd, 0o700) };
                    if unsafe { libc::unlinkat(parent_fd, leaf.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() != io::ErrorKind::NotFound {
                            return Err(err.into());
                        }
                    }
                }
            }
            continue;
        }
        let held_dir = if segs.is_empty() {
            None
        } else {
            let Some(f) = open_rel_dir(&segs)? else { continue };
            Some(f)
        };
        let dir_fd = held_dir.as_ref().map_or(root_dir_fd, AsRawFd::as_raw_fd);
        let _ = unsafe { libc::fchmod(dir_fd, 0o700) };
        let fd_path = PathBuf::from(format!("/proc/self/fd/{dir_fd}"));
        let names: Vec<Vec<u8>> = match fs::read_dir(&fd_path) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.file_name().as_bytes().to_vec()).collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let mut child_dirs = Vec::new();
        for name in names {
            let Ok(cname) = CString::new(name) else { continue };
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstatat(dir_fd, cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound { continue; }
                return Err(err.into());
            }
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                let mut child_segs = segs.clone();
                child_segs.push(cname);
                child_dirs.push(child_segs);
            } else if unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), 0) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound { return Err(err.into()); }
            }
        }
        drop(held_dir);
        if !segs.is_empty() {
            stack.push((segs, true));
        }
        for child_segs in child_dirs {
            stack.push((child_segs, false));
        }
    }
    Ok(())
}

fn remove_confined_tmpfs_entry(tmpfs_root: &Path, rel: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::io::AsRawFd;

        let comps: Vec<&str> = rel.split('/').collect();
        if comps.is_empty() { return Ok(()); }
        for comp in &comps {
            if comp.is_empty() || *comp == "." || *comp == ".." {
                return Err(SandboxError::path_escape(format!("unsafe relative path component in '{rel}'")));
            }
        }
        let mut dir_f = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(tmpfs_root)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        for comp in &comps[..comps.len() - 1] {
            let cname = CString::new(comp.as_bytes()).map_err(|_| SandboxError::invalid_arg("NUL in path component"))?;
            let open_res = match crate::image::linux_open_dir_at_lifting_mode(dir_f.as_raw_fd(), &cname, 0o700, 0o700) {
                Ok((f, _)) => Ok(f),
                Err(e) if e.raw_os_error() == Some(libc::EACCES) => {
                    let _ = unsafe { libc::fchmod(dir_f.as_raw_fd(), 0o700) };
                    crate::image::linux_open_dir_at_lifting_mode(dir_f.as_raw_fd(), &cname, 0o700, 0o700).map(|(f, _)| f)
                }
                Err(e) => Err(e),
            };
            match open_res {
                Ok(next_f) => dir_f = next_f,
                Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) => return Ok(()),
                Err(err) => return Err(err.into()),
            }
        }
        let _ = unsafe { libc::fchmod(dir_f.as_raw_fd(), 0o700) };
        let leaf = CString::new(comps[comps.len() - 1].as_bytes()).map_err(|_| SandboxError::invalid_arg("NUL in path component"))?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_f.as_raw_fd(), leaf.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound { return Ok(()); }
            return Err(err.into());
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            match crate::image::linux_open_dir_at_lifting_mode(dir_f.as_raw_fd(), &leaf, 0o700, 0o700) {
                Ok((child_file, _)) => {
                    remove_dir_contents_fd(child_file.as_raw_fd())?;
                    drop(child_file);
                }
                Err(err) => {
                    if !matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) {
                        return Err(err.into());
                    }
                }
            }
            if unsafe { libc::unlinkat(dir_f.as_raw_fd(), leaf.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound { return Err(err.into()); }
            }
        } else if unsafe { libc::unlinkat(dir_f.as_raw_fd(), leaf.as_ptr(), 0) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound { return Err(err.into()); }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut cur = tmpfs_root.to_path_buf();
        let comps: Vec<&str> = rel.split('/').collect();
        for (idx, comp) in comps.iter().enumerate() {
            if comp.is_empty() || *comp == "." || *comp == ".." {
                return Err(SandboxError::path_escape(format!("unsafe relative path component in '{rel}'")));
            }
            cur.push(comp);
            let is_last = idx + 1 == comps.len();
            match fs::symlink_metadata(&cur) {
                Ok(m) if !is_last => if !m.file_type().is_dir() { return Ok(()); },
                Ok(m) => if m.file_type().is_dir() { let _ = force_remove_dir_all(&cur); } else { let _ = fs::remove_file(&cur); },
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }
}

pub fn flush_tmpfs_to_encrypted_cache_returning_index(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<EncryptedWorkspaceIndex> {
    // A command can outlive its on-disk cache. Merging only the dirty paths into an empty
    // index would make all of its previously committed, unchanged files disappear.
    recover_flush(layout)?;
    crate::storage::check_workspace(&layout.root, true)?;
    flush_tmpfs_to_encrypted_dir_returning_index(&layout.id, &layout.workspace_dir(), &layout.encrypted_index_path(), dek, tmpfs_dir, prev_index)
}

fn remove_existing_node(p: &Path) {
    if let Ok(m) = fs::symlink_metadata(p) {
        if m.file_type().is_dir() { let _ = force_remove_dir_all(p); } else { let _ = fs::remove_file(p); }
    }
}

pub fn sync_encrypted_cache_into_tmpfs(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<EncryptedWorkspaceIndex> {
    let mut next = load_encrypted_index(layout, dek)?;
    let mut next_stats: TmpfsStatMap = prev_index.tmpfs_stats.iter()
        .filter(|(k, _)| next.entries.contains_key(*k)).map(|(k, v)| (k.clone(), *v)).collect();

    let mut to_remove: Vec<String> = prev_index.entries.iter()
        .filter(|(k, pm)| next.entries.get(*k).is_none_or(|nm| std::mem::discriminant(*pm) != std::mem::discriminant(nm)))
        .map(|(k, _)| k.clone()).collect();
    to_remove.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    for rel in &to_remove {
        validate_safe_rel(rel)?;
        remove_confined_tmpfs_entry(tmpfs_dir, rel)?;
        next_stats.remove(rel);
    }
    for (rel, meta) in &next.entries {
        validate_safe_rel(rel)?;
        if let EncryptedEntryMeta::Dir { mode } = meta {
            let (_g, dst) = open_anchored_tmpfs_dir(tmpfs_dir, rel)?;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode((*mode & 0o777) | 0o700));
        }
    }
    for (rel, meta) in &next.entries {
        if prev_index.entries.get(rel) == Some(meta) { continue; }
        let (parent_rel, leaf) = rel.rsplit_once('/').unwrap_or(("", rel.as_str()));
        match meta {
            EncryptedEntryMeta::File { mode, cipher_sha256, .. } => {
                let src_ct = layout.workspace_dir().join(rel);
                if !src_ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted blob for '{}/{rel}'", layout.id))); }
                let (_g, confined_parent) = open_anchored_tmpfs_dir(tmpfs_dir, parent_rel)?;
                let dst = confined_parent.join(leaf);
                if fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_dir()) {
                    remove_confined_tmpfs_entry(tmpfs_dir, rel)?;
                }
                let tmpfs_mode = (*mode & 0o777) | 0o600;
                let cap = now_unix_timespec();
                decrypt_file_atomic(
                    dek,
                    &file_domain_aad(&layout.id, rel),
                    &src_ct,
                    &dst,
                    tmpfs_mode,
                    cipher_sha256,
                    &format!("{}/{rel}", layout.id),
                )?;
                if let Ok(refreshed) = fs::symlink_metadata(&dst) && refreshed.file_type().is_file() {
                    next_stats.insert(rel.clone(), TmpfsFileSig::from_meta(&refreshed, tmpfs_mode, cap, false));
                }
            }
            EncryptedEntryMeta::Symlink { target } => {
                validate_safe_symlink_target(rel, target)?;
                let (_g, confined_parent) = open_anchored_tmpfs_dir(tmpfs_dir, parent_rel)?;
                let dst = confined_parent.join(leaf);
                if fs::symlink_metadata(&dst).is_ok() {
                    remove_confined_tmpfs_entry(tmpfs_dir, rel)?;
                }
                symlink(target, &dst)?;
                next_stats.remove(rel);
            }
            EncryptedEntryMeta::Dir { .. } => {}
        }
    }
    next.tmpfs_stats = next_stats;
    Ok(next)
}

enum ScanFileItem {
    Unchanged { rel: String, meta: EncryptedEntryMeta, sig: TmpfsFileSig },
    Dirty { rel: String, mode: u32 },
}

pub fn flush_tmpfs_to_encrypted_dir(scope_id: &str, ct_root: &Path, index_path: &Path, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<()> {
    flush_tmpfs_to_encrypted_dir_returning_index(scope_id, ct_root, index_path, dek, tmpfs_dir, prev_index).map(|_| ())
}

fn apply_merged_entry(
    merged: &mut BTreeMap<String, EncryptedEntryMeta>,
    local_nonfiles: &BTreeMap<String, EncryptedEntryMeta>,
    rel: String,
    meta: EncryptedEntryMeta,
) {
    // Ensure every ancestor directory exists as a Dir in `merged`.
    let mut anc_start = 0usize;
    while let Some(pos) = rel[anc_start..].find('/') {
        let anc = &rel[..anc_start + pos];
        if !matches!(merged.get(anc), Some(EncryptedEntryMeta::Dir { .. })) {
            let dir_meta = local_nonfiles.get(anc)
                .filter(|m| matches!(m, EncryptedEntryMeta::Dir { .. }))
                .cloned()
                .unwrap_or(EncryptedEntryMeta::Dir { mode: 0o755 });
            merged.insert(anc.to_string(), dir_meta);
        }
        anc_start += pos + 1;
    }
    // If replacing a directory with a non-directory, remove any stale descendants under it.
    if !matches!(meta, EncryptedEntryMeta::Dir { .. })
        && matches!(merged.get(&rel), Some(EncryptedEntryMeta::Dir { .. }))
    {
        let prefix = format!("{rel}/");
        let stale: Vec<String> = merged
            .range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
            .take_while(|(k, _)| k.starts_with(&prefix))
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale { merged.remove(&k); }
    }
    merged.insert(rel, meta);
}

fn sync_dirs_for_rels(ct_root: &Path, rels: impl IntoIterator<Item = impl AsRef<str>>) -> Result<()> {
    let mut dirs: BTreeSet<PathBuf> = BTreeSet::new();
    dirs.insert(ct_root.to_path_buf());
    for rel in rels {
        let p = ct_root.join(rel.as_ref());
        let mut cur = p.parent();
        while let Some(d) = cur {
            if !d.starts_with(ct_root) { break; }
            if !dirs.insert(d.to_path_buf()) { break; }
            if d == ct_root { break; }
            cur = d.parent();
        }
    }
    for d in dirs {
        if d.is_dir() {
            sync_dir(&d)?;
        }
    }
    Ok(())
}

/// Recovers SQLite WAL/rollback-journal sidecars from `tmpfs_dir` without ever running SQLite
/// in-place on the live guest-writable tmpfs directory (ST-01). Each candidate DB and its sidecars
/// are read via anchored `open_tmpfs_regular_file_for_flush` into a private host-only `/dev/shm`
/// staging directory (zeroized on Drop), checkpointed there, and returned as recovered DB bytes
/// plus the set of sidecar rel paths emptied/removed by checkpointing.
type IsolatedSqliteRecovery = (HashMap<String, Zeroizing<Vec<u8>>>, std::collections::HashSet<String>);

fn recover_tmpfs_sqlite_sidecars_isolated(
    tmpfs_dir: &Path,
    file_items: &[ScanFileItem],
    lift_lock: &Mutex<()>,
) -> Result<IsolatedSqliteRecovery> {
    let mut file_set: std::collections::HashSet<&str> = std::collections::HashSet::with_capacity(file_items.len());
    for it in file_items {
        match it {
            ScanFileItem::Unchanged { rel, .. } | ScanFileItem::Dirty { rel, .. } => {
                file_set.insert(rel.as_str());
            }
        }
    }
    let mut base_rels: BTreeSet<String> = BTreeSet::new();
    for &rel in &file_set {
        if let Some(base) = rel.strip_suffix("-wal").or_else(|| rel.strip_suffix("-journal"))
            && file_set.contains(base)
        {
            base_rels.insert(base.to_string());
        }
    }
    if base_rels.is_empty() {
        return Ok((HashMap::new(), std::collections::HashSet::new()));
    }

    let mut recovered_dbs = HashMap::new();
    let mut suppressed_sidecars = std::collections::HashSet::new();
    for base_rel in base_rels {
        let Ok(mut base_f) = open_confined_regular_file_lifting_mode(tmpfs_dir, Path::new(&base_rel), Some(lift_lock)) else { continue };
        let mut magic = [0u8; 16];
        if base_f.read_exact(&mut magic).is_err() || &magic != b"SQLite format 3\0" {
            continue;
        }
        let stage = crate::storage::sqlite::create_ram_sql_stage_dir(true)?;
        let stage_db = stage.path().join("db.sqlite");
        {
            let mut dst = fs::File::create(&stage_db)?;
            dst.write_all(&magic)?;
            io::copy(&mut base_f, &mut dst)?;
        }
        let mut present_sidecars = Vec::new();
        for suffix in ["-wal", "-shm", "-journal"] {
            let side_rel = format!("{base_rel}{suffix}");
            if file_set.contains(side_rel.as_str())
                && let Ok(mut sf) = open_confined_regular_file_lifting_mode(tmpfs_dir, Path::new(&side_rel), Some(lift_lock))
            {
                let mut dst = fs::File::create(stage.path().join(format!("db.sqlite{suffix}")))?;
                io::copy(&mut sf, &mut dst)?;
                present_sidecars.push((suffix, side_rel));
            }
        }
        if crate::storage::sqlite::recover_staged_sqlite_db(&stage_db, &format!("/workspace/{base_rel}")).is_ok()
            && let Ok(rec_bytes) = fs::read(&stage_db)
        {
            recovered_dbs.insert(base_rel, Zeroizing::new(rec_bytes));
            for (suffix, side_rel) in present_sidecars {
                let side_stage = stage.path().join(format!("db.sqlite{suffix}"));
                let removed_or_empty = match fs::symlink_metadata(&side_stage) {
                    Err(_) => true,
                    Ok(m) => suffix == "-shm" || m.len() == 0,
                };
                if removed_or_empty {
                    suppressed_sidecars.insert(side_rel);
                }
            }
        }
    }
    Ok((recovered_dbs, suppressed_sidecars))
}

pub fn flush_tmpfs_to_encrypted_dir_returning_index(
    scope_id: &str,
    ct_root: &Path,
    index_path: &Path,
    dek: &Dek,
    tmpfs_dir: &Path,
    prev_index: &EncryptedWorkspaceIndex,
) -> Result<EncryptedWorkspaceIndex> {
    recover_encrypted_dir(ct_root, index_path, !prev_index.entries.is_empty())?;
    let (mut local_nonfiles, mut file_items) = (BTreeMap::new(), Vec::new());
    scan_tmpfs_plan_iterative(tmpfs_dir, prev_index, &mut local_nonfiles, &mut file_items)?;
    let lift_lock = Mutex::new(());

    let (mut recovered_dbs, suppressed_sidecars) = if file_items.iter().any(|it| match it {
        ScanFileItem::Unchanged { rel, .. } | ScanFileItem::Dirty { rel, .. } => {
            rel.ends_with("-wal") || rel.ends_with("-journal")
        }
    }) {
        recover_tmpfs_sqlite_sidecars_isolated(tmpfs_dir, &file_items, &lift_lock)?
    } else {
        (HashMap::new(), std::collections::HashSet::new())
    };
    if !suppressed_sidecars.is_empty() || !recovered_dbs.is_empty() {
        file_items.retain(|it| match it {
            ScanFileItem::Unchanged { rel, .. } | ScanFileItem::Dirty { rel, .. } => !suppressed_sidecars.contains(rel),
        });
        for it in &mut file_items {
            if let ScanFileItem::Unchanged { rel, meta, .. } = it
                && recovered_dbs.contains_key(rel)
            {
                let mode = match meta {
                    EncryptedEntryMeta::File { mode, .. } => *mode,
                    _ => 0o600,
                };
                *it = ScanFileItem::Dirty { rel: rel.clone(), mode };
            }
        }
    }

    let mut local_paths: std::collections::HashSet<&str> = std::collections::HashSet::with_capacity(local_nonfiles.len() + file_items.len());
    for k in local_nonfiles.keys() { local_paths.insert(k.as_str()); }
    for it in &file_items {
        match it {
            ScanFileItem::Unchanged { rel, .. } | ScanFileItem::Dirty { rel, .. } => { local_paths.insert(rel.as_str()); }
        }
    }
    let mut local_deleted: Vec<String> = prev_index.entries.keys()
        .filter(|k| !local_paths.contains(k.as_str()))
        .cloned()
        .collect();
    let local_upserted_nonfiles: Vec<(String, EncryptedEntryMeta)> = local_nonfiles.iter()
        .filter(|(k, v)| prev_index.entries.get(*k) != Some(*v))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let any_dirty_file = file_items.iter().any(|it| matches!(it, ScanFileItem::Dirty { .. }));
    let index_exists = index_path.is_file();

    // Fast path: this tmpfs made zero changes relative to its baseline `prev_index`.
    // Leave on-disk index & ciphertext untouched so concurrent services' writes are preserved.
    if !any_dirty_file && local_deleted.is_empty() && local_upserted_nonfiles.is_empty() && index_exists {
        let next_stats = file_items.into_iter().filter_map(|it| match it {
            ScanFileItem::Unchanged { rel, sig, .. } => Some((rel, sig)),
            ScanFileItem::Dirty { .. } => None,
        }).collect();
        return Ok(EncryptedWorkspaceIndex { entries: prev_index.entries.clone(), tmpfs_stats: next_stats });
    }

    let disk_index = load_encrypted_index_at(scope_id, index_path, dek)?;
    let mut local_next_entries = local_nonfiles.clone();
    let mut local_next_stats = HashMap::with_capacity(file_items.len());
    let mut to_encrypt: Vec<(String, u32)> = Vec::new();
    let mut self_heal_files: Vec<String> = Vec::new();

    for item in file_items {
        match item {
            ScanFileItem::Unchanged { rel, meta, sig } => {
                local_next_stats.insert(rel.clone(), sig);
                local_next_entries.insert(rel.clone(), meta.clone());
                // If disk still expects this exact file (or index is missing) but ciphertext blob is absent, self-heal it.
                let needs_heal = (!index_exists || disk_index.entries.get(&rel) == Some(&meta))
                    && !ct_root.join(&rel).is_file();
                if needs_heal && let EncryptedEntryMeta::File { mode, .. } = meta {
                    self_heal_files.push(rel.clone());
                    to_encrypt.push((rel, mode));
                }
            }
            ScanFileItem::Dirty { rel, mode } => to_encrypt.push((rel, mode)),
        }
    }

    let stage_path = append_path_suffix(ct_root, ".staging");
    if stage_path.exists() { force_remove_dir_all(&stage_path)?; }
    fs::create_dir_all(&stage_path)?;

    let recovered_dbs_ro = std::mem::take(&mut recovered_dbs);
    let encrypted_results: Mutex<Vec<(String, EncryptedEntryMeta, Option<TmpfsFileSig>)>> = Mutex::new(Vec::with_capacity(to_encrypt.len()));
    let enc_res = run_parallel_items_bounded(&to_encrypt, 8, |(rel, mode)| {
        if let Some(rec_bytes) = recovered_dbs_ro.get(rel) {
            let (plain_size, plain_sha256, cipher_sha256) =
                encrypt_reader_to_stage_synced(scope_id, &stage_path, dek, rel, Cursor::new(rec_bytes.as_slice()))?;
            // Do not cache `TmpfsFileSig` for WAL-recovered DBs so subsequent flushes on live tmpfs re-verify.
            lock_unpoisoned(&encrypted_results).push((rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode: *mode }, None));
            return Ok(());
        }
        let cap = now_unix_timespec();
        let f = open_confined_regular_file_lifting_mode(tmpfs_dir, Path::new(rel), Some(&lift_lock))?;
        let pre = f.metadata()?;
        let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_stage_synced(scope_id, &stage_path, dek, rel, &f)?;
        let post = f.metadata().unwrap_or_else(|_| pre.clone());
        let sig = if post.len() == plain_size && post.mtime() == pre.mtime() && post.mtime_nsec() == pre.mtime_nsec()
            && post.ctime() == pre.ctime() && post.ctime_nsec() == pre.ctime_nsec()
        {
            Some(TmpfsFileSig::from_meta(&post, *mode, cap, false))
        } else { None };
        lock_unpoisoned(&encrypted_results).push((rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode: *mode }, sig));
        Ok(())
    });
    if let Err(e) = enc_res { let _ = force_remove_dir_all(&stage_path); return Err(e); }

    // 3-way merge directly onto `disk_index.entries` (zero full BTreeMap clone!) while tracking
    // dirty mutations, deleted files, and type conflicts in O(D) instead of O(N) (PE-04).
    let mut merged_entries = disk_index.entries;
    let mut any_merged_change = false;
    let mut deleted_files: Vec<String> = Vec::new();
    let mut deleted_files_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut has_type_conflict = !ct_root.is_dir() || !index_exists;

    local_deleted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    for rel in &local_deleted {
        if merged_entries.get(rel) != prev_index.entries.get(rel) {
            continue;
        }
        if matches!(merged_entries.get(rel), Some(EncryptedEntryMeta::Dir { .. })) {
            let prefix = format!("{rel}/");
            if merged_entries.range::<str, _>((Bound::Included(prefix.as_str()), Bound::Unbounded))
                .next().is_some_and(|(k, _)| k.starts_with(&prefix))
            {
                continue;
            }
        }
        if let Some(removed) = merged_entries.remove(rel) {
            any_merged_change = true;
            if matches!(removed, EncryptedEntryMeta::File { .. }) && deleted_files_set.insert(rel.clone()) {
                deleted_files.push(rel.clone());
            }
        }
    }

    let enc_list = encrypted_results.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut updated_rels = Vec::with_capacity(enc_list.len());
    let mut record_conflict_and_apply = |merged: &mut BTreeMap<String, EncryptedEntryMeta>, rel: String, meta: EncryptedEntryMeta| {
        if let Some(prev_disk) = merged.get(&rel) {
            if prev_disk == &meta {
                return;
            }
            if matches!(prev_disk, EncryptedEntryMeta::Dir { .. }) != matches!(meta, EncryptedEntryMeta::Dir { .. }) {
                has_type_conflict = true;
            }
            if matches!(prev_disk, EncryptedEntryMeta::File { .. }) && !matches!(meta, EncryptedEntryMeta::File { .. })
                && deleted_files_set.insert(rel.clone())
            {
                deleted_files.push(rel.clone());
            }
        }
        let mut p = rel.as_str();
        while let Some((parent, _)) = p.rsplit_once('/') {
            if matches!(merged.get(parent), Some(EncryptedEntryMeta::File { .. } | EncryptedEntryMeta::Symlink { .. })) {
                has_type_conflict = true;
                break;
            }
            p = parent;
        }
        any_merged_change = true;
        apply_merged_entry(merged, &local_nonfiles, rel, meta);
    };
    for (rel, meta) in local_upserted_nonfiles {
        record_conflict_and_apply(&mut merged_entries, rel, meta);
    }
    for (rel, meta, sig) in enc_list {
        if let Some(s) = sig { local_next_stats.insert(rel.clone(), s); }
        local_next_entries.insert(rel.clone(), meta.clone());
        updated_rels.push(rel.clone());
        record_conflict_and_apply(&mut merged_entries, rel, meta);
    }

    let local_snapshot = EncryptedWorkspaceIndex { entries: local_next_entries, tmpfs_stats: local_next_stats };
    if !any_merged_change && self_heal_files.is_empty() && index_exists {
        let _ = force_remove_dir_all(&stage_path);
        return Ok(local_snapshot);
    }

    let total_files = merged_entries.values().filter(|m| matches!(m, EncryptedEntryMeta::File { .. })).count();
    let reused_count = total_files.saturating_sub(updated_rels.len());
    let use_delta_inplace = !has_type_conflict && reused_count > 0
        && (updated_rels.len() + deleted_files.len()) * 2 <= total_files;

    if !use_delta_inplace {
        let updated_set: std::collections::HashSet<&str> = updated_rels.iter().map(String::as_str).collect();
        for (rel, meta) in &merged_entries {
            if matches!(meta, EncryptedEntryMeta::File { .. }) && !updated_set.contains(rel.as_str()) {
                let (src_ct, dst_ct) = (ct_root.join(rel), stage_path.join(rel));
                if let Some(p) = dst_ct.parent() { fs::create_dir_all(p)?; }
                if fs::hard_link(&src_ct, &dst_ct).is_err() {
                    copy_file_atomic(&src_ct, &dst_ct, None, true)?;
                }
            }
        }
    }

    let disk_next = EncryptedWorkspaceIndex { entries: merged_entries, tmpfs_stats: HashMap::new() };
    let pending = append_path_suffix(index_path, ".pending");
    let index_parent = index_path.parent().unwrap_or_else(|| Path::new("."));
    if let Err(e) = save_encrypted_index_at(scope_id, &pending, dek, &disk_next) {
        let _ = force_remove_dir_all(&stage_path);
        return Err(e);
    }

    if use_delta_inplace {
        let delta_bak = append_path_suffix(ct_root, ".delta_bak");
        let delta_added = append_path_suffix(ct_root, ".delta_added.json");
        if delta_bak.exists() { force_remove_dir_all(&delta_bak)?; }
        if delta_added.exists() { let _ = fs::remove_file(&delta_added); }
        fs::create_dir_all(&delta_bak)?;
        let res: Result<()> = (|| {
            let mut added_rels = Vec::new();
            for rel in updated_rels.iter().chain(deleted_files.iter()) {
                let cur = ct_root.join(rel);
                if cur.is_file() {
                    let bak = delta_bak.join(rel);
                    if let Some(p) = bak.parent() { fs::create_dir_all(p)?; }
                    if fs::hard_link(&cur, &bak).is_err() {
                        copy_file_atomic(&cur, &bak, None, true)?;
                    }
                } else {
                    added_rels.push(rel.clone());
                }
            }
            if !added_rels.is_empty() {
                crate::storage::atomic_write_file(&delta_added, &serde_json::to_vec(&added_rels)?, None, true)?;
            }
            sync_dirs_for_rels(&delta_bak, updated_rels.iter().chain(deleted_files.iter()))?;
            for rel in &updated_rels {
                let dst = ct_root.join(rel);
                if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
                fs::rename(stage_path.join(rel), &dst)?;
            }
            for rel in &deleted_files {
                let dst = ct_root.join(rel);
                let _ = fs::remove_file(&dst);
                if let Some(p) = dst.parent() { prune_empty_dirs(ct_root, p); }
            }
            // POSIX power-loss barrier (FM-02): fsync all modified ciphertext dirs before publishing index.
            sync_dirs_for_rels(ct_root, updated_rels.iter().chain(deleted_files.iter()))?;
            sync_dir(index_parent)?;
            fs::rename(&pending, index_path)?;
            sync_dir(index_parent)?;
            Ok(())
        })();
        if let Err(err) = res { let _ = recover_flush_paths(ct_root, index_path); return Err(err); }
        let _ = force_remove_dir_all(&delta_bak);
        if delta_added.exists() { let _ = fs::remove_file(&delta_added); }
        let _ = force_remove_dir_all(&stage_path);
        return Ok(local_snapshot);
    }

    let backup = append_path_suffix(ct_root, ".previous");
    let ct_parent = ct_root.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(ct_root)?;
    sync_dirs_for_rels(&stage_path, updated_rels.iter())?;
    fs::rename(ct_root, &backup)?;
    let full_res: Result<()> = (|| {
        fs::rename(&stage_path, ct_root)?;
        sync_dir(ct_parent)?;
        if index_parent != ct_parent { sync_dir(index_parent)?; }
        fs::rename(&pending, index_path)?;
        sync_dir(index_parent)?;
        Ok(())
    })();
    if let Err(err) = full_res {
        recover_flush_paths(ct_root, index_path)?;
        return Err(err);
    }
    let _ = force_remove_dir_all(&backup);
    Ok(local_snapshot)
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn restore_delta_backup_recursive(bak_root: &Path, cur: &Path, ct_root: &Path) -> Result<()> {
    let mut stack = vec![cur.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let p = entry?.path();
            if fs::symlink_metadata(&p)?.file_type().is_dir() {
                stack.push(p);
            } else {
                let dst = ct_root.join(p.strip_prefix(bak_root).unwrap());
                if let Some(par) = dst.parent() { fs::create_dir_all(par)?; }
                fs::rename(&p, &dst)?;
            }
        }
    }
    Ok(())
}

pub fn recover_flush_paths(ct_root: &Path, index_path: &Path) -> Result<()> {
    let (pending, legacy_pending) = (append_path_suffix(index_path, ".pending"), index_path.with_extension("pending"));
    let has_pending = pending.try_exists()? || legacy_pending.try_exists()?;
    let (backup, delta_bak, delta_added, stage) = (
        append_path_suffix(ct_root, ".previous"),
        append_path_suffix(ct_root, ".delta_bak"),
        append_path_suffix(ct_root, ".delta_added.json"),
        append_path_suffix(ct_root, ".staging"),
    );
    if backup.try_exists()? {
        if has_pending { if ct_root.try_exists()? { force_remove_dir_all(ct_root)?; } fs::rename(&backup, ct_root)?; }
        else { force_remove_dir_all(&backup)?; }
    }
    if has_pending && (delta_bak.try_exists()? || delta_added.try_exists()?) && !ct_root.is_dir() {
        return Err(SandboxError::io_err("cannot restore a partial ciphertext backup without its workspace"));
    }
    if delta_added.try_exists()? {
        if has_pending {
            let rels: Vec<String> = serde_json::from_slice(&fs::read(&delta_added)?)
                .map_err(|e| SandboxError::io_err(format!("invalid encrypted delta journal '{}': {e}", delta_added.display())))?;
            // Validate the entire journal before deleting even the first uncommitted file.
            for rel in &rels { validate_safe_rel(rel)?; }
            for rel in rels {
                let dst = ct_root.join(rel);
                match fs::remove_file(&dst) {
                    Ok(()) => {
                        if let Some(par) = dst.parent() { prune_empty_dirs(ct_root, par); }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        fs::remove_file(&delta_added)?;
    }
    if delta_bak.try_exists()? {
        if has_pending {
            // Propagate rollback errors instead of deleting `.delta_bak` and `.pending`:
            // losing the backup after a transient EIO would permanently discard the last committed ciphertext.
            restore_delta_backup_recursive(&delta_bak, &delta_bak, ct_root)?;
        }
        force_remove_dir_all(&delta_bak)?;
    }
    if pending.try_exists()? { fs::remove_file(&pending)?; }
    if legacy_pending != pending && legacy_pending.try_exists()? { fs::remove_file(&legacy_pending)?; }
    if stage.exists() { let _ = force_remove_dir_all(&stage); }
    Ok(())
}

/// Atomically commits staged ciphertext updates (`updated_rels` from `stage_dir`) and
/// ciphertext deletions (`deleted_rels`) into `layout.workspace_dir()` together with
/// `.encrypted_index.json`. If renaming `.encrypted_index.json.pending` fails (e.g. `EIO`)
/// or the process crashes before commit, `recover_flush_paths` removes newly-added blobs
/// from `.delta_added.json` and restores replaced/deleted blobs from `.delta_bak`.
pub(crate) fn commit_encrypted_delta_with_deletes(
    layout: &SandboxLayout,
    dek: &Dek,
    stage_dir: &Path,
    updated_rels: &[String],
    deleted_rels: &[String],
    next_index: &EncryptedWorkspaceIndex,
) -> Result<()> {
    let ct_root = layout.workspace_dir();
    let index_path = layout.encrypted_index_path();
    recover_flush_paths(&ct_root, &index_path)?;
    if !ct_root.is_dir() { return Err(SandboxError::io_err("missing encrypted workspace")); }

    let pending = append_path_suffix(&index_path, ".pending");
    let delta_bak = append_path_suffix(&ct_root, ".delta_bak");
    let delta_added = append_path_suffix(&ct_root, ".delta_added.json");

    save_encrypted_index_at(&layout.id, &pending, dek, next_index)?;
    fs::create_dir_all(&delta_bak)?;
    let res: Result<()> = (|| {
        let mut added_rels = Vec::new();
        let mut backed_up = std::collections::HashSet::new();
        for rel in updated_rels.iter().chain(deleted_rels.iter()) {
            if !backed_up.insert(rel.as_str()) { continue; }
            let cur = ct_root.join(rel);
            if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_file()) {
                let bak = delta_bak.join(rel);
                if let Some(p) = bak.parent() { fs::create_dir_all(p)?; }
                if fs::hard_link(&cur, &bak).is_err() { copy_file_atomic(&cur, &bak, None, true)?; }
            }
        }
        for rel in updated_rels {
            let cur = ct_root.join(rel);
            if !fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_file()) {
                added_rels.push(rel.clone());
            }
        }
        if !added_rels.is_empty() {
            crate::storage::atomic_write_file(&delta_added, &serde_json::to_vec(&added_rels)?, None, true)?;
        }
        sync_dirs_for_rels(&delta_bak, updated_rels.iter().chain(deleted_rels.iter()))?;
        let updated_set: std::collections::HashSet<&str> = updated_rels.iter().map(String::as_str).collect();
        for rel in deleted_rels {
            if updated_set.contains(rel.as_str()) { continue; }
            let dst = ct_root.join(rel);
            match fs::remove_file(&dst) {
                Ok(()) => {
                    if let Some(p) = dst.parent() { prune_empty_dirs(&ct_root, p); }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        for rel in updated_rels {
            let dst = ct_root.join(rel);
            if fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_dir()) {
                force_remove_dir_all(&dst)?;
            }
            if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
            fs::rename(stage_dir.join(rel), &dst)?;
        }
        // Single atomic commit point (FM-02): fsync ciphertext dirs before publishing `.encrypted_index.json`.
        sync_dirs_for_rels(&ct_root, updated_rels.iter().chain(deleted_rels.iter()))?;
        sync_dir(&layout.root)?;
        fs::rename(&pending, &index_path)?;
        sync_dir(&layout.root)?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = recover_flush_paths(&ct_root, &index_path);
        return Err(err);
    }
    let _ = force_remove_dir_all(&delta_bak);
    if delta_added.exists() { let _ = fs::remove_file(&delta_added); }
    Ok(())
}

fn commit_encrypted_delta(
    layout: &SandboxLayout,
    dek: &Dek,
    stage_dir: &Path,
    updated_rels: &[String],
    next_index: &EncryptedWorkspaceIndex,
) -> Result<()> {
    commit_encrypted_delta_with_deletes(layout, dek, stage_dir, updated_rels, &[], next_index)
}

fn scan_tmpfs_plan_iterative(
    tmpfs_root: &Path,
    prev_index: &EncryptedWorkspaceIndex,
    nonfiles: &mut BTreeMap<String, EncryptedEntryMeta>,
    files: &mut Vec<ScanFileItem>,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        struct DirRestoreHandle {
            file: fs::File,
            orig_mode: Option<u32>,
        }
        impl Drop for DirRestoreHandle {
            fn drop(&mut self) {
                if let Some(orig) = self.orig_mode {
                    let _ = unsafe { libc::fchmod(self.file.as_raw_fd(), orig as libc::mode_t) };
                }
            }
        }

        let root_fd = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(tmpfs_root)?;
        let read_names = |dir_fd: libc::c_int| -> Result<Vec<(String, CString)>> {
            let mut out = Vec::new();
            for entry in fs::read_dir(format!("/proc/self/fd/{dir_fd}"))? {
                let entry = entry?;
                let os_name = entry.file_name();
                let name = os_name.to_str()
                    .ok_or_else(|| SandboxError::invalid_arg("non-UTF-8 path in workspace"))?
                    .to_string();
                let cname = CString::new(os_name.as_bytes())
                    .map_err(|_| SandboxError::invalid_arg("NUL byte in filename"))?;
                out.push((name, cname));
            }
            Ok(out)
        };

        type DirFrame = (DirRestoreHandle, String, Vec<(String, CString)>, usize);
        let root_names = read_names(root_fd.as_raw_fd())?;
        let mut stack: Vec<DirFrame> = vec![(DirRestoreHandle { file: root_fd, orig_mode: None }, String::new(), root_names, 0)];
        while let Some((dir_h, prefix, mut names, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH {
                return Err(SandboxError::invalid_arg(format!(
                    "encrypted workspace directory nesting exceeds maximum supported depth ({})",
                    crate::storage::MAX_WORKSPACE_DEPTH
                )));
            }
            while let Some((name, cname)) = names.pop() {
                let rel = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstatat(dir_h.file.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::NotFound { continue; }
                    return Err(err.into());
                }
                let ftype = st.st_mode & libc::S_IFMT;
                let mode = (st.st_mode as u32) & 0o0777;
                if ftype == libc::S_IFDIR {
                    let final_mode = match prev_index.entries.get(&rel) {
                        Some(EncryptedEntryMeta::Dir { mode: old }) if mode == ((*old & 0o777) | 0o700) => *old,
                        _ => mode,
                    };
                    // Pin directory via O_DIRECTORY|O_NOFOLLOW (lifting <0o500 via O_PATH+fstat)
                    // and restore its original mode immediately when its frame pops (zero sibling FD accumulation, ST-07).
                    let (child_file, lifted_orig) = match crate::image::linux_open_dir_at_lifting_mode(
                        dir_h.file.as_raw_fd(),
                        &cname,
                        0o500,
                        0o500,
                    ) {
                        Ok(res) => res,
                        Err(err) if matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) => continue,
                        Err(err) => return Err(err.into()),
                    };
                    let child_h = DirRestoreHandle { file: child_file, orig_mode: lifted_orig };
                    let child_names = read_names(child_h.file.as_raw_fd())?;
                    nonfiles.insert(rel.clone(), EncryptedEntryMeta::Dir { mode: final_mode });
                    // Push current frame back so stack depth stays <= MAX_WORKSPACE_DEPTH + 1.
                    stack.push((dir_h, prefix, names, depth));
                    stack.push((child_h, rel, child_names, depth + 1));
                    break;
                } else if ftype == libc::S_IFLNK {
                    let target = match crate::storage::confined::readlinkat_string(dir_h.file.as_raw_fd(), &cname) {
                        Ok(t) => t,
                        Err(e) if matches!(e.code, crate::error::ErrorCode::FileNotFound) => continue,
                        Err(e) => return Err(e),
                    };
                    if validate_safe_symlink_target(&rel, &target).is_ok() {
                        nonfiles.insert(rel, EncryptedEntryMeta::Symlink { target });
                    }
                } else if ftype == libc::S_IFREG {
                    let plain_size = st.st_size.max(0) as u64;
                    if let Some(EncryptedEntryMeta::File { plain_size: os, plain_sha256: op, cipher_sha256: oc, mode: om }) = prev_index.entries.get(&rel)
                        && *os == plain_size
                    {
                        let prev_sig = prev_index.tmpfs_stats.get(&rel);
                        let sig_match = prev_sig.is_some_and(|s| {
                            s.matches_fields_safely(
                                st.st_ino,
                                plain_size,
                                st.st_mtime,
                                st.st_mtime_nsec,
                                st.st_ctime,
                                st.st_ctime_nsec,
                                mode,
                            )
                        });
                        if sig_match {
                            let preserved = *om;
                            files.push(ScanFileItem::Unchanged {
                                rel,
                                sig: *prev_sig.unwrap(),
                                meta: EncryptedEntryMeta::File { plain_size, plain_sha256: op.clone(), cipher_sha256: oc.clone(), mode: preserved },
                            });
                            continue;
                        }
                        let cap = now_unix_timespec();
                        let fd = unsafe {
                            libc::openat(dir_h.file.as_raw_fd(), cname.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                        };
                        if fd >= 0 {
                            let f = unsafe { fs::File::from_raw_fd(fd) };
                            if let Ok(pre) = f.metadata()
                                && pre.file_type().is_file()
                                && pre.len() == plain_size
                                && sha256_reader(&f)? == *op
                            {
                                let post = f.metadata().unwrap_or(pre);
                                let preserved = if mode == ((*om & 0o777) | 0o600) { *om } else { mode };
                                if preserved == *om
                                    && post.len() == plain_size
                                    && post.mtime() == st.st_mtime
                                    && post.mtime_nsec() == st.st_mtime_nsec
                                    && post.ctime() == st.st_ctime
                                    && post.ctime_nsec() == st.st_ctime_nsec
                                {
                                    files.push(ScanFileItem::Unchanged {
                                        rel,
                                        sig: TmpfsFileSig::from_meta(&post, mode, cap, false),
                                        meta: EncryptedEntryMeta::File { plain_size, plain_sha256: op.clone(), cipher_sha256: oc.clone(), mode: preserved },
                                    });
                                    continue;
                                }
                            }
                        }
                    }
                    files.push(ScanFileItem::Dirty { rel, mode });
                }
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut restored_dirs = crate::storage::confined::ModeRestoreGuard::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(tmpfs_root.to_path_buf(), 0)];
        while let Some((cur, depth)) = stack.pop() {
            if depth > crate::storage::MAX_WORKSPACE_DEPTH {
                return Err(SandboxError::invalid_arg(format!(
                    "encrypted workspace directory nesting exceeds maximum supported depth ({})",
                    crate::storage::MAX_WORKSPACE_DEPTH
                )));
            }
            if let Ok(sm) = fs::symlink_metadata(&cur)
                && !sm.file_type().is_symlink()
                && sm.is_dir()
                && (sm.permissions().mode() & 0o500) != 0o500
            {
                let _ = restored_dirs.temp_chmod_dir_path(&cur);
            }
            let entries = match fs::read_dir(&cur) {
                Ok(rd) => rd,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied && restored_dirs.temp_chmod_dir_path(&cur) => fs::read_dir(&cur)?,
                Err(e) => return Err(e.into()),
            };
            for entry in entries {
                let path = entry?.path();
                let rel = rel_to_str(path.strip_prefix(tmpfs_root).unwrap())?;
                let meta = match fs::symlink_metadata(&path) {
                    Ok(m) => m,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e.into()),
                };
                let (ft, mode) = (meta.file_type(), meta.permissions().mode() & 0o0777);
                if ft.is_dir() {
                    let final_mode = match prev_index.entries.get(&rel) {
                        Some(EncryptedEntryMeta::Dir { mode: old }) if mode == ((*old & 0o777) | 0o700) => *old,
                        _ => mode,
                    };
                    nonfiles.insert(rel, EncryptedEntryMeta::Dir { mode: final_mode });
                    stack.push((path, depth + 1));
                } else if ft.is_symlink() {
                    let target = fs::read_link(&path)?.to_string_lossy().into_owned();
                    if validate_safe_symlink_target(&rel, &target).is_ok() {
                        nonfiles.insert(rel, EncryptedEntryMeta::Symlink { target });
                    }
                } else if ft.is_file() {
                    let plain_size = meta.len();
                    if let Some(EncryptedEntryMeta::File { plain_size: os, plain_sha256: op, cipher_sha256: oc, mode: om }) = prev_index.entries.get(&rel)
                        && *os == plain_size
                    {
                        if let Some(prev_sig) = prev_index.tmpfs_stats.get(&rel) && prev_sig.matches_safely(&meta, mode) {
                            files.push(ScanFileItem::Unchanged {
                                rel,
                                sig: *prev_sig,
                                meta: EncryptedEntryMeta::File { plain_size, plain_sha256: op.clone(), cipher_sha256: oc.clone(), mode: *om },
                            });
                            continue;
                        }
                        let cap = now_unix_timespec();
                        let f = open_confined_regular_file_lifting_mode(tmpfs_root, Path::new(&rel), None)?;
                        if sha256_reader(&f)? == *op {
                            let post = f.metadata().unwrap_or_else(|_| meta.clone());
                            let preserved = if mode == ((*om & 0o777) | 0o600) { *om } else { mode };
                            if preserved == *om && post.mtime() == meta.mtime() && post.mtime_nsec() == meta.mtime_nsec()
                                && post.ctime() == meta.ctime() && post.ctime_nsec() == meta.ctime_nsec()
                            {
                                files.push(ScanFileItem::Unchanged {
                                    rel,
                                    sig: TmpfsFileSig::from_meta(&post, mode, cap, false),
                                    meta: EncryptedEntryMeta::File { plain_size, plain_sha256: op.clone(), cipher_sha256: oc.clone(), mode: preserved },
                                });
                                continue;
                            }
                        }
                    }
                    files.push(ScanFileItem::Dirty { rel, mode });
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn stage_encrypted_bytes_to_dir(
    scope_id: &str,
    stage_dir: &Path,
    dek: &Dek,
    rel: &str,
    bytes: &[u8],
) -> Result<(u64, String, String)> {
    encrypt_reader_to_dir(scope_id, stage_dir, dek, rel, Cursor::new(bytes))
}

fn encrypt_reader_to_stage_synced<R: Read>(scope_id: &str, stage_root: &Path, dek: &Dek, rel: &str, reader: R) -> Result<(u64, String, String)> {
    let ct_dst = stage_root.join(rel);
    let parent = ct_dst.parent().unwrap_or(stage_root);
    fs::create_dir_all(parent)?;
    let mut out = fs::File::create(&ct_dst)?;
    let hashes = {
        let mut writer = BufWriter::with_capacity(64 * 1024, &mut out);
        let res = encrypt_stream_with_hashes(dek, &file_domain_aad(scope_id, rel), reader, &mut writer)?;
        writer.flush()?;
        res
    };
    out.sync_data()?;
    Ok(hashes)
}

fn encrypt_reader_to_dir<R: Read>(scope_id: &str, ct_root: &Path, dek: &Dek, rel: &str, reader: R) -> Result<(u64, String, String)> {
    encrypt_reader_to_dir_opts(scope_id, ct_root, dek, rel, reader, true)
}

fn encrypt_reader_to_dir_opts<R: Read>(scope_id: &str, ct_root: &Path, dek: &Dek, rel: &str, reader: R, fsync: bool) -> Result<(u64, String, String)> {
    let ct_dst = ct_root.join(rel);
    let parent = ct_dst.parent().unwrap_or(ct_root);
    fs::create_dir_all(parent)?;
    if !fsync {
        let mut out = fs::File::create(&ct_dst)?;
        let mut writer = BufWriter::with_capacity(64 * 1024, &mut out);
        let hashes = encrypt_stream_with_hashes(dek, &file_domain_aad(scope_id, rel), reader, &mut writer)?;
        writer.flush()?;
        return Ok(hashes);
    }
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_enc_").tempfile_in(parent)?;
    let hashes = {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        let res = encrypt_stream_with_hashes(dek, &file_domain_aad(scope_id, rel), reader, &mut writer)?;
        writer.flush()?;
        res
    };
    tmp.as_file().sync_data()?;
    tmp.persist(&ct_dst).map_err(|e| e.error)?;
    Ok(hashes)
}

fn index_prefix_range<'a>(index: &'a EncryptedWorkspaceIndex, prefix: &'a str) -> impl Iterator<Item = (&'a String, &'a EncryptedEntryMeta)> {
    index.entries.range::<str, _>((Bound::Included(prefix), Bound::Unbounded)).take_while(move |(k, _)| k.starts_with(prefix))
}

fn resolve_parent_symlinks_in_index(index: &EncryptedWorkspaceIndex, rel: &str) -> Result<String> {
    let Some((parent, leaf)) = rel.rsplit_once('/') else { return Ok(rel.to_string()); };
    let rp = resolve_index_symlinks(index, parent, 40)?;
    Ok(if rp.is_empty() { leaf.to_string() } else { format!("{rp}/{leaf}") })
}

pub fn enc_fs_ls(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<Vec<FsEntryInfo>> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let index = load_encrypted_index(layout, dek)?;
    let rel = rel_to_str(&rel_buf)?;
    let resolved = if rel.is_empty() { String::new() } else { resolve_index_symlinks(&index, &rel, 40)? };
    if !resolved.is_empty() {
        let meta = index.entries.get(&resolved).ok_or_else(|| SandboxError::not_found(format!("path '{sbx_path}' not found")))?;
        if !matches!(meta, EncryptedEntryMeta::Dir { .. }) {
            let name = resolved.rsplit('/').next().unwrap_or(&resolved).to_string();
            return Ok(vec![meta_to_entry_info(name, sbx_path, meta)]);
        }
    }
    let prefix = if resolved.is_empty() { String::new() } else { format!("{resolved}/") };
    let mut out: Vec<FsEntryInfo> = index_prefix_range(&index, &prefix).filter_map(|(k, meta)| {
        let rest = k.strip_prefix(&prefix)?;
        (!rest.is_empty() && !rest.contains('/')).then(|| meta_to_entry_info(rest.to_string(), format!("/workspace/{k}"), meta))
    }).collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn enc_fs_stat(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<FsStatOutput> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let index = load_encrypted_index(layout, dek)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() {
        return Ok(FsStatOutput { exists: true, path: "/workspace".into(), kind: Some("dir".into()), size: Some(0), mode: Some("0755".into()), sha256: None });
    }
    let Some(meta) = index.entries.get(&resolve_parent_symlinks_in_index(&index, &rel)?) else { return Ok(FsStatOutput::not_found(sbx_path)); };
    let (kind, size, mode, sha256) = match meta {
        EncryptedEntryMeta::File { plain_size, plain_sha256, mode, .. } => ("file", *plain_size, format!("{:04o}", mode & 0o0777), Some(plain_sha256.clone())),
        EncryptedEntryMeta::Dir { mode } => ("dir", 0, format!("{:04o}", mode & 0o0777), None),
        EncryptedEntryMeta::Symlink { .. } => ("symlink", 0, "0777".into(), None),
    };
    Ok(FsStatOutput { exists: true, path: sbx_path, kind: Some(kind.into()), size: Some(size), mode: Some(mode), sha256 })
}

pub fn enc_fs_mkdir(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<String> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let mut index = load_encrypted_index(layout, dek)?;
    let rel = rel_to_str(&rel_buf)?;
    if !rel.is_empty() {
        let resolved = resolve_index_symlinks(&index, &rel, 40)?;
        if !resolved.is_empty() {
            ensure_parent_dirs_in_index(&mut index, &resolved)?;
            match index.entries.get(&resolved) {
                Some(EncryptedEntryMeta::Dir { .. }) => {}
                Some(_) => return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' already exists and is not a directory"))),
                None => { index.entries.insert(resolved, EncryptedEntryMeta::Dir { mode: 0o755 }); save_encrypted_index(layout, dek, &index)?; }
            }
        }
    }
    Ok(sbx_path)
}

struct ResolvedEncryptedFile {
    resolved: String,
    ct_path: PathBuf,
    cipher_sha256: String,
    plain_size: u64,
}

fn resolve_encrypted_file_path(
    layout: &SandboxLayout,
    index: &EncryptedWorkspaceIndex,
    path: &str,
    root_err: &str,
) -> Result<(String, Option<ResolvedEncryptedFile>)> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() { return Err(SandboxError::invalid_arg(root_err)); }
    let resolved = resolve_index_symlinks(index, &rel, 40)?;
    match index.entries.get(&resolved) {
        Some(EncryptedEntryMeta::File { cipher_sha256, plain_size, .. }) => {
            let ct_path = layout.workspace_dir().join(&resolved);
            if !ct_path.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted blob for '{sbx_path}'"))); }
            Ok((sbx_path, Some(ResolvedEncryptedFile {
                resolved,
                ct_path,
                cipher_sha256: cipher_sha256.clone(),
                plain_size: *plain_size,
            })))
        }
        Some(EncryptedEntryMeta::Dir { .. }) => Err(SandboxError::invalid_arg(format!("'{sbx_path}' is a directory"))),
        _ => Ok((sbx_path, None)),
    }
}

pub fn enc_entry_exists_with_index(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<(EncryptedWorkspaceIndex, bool)> {
    let index = load_encrypted_index(layout, dek)?;
    let (_, found) = resolve_encrypted_file_path(layout, &index, path, "database path cannot be '/workspace' root")?;
    Ok((index, found.is_some()))
}

pub fn enc_read_file_bytes(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<Option<(String, Vec<u8>)>> {
    let index = load_encrypted_index(layout, dek)?;
    let (sbx_path, Some(f)) = resolve_encrypted_file_path(layout, &index, path, "database path cannot be '/workspace' root")? else { return Ok(None); };
    let mut plain = Vec::new();
    decrypt_stream_verified(
        dek,
        &file_domain_aad(&layout.id, &f.resolved),
        fs::File::open(&f.ct_path)?,
        &mut plain,
        &f.cipher_sha256,
        &sbx_path,
    )?;
    Ok(Some((sbx_path, plain)))
}

struct BoundedPlainSink { buf: Zeroizing<Vec<u8>>, cap: usize, total_seen: u64 }
impl BoundedPlainSink {
    fn new(cap: usize) -> Self { Self { buf: Zeroizing::new(Vec::with_capacity(cap.min(64 * 1024))), cap, total_seen: 0 } }
}
impl Write for BoundedPlainSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.total_seen = self.total_seen.saturating_add(data.len() as u64);
        if self.buf.len() < self.cap {
            let take = (self.cap - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
        }
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

pub fn enc_fs_read(layout: &SandboxLayout, dek: &Dek, path: &str, max_bytes: usize, start_line: Option<usize>, end_line: Option<usize>) -> Result<FsReadOutput> {
    validate_line_range(start_line, end_line)?;
    let eff_max = max_bytes.min(MAX_FS_READ_BYTES);
    let index = load_encrypted_index(layout, dek)?;
    let (sbx_path, Some(f)) = resolve_encrypted_file_path(layout, &index, path, "cannot `fs read` directory '/workspace'")? else {
        return Err(SandboxError::not_found(format!("file '{path}' not found")));
    };
    let mut sink = BoundedPlainSink::new(eff_max.saturating_add(1));
    decrypt_stream_verified(
        dek,
        &file_domain_aad(&layout.id, &f.resolved),
        fs::File::open(&f.ct_path)?,
        &mut sink,
        &f.cipher_sha256,
        &sbx_path,
    )?;
    Ok(format_fs_read_output(sbx_path, &sink.buf[..sink.buf.len().min(eff_max)], sink.total_seen > eff_max as u64, start_line, end_line))
}

pub fn enc_fs_open_download(layout: &SandboxLayout, dek: &Dek, path: &str) -> Result<(String, u64, DecryptReader<fs::File>)> {
    let index = load_encrypted_index(layout, dek)?;
    let (sbx_path, Some(f)) = resolve_encrypted_file_path(layout, &index, path, "cannot download directory '/workspace'")? else {
        return Err(SandboxError::not_found(format!("file '{path}' not found")));
    };
    let mut file = fs::File::open(&f.ct_path)?;
    let actual_sha = sha256_reader(&mut file)?;
    if actual_sha != f.cipher_sha256 {
        return Err(SandboxError::crypto_auth(format!(
            "ciphertext digest mismatch for '{sbx_path}' (possible per-file rollback): expected {}, got {actual_sha}",
            f.cipher_sha256
        )));
    }
    file.seek(SeekFrom::Start(0))?;
    let reader = DecryptReader::new(dek, &file_domain_aad(&layout.id, &f.resolved), file)?;
    Ok((sbx_path, f.plain_size, reader))
}

fn enc_current_usage(layout: &SandboxLayout, index: &EncryptedWorkspaceIndex) -> u64 {
    let up_enc = fs::symlink_metadata(layout.upper_enc_path()).ok().filter(|m| m.file_type().is_file()).map_or(0, |m| m.len());
    let kc = layout.load_config().ok().map_or(0, |c| c.keychain_storage_bytes());
    index.estimated_ciphertext_bytes().saturating_add(up_enc).saturating_add(kc)
}

fn check_encrypted_quota(layout: &SandboxLayout, index: &EncryptedWorkspaceIndex, additional: u64, quota: u64) -> Result<()> {
    layout.check_quota_with_current(enc_current_usage(layout, index), additional, quota)
}

#[allow(clippy::too_many_arguments)]
fn enc_write_with_index_inner(
    layout: &SandboxLayout, dek: &Dek, index: &mut EncryptedWorkspaceIndex, path: &str, data: &[u8],
    append: bool, create_new: bool, mkdirs: bool, mode_octal: Option<&str>, default_mode: u32, quota_bytes: u64,
) -> Result<FsWriteOutput> {
    if append && create_new {
        return Err(SandboxError::invalid_arg("cannot combine append and create_new"));
    }
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() { return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'")); }
    let parsed_mode = match mode_octal { Some(_) => parse_octal_mode(mode_octal)?, None => default_mode };
    if create_new {
        let parent_resolved = resolve_parent_symlinks_in_index(index, &rel)?;
        if index.entries.contains_key(&parent_resolved) {
            return Err(SandboxError::file_exists(format!("file '{sbx_path}' already exists")));
        }
    }
    let resolved = resolve_index_symlinks(index, &rel, 40)?;
    if resolved.is_empty() { return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'")); }

    if let Some((parent, _)) = resolved.rsplit_once('/') {
        match index.entries.get(parent) {
            Some(EncryptedEntryMeta::Dir { .. }) => {}
            Some(_) => return Err(SandboxError::invalid_arg(format!("parent path '/workspace/{parent}' is not a directory"))),
            None if mkdirs => ensure_parent_dirs_in_index(index, &resolved)?,
            None => return Err(SandboxError::not_found(format!("parent directory '/workspace/{parent}' does not exist"))),
        }
    }
    let (existing_size, existing_mode, existing_cipher_sha) = match index.entries.get(&resolved) {
        Some(_) if create_new => return Err(SandboxError::file_exists(format!("file '{sbx_path}' already exists"))),
        Some(EncryptedEntryMeta::Dir { .. }) => return Err(SandboxError::invalid_arg(format!("cannot overwrite directory '{sbx_path}' with a file"))),
        Some(EncryptedEntryMeta::File { plain_size, mode, cipher_sha256, .. }) => (Some(*plain_size), Some(*mode), Some(cipher_sha256.clone())),
        _ => (None, None, None),
    };
    let new_plain = if append { existing_size.unwrap_or(0).saturating_add(data.len() as u64) } else { data.len() as u64 };
    check_encrypted_quota(layout, index, encrypted_framed_size(new_plain).saturating_sub(existing_size.map_or(0, encrypted_framed_size)), quota_bytes)?;

    let stage = tempfile::Builder::new().prefix(".rsbx_enc_stage_").tempdir_in(&layout.root)?;
    let (plain_size, plain_sha256, cipher_sha256) = if append && let Some(ref exp_sha) = existing_cipher_sha {
        let ct_file = layout.workspace_dir().join(&resolved);
        if !ct_file.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted ciphertext blob for '{sbx_path}'"))); }
        let verified_ct = VerifyingCipherReader::new(fs::File::open(&ct_file)?, exp_sha, &sbx_path);
        let dec = DecryptReader::new(dek, &file_domain_aad(&layout.id, &resolved), verified_ct)?;
        encrypt_reader_to_dir(&layout.id, stage.path(), dek, &resolved, Read::chain(dec, Cursor::new(data)))?
    } else {
        encrypt_reader_to_dir(&layout.id, stage.path(), dek, &resolved, Cursor::new(data))?
    };

    let final_mode = match (mode_octal, existing_mode) { (None, Some(prev)) if append => prev & 0o0777, _ => parsed_mode & 0o0777 };
    let mut next_index = index.clone();
    next_index.entries.insert(resolved.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode: final_mode });
    commit_encrypted_delta(layout, dek, stage.path(), std::slice::from_ref(&resolved), &next_index)?;
    *index = next_index;
    Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") })
}

#[allow(clippy::too_many_arguments)]
pub fn enc_fs_write(layout: &SandboxLayout, dek: &Dek, path: &str, data: &[u8], append: bool, mkdirs: bool, mode_octal: Option<&str>, quota_bytes: u64) -> Result<FsWriteOutput> {
    enc_fs_write_with_opts(layout, dek, path, data, append, false, mkdirs, mode_octal, quota_bytes)
}

#[allow(clippy::too_many_arguments)]
pub fn enc_fs_write_with_opts(
    layout: &SandboxLayout, dek: &Dek, path: &str, data: &[u8], append: bool, create_new: bool, mkdirs: bool, mode_octal: Option<&str>, quota_bytes: u64,
) -> Result<FsWriteOutput> {
    let mut index = load_encrypted_index(layout, dek)?;
    enc_write_with_index_inner(layout, dek, &mut index, path, data, append, create_new, mkdirs, mode_octal, 0o644, quota_bytes)
}

pub(crate) fn enc_write_bytes_with_index(layout: &SandboxLayout, dek: &Dek, index: &mut EncryptedWorkspaceIndex, sbx_path: &str, data: &[u8], quota_bytes: u64) -> Result<()> {
    enc_write_with_index_inner(layout, dek, index, sbx_path, data, false, false, true, None, 0o600, quota_bytes).map(|_| ())
}

pub(crate) type EncReadBytesResult = (EncryptedWorkspaceIndex, Option<(String, Zeroizing<Vec<u8>>)>);

pub(crate) fn enc_read_bytes_with_index(layout: &SandboxLayout, dek: &Dek, sbx_path: &str) -> Result<EncReadBytesResult> {
    let (_, rel_buf) = workspace_rel_path(sbx_path)?;
    let index = load_encrypted_index(layout, dek)?;
    if rel_buf.as_os_str().is_empty() { return Ok((index, None)); }
    let (_, Some(f)) = resolve_encrypted_file_path(layout, &index, sbx_path, "database path cannot be '/workspace' root")? else { return Ok((index, None)); };
    let mut out = Zeroizing::new(Vec::new());
    decrypt_stream_verified(
        dek,
        &file_domain_aad(&layout.id, &f.resolved),
        fs::File::open(&f.ct_path)?,
        &mut *out,
        &f.cipher_sha256,
        sbx_path,
    )?;
    Ok((index, Some((f.resolved, out))))
}

pub(crate) fn enc_remaining_quota_bytes(layout: &SandboxLayout, index: &EncryptedWorkspaceIndex, existing_plain_len: u64, quota_bytes: u64) -> u64 {
    if quota_bytes == 0 {
        return u64::MAX;
    }
    let old_framed = if existing_plain_len > 0 { encrypted_framed_size(existing_plain_len) } else { 0 };
    quota_bytes.saturating_sub(enc_current_usage(layout, index).saturating_sub(old_framed))
}

pub fn enc_fs_rm(layout: &SandboxLayout, dek: &Dek, path: &str, recursive: bool) -> Result<String> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() { return Err(SandboxError::invalid_arg("cannot remove '/workspace' root itself; use `rsandbox reset`")); }
    let mut index = load_encrypted_index(layout, dek)?;
    let target_rel = resolve_parent_symlinks_in_index(&index, &rel)?;
    let meta = index.entries.get(&target_rel).cloned().ok_or_else(|| SandboxError::not_found(format!("path '{sbx_path}' not found")))?;

    let (mut deleted_rels, mut dir_to_delete) = (Vec::new(), None);
    if matches!(meta, EncryptedEntryMeta::Dir { .. }) {
        let prefix = format!("{target_rel}/");
        let children: Vec<(String, bool)> = index_prefix_range(&index, &prefix)
            .map(|(k, m)| (k.clone(), matches!(m, EncryptedEntryMeta::File { .. })))
            .collect();
        if !children.is_empty() && !recursive {
            return Err(SandboxError::invalid_arg(format!("cannot remove non-empty directory '{sbx_path}' without --recursive")));
        }
        for (c, is_file) in children {
            index.entries.remove(&c);
            if is_file { deleted_rels.push(c); }
        }
        index.entries.remove(&target_rel);
        dir_to_delete = Some(layout.workspace_dir().join(&target_rel));
    } else {
        index.entries.remove(&target_rel);
        if matches!(meta, EncryptedEntryMeta::File { .. }) {
            deleted_rels.push(target_rel);
        }
    }
    commit_encrypted_delta_with_deletes(layout, dek, &layout.root, &[], &deleted_rels, &index)?;
    if let Some(d) = dir_to_delete && d.is_dir() { let _ = force_remove_dir_all(&d); }
    Ok(sbx_path)
}

pub fn enc_fs_cp_in(layout: &SandboxLayout, dek: &Dek, host_src: &Path, sandbox_dst: &str, quota_bytes: u64) -> Result<String> {
    let src_meta = validate_host_cp_in_source(host_src)?;
    let (sbx_path, rel_buf) = workspace_rel_path(sandbox_dst)?;
    let rel = rel_to_str(&rel_buf)?;
    let mut index = load_encrypted_index(layout, dek)?;
    let mut deleted_rels = Vec::new();
    let mut updated_rels = Vec::new();
    let stage = tempfile::Builder::new().prefix(".rsbx_enc_cpin_").tempdir_in(&layout.root)?;

    if src_meta.file_type().is_dir() {
        let resolved = if rel.is_empty() { String::new() } else { resolve_index_symlinks(&index, &rel, 40)? };
        let (added, replaced) = validate_host_dir_in_plan(host_src, &resolved, &index, 0)?;
        check_encrypted_quota(layout, &index, added.saturating_sub(replaced), quota_bytes)?;
        enc_copy_host_dir_in(layout, dek, stage.path(), host_src, &resolved, &mut index, &mut updated_rels, &mut deleted_rels, 0)?;
    } else {
        if rel.is_empty() { return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'")); }
        let resolved = resolve_index_symlinks(&index, &rel, 40)?;
        if resolved.is_empty() { return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'")); }
        let old_framed = match index.entries.get(&resolved) {
            Some(EncryptedEntryMeta::Dir { .. }) => return Err(SandboxError::invalid_arg(format!("cannot overwrite directory '{sbx_path}' with a file"))),
            Some(EncryptedEntryMeta::File { plain_size, .. }) => encrypted_framed_size(*plain_size),
            _ => 0,
        };
        check_encrypted_quota(layout, &index, encrypted_framed_size(src_meta.len()).saturating_sub(old_framed), quota_bytes)?;
        ensure_parent_dirs_in_index(&mut index, &resolved)?;
        let f = open_regular_file_nofollow(host_src, &host_src.display().to_string())?;
        let mode = f.metadata()?.permissions().mode() & 0o0777;
        let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(&layout.id, stage.path(), dek, &resolved, f)?;
        index.entries.insert(resolved.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode });
        updated_rels.push(resolved);
    }
    commit_encrypted_delta_with_deletes(layout, dek, stage.path(), &updated_rels, &deleted_rels, &index)?;
    Ok(sbx_path)
}

fn export_encrypted_subtree(layout: &SandboxLayout, dek: &Dek, index: &EncryptedWorkspaceIndex, prefix: &str, host_dst: &Path) -> Result<()> {
    fs::create_dir_all(host_dst)?;
    for (k, meta) in index_prefix_range(index, prefix) {
        let Some(sub) = k.strip_prefix(prefix).filter(|s| !s.is_empty()) else { continue };
        validate_safe_rel(k)?;
        let dst = host_dst.join(sub);
        match meta {
            EncryptedEntryMeta::Dir { mode } => { fs::create_dir_all(&dst)?; let _ = fs::set_permissions(&dst, fs::Permissions::from_mode((*mode & 0o777) | 0o700)); }
            EncryptedEntryMeta::File { mode, cipher_sha256, .. } => decrypt_file_atomic(
                dek,
                &file_domain_aad(&layout.id, k),
                &layout.workspace_dir().join(k),
                &dst,
                *mode,
                cipher_sha256,
                &format!("/workspace/{k}"),
            )?,
            EncryptedEntryMeta::Symlink { target } => {
                validate_safe_symlink_target(sub, target)?;
                if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
                remove_existing_node(&dst);
                symlink(target, &dst)?;
            }
        }
    }
    Ok(())
}

pub fn enc_fs_cp_out(layout: &SandboxLayout, dek: &Dek, sandbox_src: &str, host_dst: &Path) -> Result<String> {
    let (sbx_path, rel_buf) = workspace_rel_path(sandbox_src)?;
    let rel = rel_to_str(&rel_buf)?;
    let index = load_encrypted_index(layout, dek)?;
    if rel.is_empty() { export_encrypted_subtree(layout, dek, &index, "", host_dst)?; return Ok(sbx_path); }
    let resolved = resolve_index_symlinks(&index, &rel, 40)?;
    match index.entries.get(&resolved) {
        Some(EncryptedEntryMeta::File { mode, cipher_sha256, .. }) => {
            validate_safe_rel(&resolved)?;
            decrypt_file_atomic(
                dek,
                &file_domain_aad(&layout.id, &resolved),
                &layout.workspace_dir().join(&resolved),
                host_dst,
                *mode,
                cipher_sha256,
                &sbx_path,
            )?;
            Ok(sbx_path)
        }
        Some(EncryptedEntryMeta::Dir { .. }) => { export_encrypted_subtree(layout, dek, &index, &format!("{resolved}/"), host_dst)?; Ok(sbx_path) }
        _ => Err(SandboxError::not_found(format!("path '{sbx_path}' not found"))),
    }
}

fn validate_host_dir_in_plan(host_dir: &Path, base_rel: &str, index: &EncryptedWorkspaceIndex, depth: usize) -> Result<(u64, u64)> {
    if depth > crate::storage::MAX_WORKSPACE_DEPTH {
        return Err(SandboxError::invalid_arg(format!(
            "host source directory nesting exceeds maximum supported depth ({})",
            crate::storage::MAX_WORKSPACE_DEPTH
        )));
    }
    if !base_rel.is_empty() && index.entries.get(base_rel).is_some_and(|e| !matches!(e, EncryptedEntryMeta::Dir { .. })) {
        return Err(SandboxError::invalid_arg(format!("destination '/workspace/{base_rel}' exists and is not a directory")));
    }
    let (mut added, mut replaced) = (0u64, 0u64);
    for entry in fs::read_dir(host_dir)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| SandboxError::invalid_arg("non-UTF-8 filename in host source directory"))?;
        let child_rel = if base_rel.is_empty() { name } else { format!("{base_rel}/{name}") };
        let sp = entry.path();
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            let (sa, sr) = validate_host_dir_in_plan(&sp, &child_rel, index, depth + 1)?;
            added = added.saturating_add(sa);
            replaced = replaced.saturating_add(sr);
        } else if meta.file_type().is_symlink() || meta.file_type().is_file() {
            if meta.file_type().is_symlink() { validate_safe_symlink_target(&child_rel, &fs::read_link(&sp)?.to_string_lossy())?; }
            match index.entries.get(&child_rel) {
                Some(EncryptedEntryMeta::Dir { .. }) => return Err(SandboxError::invalid_arg(format!("cannot overwrite existing directory '/workspace/{child_rel}'"))),
                Some(EncryptedEntryMeta::File { plain_size, .. }) => replaced = replaced.saturating_add(encrypted_framed_size(*plain_size)),
                _ => {}
            }
            if meta.file_type().is_file() { added = added.saturating_add(encrypted_framed_size(meta.len())); }
        }
    }
    Ok((added, replaced))
}

#[allow(clippy::too_many_arguments)]
fn enc_copy_host_dir_in(
    layout: &SandboxLayout,
    dek: &Dek,
    stage_dir: &Path,
    host_dir: &Path,
    base_rel: &str,
    index: &mut EncryptedWorkspaceIndex,
    updated_rels: &mut Vec<String>,
    deleted_rels: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    if depth > crate::storage::MAX_WORKSPACE_DEPTH {
        return Err(SandboxError::invalid_arg(format!(
            "host source directory nesting exceeds maximum supported depth ({})",
            crate::storage::MAX_WORKSPACE_DEPTH
        )));
    }
    let dir_mode = fs::symlink_metadata(host_dir).map_or(0o755, |m| m.permissions().mode() & 0o0777);
    if !base_rel.is_empty() {
        ensure_parent_dirs_in_index(index, base_rel)?;
        match index.entries.get(base_rel) {
            Some(EncryptedEntryMeta::Dir { .. }) | None => { index.entries.entry(base_rel.to_string()).or_insert(EncryptedEntryMeta::Dir { mode: dir_mode }); }
            Some(_) => return Err(SandboxError::invalid_arg(format!("destination '/workspace/{base_rel}' exists and is not a directory"))),
        }
    }
    for entry in fs::read_dir(host_dir)? {
        let entry = entry?;
        let name = entry.file_name().into_string().map_err(|_| SandboxError::invalid_arg("non-UTF-8 filename in host source directory"))?;
        let child_rel = if base_rel.is_empty() { name } else { format!("{base_rel}/{name}") };
        let sp = entry.path();
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            enc_copy_host_dir_in(layout, dek, stage_dir, &sp, &child_rel, index, updated_rels, deleted_rels, depth + 1)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?.to_string_lossy().into_owned();
            validate_safe_symlink_target(&child_rel, &target)?;
            if matches!(index.entries.get(&child_rel), Some(EncryptedEntryMeta::File { .. })) { deleted_rels.push(child_rel.clone()); }
            index.entries.insert(child_rel, EncryptedEntryMeta::Symlink { target });
        } else if meta.file_type().is_file() {
            let f = open_regular_file_nofollow(&sp, &sp.display().to_string())?;
            let mode = f.metadata()?.permissions().mode() & 0o0777;
            let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(&layout.id, stage_dir, dek, &child_rel, f)?;
            index.entries.insert(child_rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode });
            updated_rels.push(child_rel);
        }
    }
    Ok(())
}

fn ensure_parent_dirs_in_index(index: &mut EncryptedWorkspaceIndex, rel: &str) -> Result<()> {
    let mut cur = String::new();
    let parts: Vec<&str> = rel.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if !cur.is_empty() { cur.push('/'); }
        cur.push_str(seg);
        match index.entries.get(&cur) {
            Some(EncryptedEntryMeta::Dir { .. }) => {}
            Some(_) => return Err(SandboxError::invalid_arg(format!("parent path '/workspace/{cur}' is not a directory"))),
            None => { index.entries.insert(cur.clone(), EncryptedEntryMeta::Dir { mode: 0o755 }); }
        }
    }
    Ok(())
}

fn resolve_index_symlinks(index: &EncryptedWorkspaceIndex, start: &str, max_hops: usize) -> Result<String> {
    if start.is_empty() { return Ok(String::new()); }
    let mut worklist: VecDeque<String> = start.split('/').filter(|s| !s.is_empty() && *s != ".").map(String::from).collect();
    let (mut stack, mut hops) = (Vec::<String>::new(), 0usize);
    while let Some(seg) = worklist.pop_front() {
        if seg == ".." {
            if stack.pop().is_none() { return Err(SandboxError::path_escape(format!("symlink in '{start}' escapes /workspace"))); }
            continue;
        }
        let cand = if stack.is_empty() { seg.clone() } else { format!("{}/{seg}", stack.join("/")) };
        if let Some(EncryptedEntryMeta::Symlink { target }) = index.entries.get(&cand) {
            hops += 1;
            if hops > max_hops { return Err(SandboxError::path_escape("symlink loop detected in encrypted workspace")); }
            validate_safe_symlink_target(&cand, target)?;
            let mut expanded = Vec::new();
            for c in Path::new(target).components() {
                match c {
                    Component::CurDir => {}
                    Component::Normal(s) => expanded.push(s.to_string_lossy().into_owned()),
                    Component::ParentDir => expanded.push("..".to_string()),
                    _ => return Err(SandboxError::path_escape(format!("invalid symlink target '{target}'"))),
                }
            }
            for item in expanded.into_iter().rev() { worklist.push_front(item); }
        } else {
            stack.push(seg);
        }
    }
    Ok(stack.join("/"))
}

fn meta_to_entry_info(name: String, path: String, meta: &EncryptedEntryMeta) -> FsEntryInfo {
    let (kind, size, mode) = match meta {
        EncryptedEntryMeta::File { plain_size, mode, .. } => ("file", *plain_size, format!("{:04o}", mode & 0o0777)),
        EncryptedEntryMeta::Dir { mode } => ("dir", 0, format!("{:04o}", mode & 0o0777)),
        EncryptedEntryMeta::Symlink { .. } => ("symlink", 0, "0777".into()),
    };
    FsEntryInfo { name, path, kind: kind.into(), size, mode }
}

pub fn enc_fs_patch(layout: &SandboxLayout, dek: &Dek, path: &str, spec: &FsPatchSpec, dry_run: bool, quota_bytes: u64) -> Result<FsPatchOutput> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() { return Err(SandboxError::invalid_arg("cannot `fs patch` directory '/workspace'")); }
    let mut index = load_encrypted_index(layout, dek)?;
    let resolved = resolve_index_symlinks(&index, &rel, 40)?;
    if resolved.is_empty() { return Err(SandboxError::invalid_arg("cannot `fs patch` directory '/workspace'")); }
    let (plain_size, file_mode, expected_cipher_sha) = match index.entries.get(&resolved) {
        Some(EncryptedEntryMeta::File { plain_size, mode, cipher_sha256, .. }) => (*plain_size, *mode, cipher_sha256.clone()),
        Some(EncryptedEntryMeta::Dir { .. }) => return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' is a directory, not a regular file"))),
        _ => return Err(SandboxError::not_found(format!("file '{sbx_path}' not found"))),
    };
    if plain_size > MAX_FS_PATCH_BYTES as u64 {
        return Err(SandboxError::invalid_arg(format!("file '{sbx_path}' ({plain_size} bytes) exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)")));
    }
    let ct_path = layout.workspace_dir().join(&resolved);
    if !ct_path.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted ciphertext blob for '{sbx_path}'"))); }
    let mut sink = BoundedPlainSink::new(MAX_FS_PATCH_BYTES + 1);
    decrypt_stream_verified(
        dek,
        &file_domain_aad(&layout.id, &resolved),
        fs::File::open(&ct_path)?,
        &mut sink,
        &expected_cipher_sha,
        &sbx_path,
    )?;
    if sink.total_seen > MAX_FS_PATCH_BYTES as u64 || sink.buf.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!("file '{sbx_path}' exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)")));
    }
    let original = Zeroizing::new(String::from_utf8(std::mem::take(&mut *sink.buf))
        .map_err(|_| SandboxError::invalid_arg(format!("cannot patch non-UTF-8 binary file '{sbx_path}'")))?);
    finish_fs_patch(sbx_path, &original, spec, dry_run, |updated| {
        check_encrypted_quota(layout, &index, encrypted_framed_size(updated.len() as u64).saturating_sub(encrypted_framed_size(plain_size)), quota_bytes)?;
        let stage = tempfile::Builder::new().prefix(".rsbx_enc_patch_").tempdir_in(&layout.root)?;
        let (new_plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(&layout.id, stage.path(), dek, &resolved, Cursor::new(updated.as_bytes()))?;
        let mut next_index = index.clone();
        next_index.entries.insert(resolved.clone(), EncryptedEntryMeta::File { plain_size: new_plain_size, plain_sha256, cipher_sha256, mode: file_mode });
        commit_encrypted_delta(layout, dek, stage.path(), std::slice::from_ref(&resolved), &next_index)?;
        index = next_index;
        Ok(())
    })
}

fn resolve_enc_base(layout: &SandboxLayout, dek: &Dek, base_path: Option<&str>) -> Result<(String, EncryptedWorkspaceIndex, String, String)> {
    let (base_sbx, base_rel_buf) = workspace_rel_path(base_path.unwrap_or("/workspace"))?;
    let base_rel = rel_to_str(&base_rel_buf)?;
    let index = load_encrypted_index(layout, dek)?;
    let resolved = if base_rel.is_empty() { String::new() } else { resolve_index_symlinks(&index, &base_rel, 40)? };
    if !resolved.is_empty() && !index.entries.contains_key(&resolved) {
        return Err(SandboxError::not_found(format!("base path '{base_sbx}' not found")));
    }
    let prefix_slash = if resolved.is_empty() { String::new() } else { format!("{resolved}/") };
    Ok((base_sbx, index, resolved, prefix_slash))
}

fn for_each_index_under_base<'a>(
    index: &'a EncryptedWorkspaceIndex, resolved_base: &str, prefix_slash: &str,
    mut f: impl FnMut(&'a str, &'a str, &'a EncryptedEntryMeta) -> bool,
) {
    let iter: Box<dyn Iterator<Item = (&String, &EncryptedEntryMeta)>> = if resolved_base.is_empty() {
        Box::new(index.entries.iter())
    } else {
        Box::new(index.entries.range(resolved_base.to_string()..))
    };
    for (rel_str, meta) in iter {
        let rel_under = if resolved_base.is_empty() || rel_str == resolved_base { rel_str.as_str() }
            else if let Some(rest) = rel_str.strip_prefix(prefix_slash) { rest }
            else if rel_str.as_str() > prefix_slash { break; }
            else { continue; };
        if !f(rel_str, rel_under, meta) { break; }
    }
}

pub fn enc_fs_glob(layout: &SandboxLayout, dek: &Dek, opts: &FsGlobOptions) -> Result<FsGlobOutput> {
    let matcher = compile_glob_matcher(&opts.pattern)?;
    let max_results = opts.max_results.clamp(1, MAX_GLOB_RESULTS);
    let (base_sbx, index, resolved_base, prefix_slash) = resolve_enc_base(layout, dek, opts.base_path.as_deref())?;
    let (mut entries, mut truncated) = (Vec::new(), false);

    for_each_index_under_base(&index, &resolved_base, &prefix_slash, |rel_str, rel_under, meta| {
        let (kind, size) = match meta {
            EncryptedEntryMeta::File { plain_size, .. } => ("file", *plain_size),
            EncryptedEntryMeta::Dir { .. } => if !opts.include_dirs || rel_str == resolved_base { return true; } else { ("dir", 0) },
            EncryptedEntryMeta::Symlink { .. } => ("symlink", 0),
        };
        if matcher.is_match(rel_under) || matcher.is_match(rel_str) {
            if entries.len() >= max_results { truncated = true; return false; }
            entries.push(FsGlobEntry { path: format!("/workspace/{rel_str}"), kind: kind.into(), size });
        }
        true
    });
    Ok(FsGlobOutput { base_path: base_sbx, pattern: opts.pattern.clone(), entries, truncated })
}

struct EncGrepFileResult {
    pos: usize,
    plain_len: usize,
    matches: Vec<FsGrepMatch>,
    truncated: bool,
}

pub fn enc_fs_grep(layout: &SandboxLayout, dek: &Dek, opts: &FsGrepOptions) -> Result<FsGrepOutput> {
    let regex = compile_grep_regex(opts)?;
    let glob_matcher = opts.glob.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(compile_glob_matcher).transpose()?;
    let (max_matches, max_file_bytes) = (opts.max_matches.clamp(1, MAX_GREP_MATCHES), opts.max_file_bytes.clamp(1, MAX_GREP_FILE_BYTES));
    let (base_sbx, index, resolved_base, prefix_slash) = resolve_enc_base(layout, dek, opts.base_path.as_deref())?;
    let deadline = Instant::now() + MAX_GREP_DURATION;

    let mut candidates = Vec::new();
    for_each_index_under_base(&index, &resolved_base, &prefix_slash, |rel_str, rel_under, meta| {
        if let EncryptedEntryMeta::File { plain_size, cipher_sha256, .. } = meta && *plain_size <= max_file_bytes as u64 && matches_grep_glob_filter(glob_matcher.as_ref(), rel_str, rel_under) {
            candidates.push((rel_str.to_string(), *plain_size, cipher_sha256.clone()));
        }
        true
    });

    let (mut matches, mut files_scanned, mut bytes_scanned, mut output_bytes, mut truncated) =
        (Vec::<FsGrepMatch>::new(), 0usize, 0usize, 0usize, false);
    let (ws_dir, sbx_id) = (layout.workspace_dir(), layout.id.as_str());

    for chunk in candidates.chunks(16) {
        if Instant::now() >= deadline
            || bytes_scanned >= MAX_GREP_TOTAL_SCAN_BYTES
            || matches.len() >= max_matches
            || output_bytes >= MAX_GREP_OUTPUT_BYTES
        {
            truncated = true;
            break;
        }
        let rem_matches_chunk = max_matches.saturating_sub(matches.len());
        let rem_out_chunk = MAX_GREP_OUTPUT_BYTES.saturating_sub(output_bytes);
        let shared_scanned = AtomicUsize::new(bytes_scanned);
        let shared_out = AtomicUsize::new(output_bytes);
        let indexed: Vec<(usize, &(String, u64, String))> = chunk.iter().enumerate().collect();
        let results: Mutex<Vec<EncGrepFileResult>> = Mutex::new(Vec::with_capacity(indexed.len()));
        run_parallel_items_bounded(&indexed, 8, |(pos, (rel_str, plain_size, expected_cipher_sha))| {
            if Instant::now() >= deadline
                || shared_scanned.load(Ordering::Relaxed) >= MAX_GREP_TOTAL_SCAN_BYTES
                || shared_out.load(Ordering::Relaxed) >= MAX_GREP_OUTPUT_BYTES
            {
                lock_unpoisoned(&results).push(EncGrepFileResult {
                    pos: *pos,
                    plain_len: 0,
                    matches: Vec::new(),
                    truncated: true,
                });
                return Ok(());
            }
            let ct_path = ws_dir.join(rel_str);
            if !ct_path.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted ciphertext blob for '/workspace/{rel_str}'"))); }
            let plain: Zeroizing<Vec<u8>> = if *plain_size <= CHUNK_SIZE as u64 {
                let raw_ct = fs::read(&ct_path)?;
                let actual_sha = hex::encode(Sha256::digest(&raw_ct));
                if actual_sha != *expected_cipher_sha {
                    return Err(SandboxError::crypto_auth(format!(
                        "ciphertext digest mismatch for '/workspace/{rel_str}' (possible per-file rollback): expected {expected_cipher_sha}, got {actual_sha}"
                    )));
                }
                Zeroizing::new(decrypt_bytes(dek, &file_domain_aad(sbx_id, rel_str), &raw_ct)?)
            } else {
                let mut buf = Zeroizing::new(Vec::with_capacity((*plain_size as usize).min(64 * 1024)));
                let verified_ct = VerifyingCipherReader::new(fs::File::open(&ct_path)?, expected_cipher_sha, format!("/workspace/{rel_str}"));
                DecryptReader::new(dek, &file_domain_aad(sbx_id, rel_str), verified_ct)?.take((max_file_bytes as u64) + 1).read_to_end(&mut buf)?;
                buf
            };
            let oversized = plain.len() > max_file_bytes;
            shared_scanned.fetch_add(plain.len().min(max_file_bytes), Ordering::Relaxed);
            let mut local_matches = Vec::new();
            let mut local_out_bytes = 0usize;
            let hit_cap = !oversized
                && grep_text_bytes_with_budget(
                    &format!("/workspace/{rel_str}"),
                    &plain,
                    &regex,
                    opts.context_before,
                    opts.context_after,
                    rem_matches_chunk,
                    &mut local_out_bytes,
                    rem_out_chunk.max(1),
                    &mut local_matches,
                );
            shared_out.fetch_add(local_out_bytes, Ordering::Relaxed);
            lock_unpoisoned(&results).push(EncGrepFileResult {
                pos: *pos,
                plain_len: plain.len(),
                matches: local_matches,
                truncated: oversized || hit_cap,
            });
            Ok(())
        })?;

        let mut ordered = results.into_inner().unwrap_or_else(|e| e.into_inner());
        ordered.sort_by_key(|r| r.pos);
        for item in ordered {
            let rem = MAX_GREP_TOTAL_SCAN_BYTES.saturating_sub(bytes_scanned);
            if rem == 0 { truncated = true; break; }
            if item.plain_len == 0 && item.truncated && item.matches.is_empty() {
                truncated = true;
                break;
            }
            if item.plain_len > max_file_bytes.min(rem) {
                bytes_scanned = bytes_scanned.saturating_add(max_file_bytes.min(rem));
                truncated = true;
                if bytes_scanned >= MAX_GREP_TOTAL_SCAN_BYTES { break; }
                continue;
            }
            files_scanned += 1;
            bytes_scanned = bytes_scanned.saturating_add(item.plain_len);
            for m in item.matches {
                let cost = grep_match_bytes(&m);
                if matches.len() >= max_matches
                    || (!matches.is_empty() && output_bytes.saturating_add(cost) > MAX_GREP_OUTPUT_BYTES)
                {
                    truncated = true;
                    break;
                }
                output_bytes = output_bytes.saturating_add(cost);
                matches.push(m);
            }
            if item.truncated || matches.len() >= max_matches || output_bytes >= MAX_GREP_OUTPUT_BYTES {
                truncated = true;
                break;
            }
        }
        if truncated { break; }
    }
    Ok(FsGrepOutput { base_path: base_sbx, pattern: opts.pattern.clone(), matches, files_scanned, bytes_scanned, truncated })
}

pub fn reencrypt_workspace_for_fork(
    src_scope_id: &str, src_ws_dir: &Path, src_index_path: &Path, src_dek: &Dek,
    dst_layout: &SandboxLayout, dst_dek: &Dek,
) -> Result<EncryptedWorkspaceIndex> {
    recover_flush_paths(src_ws_dir, src_index_path)?;
    let src_index = read_encrypted_index_at(src_scope_id, src_index_path, src_dek)?;
    let (mut dst_entries, mut files) = (BTreeMap::new(), Vec::new());
    for (rel, meta) in &src_index.entries {
        validate_safe_rel(rel)?;
        match meta {
            EncryptedEntryMeta::Dir { mode } => { dst_entries.insert(rel.clone(), EncryptedEntryMeta::Dir { mode: *mode }); }
            EncryptedEntryMeta::Symlink { target } => {
                validate_safe_symlink_target(rel, target)?;
                dst_entries.insert(rel.clone(), EncryptedEntryMeta::Symlink { target: target.clone() });
            }
            EncryptedEntryMeta::File { mode, cipher_sha256, .. } => files.push((rel.clone(), *mode, cipher_sha256.clone())),
        }
    }
    let reencrypted: Mutex<Vec<(String, EncryptedEntryMeta)>> = Mutex::new(Vec::with_capacity(files.len()));
    run_parallel_items_bounded(&files, 8, |(rel, mode, expected_cipher_sha)| {
        let src_ct = src_ws_dir.join(rel);
        if !src_ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing source encrypted blob for '{src_scope_id}/{rel}'"))); }
        let verified_ct = VerifyingCipherReader::new(fs::File::open(&src_ct)?, expected_cipher_sha, format!("{src_scope_id}/{rel}"));
        let dec = DecryptReader::new(src_dek, &file_domain_aad(src_scope_id, rel), verified_ct)?;
        let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir_opts(&dst_layout.id, &dst_layout.workspace_dir(), dst_dek, rel, dec, false)?;
        lock_unpoisoned(&reencrypted).push((rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode: *mode }));
        Ok(())
    })?;
    for (rel, meta) in reencrypted.into_inner().unwrap_or_else(|e| e.into_inner()) { dst_entries.insert(rel, meta); }
    let dst_index = EncryptedWorkspaceIndex { entries: dst_entries, tmpfs_stats: HashMap::new() };
    save_encrypted_index(dst_layout, dst_dek, &dst_index)?;
    Ok(dst_index)
}

#[cfg(test)]
mod pass4_tests {
    use super::*;
    use crate::config::{AppContext, SyncMode};
    use crate::crypto::Dek;
    use crate::error::ErrorCode;
    use tempfile::TempDir;

    #[test]
    fn test_pass4_enc_ws_missing_blob_fails_closed_and_preserves_readonly_mode() {
        let tmp = TempDir::new().unwrap();
        let ctx = AppContext { home_dir: tmp.path().to_path_buf(), sync_mode: SyncMode::Off, object_store_cfg: None, master_kek: None };
        let layout = SandboxLayout::new(&ctx, "sbx_enc_p4");
        layout.ensure_dirs().unwrap();
        let dek = Dek::generate().unwrap();
        save_encrypted_index(&layout, &dek, &EncryptedWorkspaceIndex::default()).unwrap();

        enc_fs_write(&layout, &dek, "/workspace/secret.txt", b"sensitive", false, true, None, 1024 * 1024).unwrap();
        fs::remove_file(layout.workspace_dir().join("secret.txt")).unwrap();
        assert_eq!(enc_fs_read(&layout, &dek, "/workspace/secret.txt", 4096, None, None).unwrap_err().code, ErrorCode::CryptoAuthFailed);
        enc_fs_rm(&layout, &dek, "/workspace/secret.txt", false).unwrap();

        enc_fs_write(&layout, &dek, "/workspace/log.txt", b"line1\n", false, true, None, 1024 * 1024).unwrap();
        enc_fs_write(&layout, &dek, "/workspace/log.txt", b"line2\n", true, true, None, 1024 * 1024).unwrap();
        assert_eq!(enc_fs_read(&layout, &dek, "/workspace/log.txt", 4096, None, None).unwrap().content, "line1\nline2\n");

        #[cfg(unix)]
        {
            let host_src = tmp.path().join("ro.txt");
            fs::write(&host_src, b"immutable").unwrap();
            fs::set_permissions(&host_src, fs::Permissions::from_mode(0o444)).unwrap();
            enc_fs_cp_in(&layout, &dek, &host_src, "/workspace/ro.txt", 1024 * 1024).unwrap();
            let ram = TempDir::new().unwrap();
            let baseline = populate_tmpfs_from_encrypted_cache(&layout, &dek, ram.path()).unwrap();
            flush_tmpfs_to_encrypted_cache(&layout, &dek, ram.path(), &baseline).unwrap();
            assert_eq!(enc_fs_stat(&layout, &dek, "/workspace/ro.txt").unwrap().mode.as_deref(), Some("0444"));
        }
    }
}
