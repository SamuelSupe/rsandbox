use crate::crypto::{
    CHUNK_SIZE, DecryptReader, Dek, decrypt_bytes, decrypt_stream, encrypt_bytes,
    encrypt_stream_with_hashes, encrypted_framed_size, file_domain_aad, local_index_domain_aad,
    sha256_reader,
};
use crate::error::{Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::fs_ops::{
    FsEntryInfo, FsReadOutput, FsStatOutput, FsWriteOutput, MAX_FS_READ_BYTES, finish_fs_patch,
    format_fs_read_output, open_confined_regular_file, open_regular_file_nofollow,
    parse_octal_mode, validate_host_cp_in_source, validate_line_range, workspace_rel_path,
};
use crate::storage::object_store::sync::run_parallel_items_bounded;
use crate::storage::patch::{
    FsGlobEntry, FsGlobOptions, FsGlobOutput, FsGrepMatch, FsGrepOptions, FsGrepOutput,
    FsPatchOutput, FsPatchSpec, MAX_FS_PATCH_BYTES, MAX_GLOB_RESULTS, MAX_GREP_DURATION,
    MAX_GREP_FILE_BYTES, MAX_GREP_MATCHES, MAX_GREP_TOTAL_SCAN_BYTES, compile_glob_matcher,
    compile_grep_regex, grep_text_bytes, matches_grep_glob_filter,
};
use crate::storage::{SandboxLayout, prune_empty_dirs, rel_to_str, validate_safe_rel, validate_safe_symlink_target};
use crate::util::lock_unpoisoned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{self, BufWriter, Cursor, Read, Write};
use std::ops::Bound;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EncryptedEntryMeta {
    File { plain_size: u64, plain_sha256: String, cipher_sha256: String, mode: u32 },
    Dir { mode: u32 },
    Symlink { target: String },
}

type TmpfsFileSig = (u64, u64, i64, i64, i64, i64, u32);
type TmpfsStatMap = HashMap<String, TmpfsFileSig>;

fn file_sig_from_meta(m: &fs::Metadata, mode: u32) -> TmpfsFileSig {
    (m.ino(), m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec(), mode)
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
pub fn load_encrypted_index(layout: &SandboxLayout, dek: &Dek) -> Result<EncryptedWorkspaceIndex> {
    recover_flush(layout)?;
    load_encrypted_index_at(&layout.id, &layout.encrypted_index_path(), dek)
}
pub fn load_encrypted_index_at(scope_id: &str, idx_path: &Path, dek: &Dek) -> Result<EncryptedWorkspaceIndex> {
    if !idx_path.is_file() { return Ok(EncryptedWorkspaceIndex::default()); }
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
    Ok(())
}

fn decrypt_file_atomic(dek: &Dek, aad: &str, src_ct: &Path, dst_plain: &Path, mode: u32) -> Result<()> {
    let parent = dst_plain.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_dec_").tempfile_in(parent)?;
    {
        let mut writer = BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
        decrypt_stream(dek, aad, fs::File::open(src_ct)?, &mut writer)?;
        writer.flush()?;
    }
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(dst_plain).map_err(|e| e.error)?;
    Ok(())
}

pub fn populate_tmpfs_from_encrypted_cache(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path) -> Result<EncryptedWorkspaceIndex> {
    populate_tmpfs_from_encrypted_dir(&layout.id, &layout.workspace_dir(), &layout.encrypted_index_path(), dek, tmpfs_dir)
}

pub fn populate_tmpfs_from_encrypted_dir(scope_id: &str, ct_root: &Path, index_path: &Path, dek: &Dek, tmpfs_dir: &Path) -> Result<EncryptedWorkspaceIndex> {
    recover_flush_paths(ct_root, index_path)?;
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

    let file_items: Vec<(String, u32)> = index.entries.iter().filter_map(|(r, m)| match m {
        EncryptedEntryMeta::File { mode, .. } => Some((r.clone(), *mode)),
        _ => None,
    }).collect();
    let stats_map: Mutex<TmpfsStatMap> = Mutex::new(HashMap::with_capacity(file_items.len()));
    let backdate = SystemTime::now().checked_sub(Duration::from_secs(2));
    run_parallel_items_bounded(&file_items, 8, |(rel, mode)| {
        let src_ct = ct_root.join(rel);
        if !src_ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted cache file for '{scope_id}/{rel}'"))); }
        let dst = tmpfs_dir.join(rel);
        if let Some(p) = dst.parent() { fs::create_dir_all(p)?; }
        let mut dst_f = fs::File::create(&dst)?;
        let eff_mode = (*mode & 0o777) | 0o600;
        dst_f.set_permissions(fs::Permissions::from_mode(eff_mode))?;
        {
            let mut bw = BufWriter::with_capacity(64 * 1024, &mut dst_f);
            decrypt_stream(dek, &file_domain_aad(scope_id, rel), fs::File::open(&src_ct)?, &mut bw)?;
            bw.flush()?;
        }
        if let Some(past) = backdate { let _ = dst_f.set_modified(past); }
        if let Ok(m) = dst_f.metadata() { lock_unpoisoned(&stats_map).insert(rel.clone(), file_sig_from_meta(&m, eff_mode & 0o0777)); }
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
    flush_tmpfs_to_encrypted_dir(&layout.id, &layout.workspace_dir(), &layout.encrypted_index_path(), dek, tmpfs_dir, prev_index)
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
                let fd = unsafe { libc::openat(dir_f.as_raw_fd(), cname.as_ptr(), flags) };
                if fd >= 0 { dir_f = unsafe { fs::File::from_raw_fd(fd) }; continue; }
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) {
                    unsafe { libc::unlinkat(dir_f.as_raw_fd(), cname.as_ptr(), 0) };
                } else if err.kind() != io::ErrorKind::NotFound { return Err(err.into()); }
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
        return Ok((Some(dir_f), fd_path));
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
                    Ok(m) if m.file_type().is_dir() => {}
                    Ok(_) => { let _ = fs::remove_file(&cur); fs::create_dir(&cur)?; }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir(&cur)?,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok((None, cur))
    }
}

fn remove_confined_tmpfs_entry(tmpfs_root: &Path, rel: &str) -> Result<()> {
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

pub fn flush_tmpfs_to_encrypted_cache_returning_index(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<EncryptedWorkspaceIndex> {
    flush_tmpfs_to_encrypted_dir_returning_index(&layout.id, &layout.workspace_dir(), &layout.encrypted_index_path(), dek, tmpfs_dir, prev_index)
}

fn remove_existing_node(p: &Path) {
    if let Ok(m) = fs::symlink_metadata(p) {
        if m.file_type().is_dir() { let _ = force_remove_dir_all(p); } else { let _ = fs::remove_file(p); }
    }
}

pub fn sync_encrypted_cache_into_tmpfs(layout: &SandboxLayout, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<EncryptedWorkspaceIndex> {
    let mut next = load_encrypted_index(layout, dek)?;
    let backdate = SystemTime::now().checked_sub(Duration::from_secs(2));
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
            EncryptedEntryMeta::File { mode, .. } => {
                let src_ct = layout.workspace_dir().join(rel);
                if !src_ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted blob for '{}/{rel}'", layout.id))); }
                let (_g, confined_parent) = open_anchored_tmpfs_dir(tmpfs_dir, parent_rel)?;
                let dst = confined_parent.join(leaf);
                if fs::symlink_metadata(&dst).is_ok_and(|m| m.file_type().is_dir()) { let _ = force_remove_dir_all(&dst); }
                let tmpfs_mode = (*mode & 0o777) | 0o600;
                decrypt_file_atomic(dek, &file_domain_aad(&layout.id, rel), &src_ct, &dst, tmpfs_mode)?;
                if let Ok(f) = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(&dst) {
                    if let Some(bt) = backdate { let _ = f.set_modified(bt); }
                    if let Ok(refreshed) = f.metadata() { next_stats.insert(rel.clone(), file_sig_from_meta(&refreshed, tmpfs_mode)); }
                }
            }
            EncryptedEntryMeta::Symlink { target } => {
                validate_safe_symlink_target(rel, target)?;
                let (_g, confined_parent) = open_anchored_tmpfs_dir(tmpfs_dir, parent_rel)?;
                let dst = confined_parent.join(leaf);
                remove_existing_node(&dst);
                symlink(target, &dst)?;
                next_stats.remove(rel);
            }
            EncryptedEntryMeta::Dir { .. } => {}
        }
    }
    next.tmpfs_stats = next_stats;
    Ok(next)
}

enum FlushPlanItem {
    Reuse { rel: String, meta: EncryptedEntryMeta, sig: TmpfsFileSig },
    Encrypt { rel: String, mode: u32 },
}

pub fn flush_tmpfs_to_encrypted_dir(scope_id: &str, ct_root: &Path, index_path: &Path, dek: &Dek, tmpfs_dir: &Path, prev_index: &EncryptedWorkspaceIndex) -> Result<()> {
    flush_tmpfs_to_encrypted_dir_returning_index(scope_id, ct_root, index_path, dek, tmpfs_dir, prev_index).map(|_| ())
}

fn backdate_tmpfs_if_same_inode(tmpfs_dir: &Path, rel: &str, recorded: &mut fs::Metadata, bt: SystemTime) {
    #[cfg(target_os = "linux")]
    let wf_opt = crate::storage::fs_ops::open_file_beneath_linux(tmpfs_dir, Path::new(rel), libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC, 0).ok();
    #[cfg(not(target_os = "linux"))]
    let wf_opt = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(tmpfs_dir.join(rel)).ok();
    if let Some(wf) = wf_opt && wf.metadata().ok().is_some_and(|wm| wm.dev() == recorded.dev() && wm.ino() == recorded.ino()) {
        let _ = wf.set_modified(bt);
        if let Ok(m2) = wf.metadata() { *recorded = m2; }
    }
}

pub fn flush_tmpfs_to_encrypted_dir_returning_index(
    scope_id: &str,
    ct_root: &Path,
    index_path: &Path,
    dek: &Dek,
    tmpfs_dir: &Path,
    prev_index: &EncryptedWorkspaceIndex,
) -> Result<EncryptedWorkspaceIndex> {
    recover_flush_paths(ct_root, index_path)?;
    let (mut entries, mut plan, mut any_reencrypt) = (BTreeMap::new(), Vec::new(), false);
    scan_tmpfs_plan_recursive(tmpfs_dir, tmpfs_dir, ct_root, prev_index, 0, &mut entries, &mut plan, &mut any_reencrypt)?;

    if plan.iter().any(|it| match it { FlushPlanItem::Reuse { rel, .. } | FlushPlanItem::Encrypt { rel, .. } => rel.ends_with("-wal") }) {
        crate::storage::sqlite::checkpoint_sqlite_wals_in_dir(tmpfs_dir);
        entries.clear(); plan.clear(); any_reencrypt = false;
        scan_tmpfs_plan_recursive(tmpfs_dir, tmpfs_dir, ct_root, prev_index, 0, &mut entries, &mut plan, &mut any_reencrypt)?;
    }

    if !any_reencrypt && index_path.is_file()
        && entries.len() + plan.len() == prev_index.entries.len()
        && entries.iter().all(|(k, v)| prev_index.entries.get(k) == Some(v))
        && plan.iter().all(|it| matches!(it, FlushPlanItem::Reuse { rel, meta, .. } if prev_index.entries.get(rel) == Some(meta)))
    {
        let next_stats = plan.into_iter().filter_map(|it| match it { FlushPlanItem::Reuse { rel, sig, .. } => Some((rel, sig)), _ => None }).collect();
        return Ok(EncryptedWorkspaceIndex { entries: prev_index.entries.clone(), tmpfs_stats: next_stats });
    }

    let (mut next_stats, mut to_encrypt, mut reused_rels) = (HashMap::with_capacity(plan.len()), Vec::new(), Vec::new());
    for item in plan {
        match item {
            FlushPlanItem::Reuse { rel, meta, sig } => { next_stats.insert(rel.clone(), sig); reused_rels.push(rel.clone()); entries.insert(rel, meta); }
            FlushPlanItem::Encrypt { rel, mode } => to_encrypt.push((rel, mode)),
        }
    }

    let has_type_conflict = !ct_root.is_dir() || !index_path.is_file()
        || prev_index.entries.iter().any(|(k, pm)| {
            (entries.contains_key(k) || to_encrypt.iter().any(|(r, _)| r == k))
                && matches!(pm, EncryptedEntryMeta::Dir { .. }) != matches!(entries.get(k), Some(EncryptedEntryMeta::Dir { .. }))
        })
        || to_encrypt.iter().any(|(rel, _)| {
            let mut p = rel.as_str();
            while let Some((parent, _)) = p.rsplit_once('/') {
                if matches!(prev_index.entries.get(parent), Some(EncryptedEntryMeta::File { .. } | EncryptedEntryMeta::Symlink { .. })) { return true; }
                p = parent;
            }
            false
        });
    let deleted_files: Vec<String> = prev_index.entries.iter().filter_map(|(k, m)| {
        (matches!(m, EncryptedEntryMeta::File { .. }) && !entries.contains_key(k) && !to_encrypt.iter().any(|(r, _)| r == k)).then(|| k.clone())
    }).collect();
    let use_delta_inplace = !has_type_conflict && !reused_rels.is_empty()
        && (to_encrypt.len() + deleted_files.len()) * 2 <= reused_rels.len() + to_encrypt.len();

    let stage_path = append_path_suffix(ct_root, ".staging");
    if stage_path.exists() { force_remove_dir_all(&stage_path)?; }
    fs::create_dir_all(&stage_path)?;

    if !use_delta_inplace {
        for rel in &reused_rels {
            let (src_ct, dst_ct) = (ct_root.join(rel), stage_path.join(rel));
            if let Some(p) = dst_ct.parent() { fs::create_dir_all(p)?; }
            if fs::hard_link(&src_ct, &dst_ct).is_err() { fs::copy(&src_ct, &dst_ct)?; }
        }
    }

    let backdate = SystemTime::now().checked_sub(Duration::from_secs(2));
    let encrypted_results: Mutex<Vec<(String, EncryptedEntryMeta, Option<TmpfsFileSig>)>> = Mutex::new(Vec::with_capacity(to_encrypt.len()));
    let enc_res = run_parallel_items_bounded(&to_encrypt, 8, |(rel, mode)| {
        let f = open_confined_regular_file(tmpfs_dir, Path::new(rel))?;
        let pre = f.metadata()?;
        let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir_opts(scope_id, &stage_path, dek, rel, &f, false)?;
        let post = f.metadata().unwrap_or_else(|_| pre.clone());
        let sig = if post.len() == plain_size && post.mtime() == pre.mtime() && post.mtime_nsec() == pre.mtime_nsec()
            && post.ctime() == pre.ctime() && post.ctime_nsec() == pre.ctime_nsec()
        {
            let mut rec = post;
            if let Some(bt) = backdate && rec.modified().ok().is_some_and(|m| m > bt) {
                backdate_tmpfs_if_same_inode(tmpfs_dir, rel, &mut rec, bt);
            }
            Some(file_sig_from_meta(&rec, *mode))
        } else { None };
        lock_unpoisoned(&encrypted_results).push((rel.clone(), EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode: *mode }, sig));
        Ok(())
    });
    if let Err(e) = enc_res { let _ = force_remove_dir_all(&stage_path); return Err(e); }

    let enc_list = encrypted_results.into_inner().unwrap_or_else(|e| e.into_inner());
    let mut updated_rels = Vec::with_capacity(enc_list.len());
    for (rel, meta, sig) in enc_list {
        if let Some(s) = sig { next_stats.insert(rel.clone(), s); }
        updated_rels.push(rel.clone());
        entries.insert(rel, meta);
    }
    let next = EncryptedWorkspaceIndex { entries, tmpfs_stats: next_stats };
    if next.entries == prev_index.entries && index_path.is_file() {
        let _ = force_remove_dir_all(&stage_path);
        return Ok(next);
    }
    let pending = append_path_suffix(index_path, ".pending");
    if let Err(e) = save_encrypted_index_at(scope_id, &pending, dek, &next) {
        let _ = force_remove_dir_all(&stage_path);
        return Err(e);
    }

    if use_delta_inplace {
        let delta_bak = append_path_suffix(ct_root, ".delta_bak");
        if delta_bak.exists() { force_remove_dir_all(&delta_bak)?; }
        fs::create_dir_all(&delta_bak)?;
        let res: Result<()> = (|| {
            for rel in updated_rels.iter().chain(deleted_files.iter()) {
                let cur = ct_root.join(rel);
                if cur.is_file() {
                    let bak = delta_bak.join(rel);
                    if let Some(p) = bak.parent() { fs::create_dir_all(p)?; }
                    if fs::hard_link(&cur, &bak).is_err() { fs::copy(&cur, &bak)?; }
                }
            }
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
            fs::rename(&pending, index_path)?;
            Ok(())
        })();
        if let Err(err) = res { let _ = recover_flush_paths(ct_root, index_path); return Err(err); }
        let _ = force_remove_dir_all(&delta_bak);
        let _ = force_remove_dir_all(&stage_path);
        return Ok(next);
    }

    let backup = append_path_suffix(ct_root, ".previous");
    fs::create_dir_all(ct_root)?;
    fs::rename(ct_root, &backup)?;
    if let Err(err) = fs::rename(&stage_path, ct_root).and_then(|()| fs::rename(&pending, index_path)) {
        recover_flush_paths(ct_root, index_path)?;
        return Err(err.into());
    }
    let _ = force_remove_dir_all(&backup);
    Ok(next)
}

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn restore_delta_backup_recursive(bak_root: &Path, cur: &Path, ct_root: &Path) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let p = entry?.path();
        if fs::symlink_metadata(&p)?.file_type().is_dir() {
            restore_delta_backup_recursive(bak_root, &p, ct_root)?;
        } else {
            let dst = ct_root.join(p.strip_prefix(bak_root).unwrap());
            if let Some(par) = dst.parent() { fs::create_dir_all(par)?; }
            fs::rename(&p, &dst)?;
        }
    }
    Ok(())
}

pub fn recover_flush_paths(ct_root: &Path, index_path: &Path) -> Result<()> {
    let (pending, legacy_pending) = (append_path_suffix(index_path, ".pending"), index_path.with_extension("pending"));
    let has_pending = pending.exists() || legacy_pending.exists();
    let (backup, delta_bak, stage) = (append_path_suffix(ct_root, ".previous"), append_path_suffix(ct_root, ".delta_bak"), append_path_suffix(ct_root, ".staging"));
    if backup.exists() {
        if has_pending { if ct_root.exists() { force_remove_dir_all(ct_root)?; } fs::rename(&backup, ct_root)?; }
        else { force_remove_dir_all(&backup)?; }
    }
    if delta_bak.exists() {
        if has_pending { let _ = restore_delta_backup_recursive(&delta_bak, &delta_bak, ct_root); }
        let _ = force_remove_dir_all(&delta_bak);
    }
    if pending.exists() { let _ = fs::remove_file(&pending); }
    if legacy_pending != pending && legacy_pending.exists() { let _ = fs::remove_file(&legacy_pending); }
    if stage.exists() { let _ = force_remove_dir_all(&stage); }
    Ok(())
}

const MAX_TMPFS_SCAN_DEPTH: usize = 256;

#[allow(clippy::too_many_arguments)]
fn scan_tmpfs_plan_recursive(
    tmpfs_root: &Path,
    cur: &Path,
    prev_root: &Path,
    prev_index: &EncryptedWorkspaceIndex,
    depth: usize,
    entries: &mut BTreeMap<String, EncryptedEntryMeta>,
    plan: &mut Vec<FlushPlanItem>,
    any_reencrypt: &mut bool,
) -> Result<()> {
    if depth > MAX_TMPFS_SCAN_DEPTH { return Ok(()); }
    for entry in fs::read_dir(cur)? {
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
            entries.insert(rel, EncryptedEntryMeta::Dir { mode: final_mode });
            scan_tmpfs_plan_recursive(tmpfs_root, &path, prev_root, prev_index, depth + 1, entries, plan, any_reencrypt)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            if validate_safe_symlink_target(&rel, &target).is_ok() { entries.insert(rel, EncryptedEntryMeta::Symlink { target }); }
        } else if ft.is_file() {
            let (plain_size, sig, ct_path) = (meta.len(), file_sig_from_meta(&meta, mode), prev_root.join(&rel));
            if let Some(EncryptedEntryMeta::File { plain_size: os, plain_sha256: op, cipher_sha256: oc, mode: om }) = prev_index.entries.get(&rel)
                && *os == plain_size && ct_path.is_file()
            {
                let sig_match = prev_index.tmpfs_stats.get(&rel) == Some(&sig);
                if sig_match || sha256_reader(open_confined_regular_file(tmpfs_root, Path::new(&rel))?)? == *op {
                    let preserved = if sig_match || mode == ((*om & 0o777) | 0o600) { *om } else { mode };
                    plan.push(FlushPlanItem::Reuse { rel, sig, meta: EncryptedEntryMeta::File { plain_size, plain_sha256: op.clone(), cipher_sha256: oc.clone(), mode: preserved } });
                    continue;
                }
            }
            *any_reencrypt = true;
            plan.push(FlushPlanItem::Encrypt { rel, mode });
        }
    }
    Ok(())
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

fn resolve_encrypted_file_path(layout: &SandboxLayout, index: &EncryptedWorkspaceIndex, path: &str, root_err: &str) -> Result<(String, Option<(String, PathBuf)>)> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() { return Err(SandboxError::invalid_arg(root_err)); }
    let resolved = resolve_index_symlinks(index, &rel, 40)?;
    match index.entries.get(&resolved) {
        Some(EncryptedEntryMeta::File { .. }) => {
            let ct = layout.workspace_dir().join(&resolved);
            if !ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted blob for '{sbx_path}'"))); }
            Ok((sbx_path, Some((resolved, ct))))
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
    let (sbx_path, Some((resolved, ct))) = resolve_encrypted_file_path(layout, &index, path, "database path cannot be '/workspace' root")? else { return Ok(None); };
    let mut plain = Vec::new();
    decrypt_stream(dek, &file_domain_aad(&layout.id, &resolved), fs::File::open(&ct)?, &mut plain)?;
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
    let (sbx_path, Some((resolved, ct))) = resolve_encrypted_file_path(layout, &index, path, "cannot `fs read` directory '/workspace'")? else {
        return Err(SandboxError::not_found(format!("file '{path}' not found")));
    };
    let mut sink = BoundedPlainSink::new(eff_max.saturating_add(1));
    decrypt_stream(dek, &file_domain_aad(&layout.id, &resolved), fs::File::open(&ct)?, &mut sink)?;
    Ok(format_fs_read_output(sbx_path, &sink.buf[..sink.buf.len().min(eff_max)], sink.total_seen > eff_max as u64, start_line, end_line))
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
    append: bool, mkdirs: bool, mode_octal: Option<&str>, default_mode: u32, quota_bytes: u64,
) -> Result<FsWriteOutput> {
    let (sbx_path, rel_buf) = workspace_rel_path(path)?;
    let rel = rel_to_str(&rel_buf)?;
    if rel.is_empty() { return Err(SandboxError::invalid_arg("target file path cannot be '/workspace'")); }
    let parsed_mode = match mode_octal { Some(_) => parse_octal_mode(mode_octal)?, None => default_mode };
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
    let (existing_size, existing_mode) = match index.entries.get(&resolved) {
        Some(EncryptedEntryMeta::Dir { .. }) => return Err(SandboxError::invalid_arg(format!("cannot overwrite directory '{sbx_path}' with a file"))),
        Some(EncryptedEntryMeta::File { plain_size, mode, .. }) => (Some(*plain_size), Some(*mode)),
        _ => (None, None),
    };
    let new_plain = if append { existing_size.unwrap_or(0).saturating_add(data.len() as u64) } else { data.len() as u64 };
    check_encrypted_quota(layout, index, encrypted_framed_size(new_plain).saturating_sub(existing_size.map_or(0, encrypted_framed_size)), quota_bytes)?;

    let (plain_size, plain_sha256, cipher_sha256) = if append && existing_size.is_some() {
        let ct_file = layout.workspace_dir().join(&resolved);
        if !ct_file.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted ciphertext blob for '{sbx_path}'"))); }
        let dec = DecryptReader::new(dek, &file_domain_aad(&layout.id, &resolved), fs::File::open(&ct_file)?)?;
        encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &resolved, Read::chain(dec, Cursor::new(data)))?
    } else {
        encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &resolved, Cursor::new(data))?
    };

    let final_mode = match (mode_octal, existing_mode) { (None, Some(prev)) if append => prev & 0o0777, _ => parsed_mode & 0o0777 };
    index.entries.insert(resolved, EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode: final_mode });
    save_encrypted_index(layout, dek, index)?;
    Ok(FsWriteOutput { path: sbx_path, bytes_written: data.len(), mode: format!("{final_mode:04o}") })
}

#[allow(clippy::too_many_arguments)]
pub fn enc_fs_write(layout: &SandboxLayout, dek: &Dek, path: &str, data: &[u8], append: bool, mkdirs: bool, mode_octal: Option<&str>, quota_bytes: u64) -> Result<FsWriteOutput> {
    let mut index = load_encrypted_index(layout, dek)?;
    enc_write_with_index_inner(layout, dek, &mut index, path, data, append, mkdirs, mode_octal, 0o644, quota_bytes)
}

pub(crate) fn enc_write_bytes_with_index(layout: &SandboxLayout, dek: &Dek, index: &mut EncryptedWorkspaceIndex, sbx_path: &str, data: &[u8], quota_bytes: u64) -> Result<()> {
    enc_write_with_index_inner(layout, dek, index, sbx_path, data, false, true, None, 0o600, quota_bytes).map(|_| ())
}

pub(crate) fn enc_read_bytes_with_index(layout: &SandboxLayout, dek: &Dek, sbx_path: &str) -> Result<(EncryptedWorkspaceIndex, Option<Zeroizing<Vec<u8>>>)> {
    let (_, rel_buf) = workspace_rel_path(sbx_path)?;
    let index = load_encrypted_index(layout, dek)?;
    if rel_buf.as_os_str().is_empty() { return Ok((index, None)); }
    let (_, Some((resolved, ct))) = resolve_encrypted_file_path(layout, &index, sbx_path, "database path cannot be '/workspace' root")? else { return Ok((index, None)); };
    let mut out = Zeroizing::new(Vec::new());
    decrypt_stream(dek, &file_domain_aad(&layout.id, &resolved), fs::File::open(&ct)?, &mut *out)?;
    Ok((index, Some(out)))
}

pub(crate) fn enc_remaining_quota_bytes(layout: &SandboxLayout, index: &EncryptedWorkspaceIndex, existing_plain_len: u64, quota_bytes: u64) -> u64 {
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

    let (mut files_to_delete, mut dir_to_delete) = (Vec::new(), None);
    if matches!(meta, EncryptedEntryMeta::Dir { .. }) {
        let prefix = format!("{target_rel}/");
        let children: Vec<String> = index_prefix_range(&index, &prefix).map(|(k, _)| k.clone()).collect();
        if !children.is_empty() && !recursive {
            return Err(SandboxError::invalid_arg(format!("cannot remove non-empty directory '{sbx_path}' without --recursive")));
        }
        for c in children { index.entries.remove(&c); files_to_delete.push(layout.workspace_dir().join(&c)); }
        index.entries.remove(&target_rel);
        dir_to_delete = Some(layout.workspace_dir().join(&target_rel));
    } else {
        index.entries.remove(&target_rel);
        files_to_delete.push(layout.workspace_dir().join(&target_rel));
    }
    save_encrypted_index(layout, dek, &index)?;
    for p in files_to_delete {
        if p.is_file() { let _ = fs::remove_file(&p); if let Some(par) = p.parent() { prune_empty_dirs(&layout.workspace_dir(), par); } }
    }
    if let Some(d) = dir_to_delete && d.is_dir() { let _ = force_remove_dir_all(&d); }
    Ok(sbx_path)
}

pub fn enc_fs_cp_in(layout: &SandboxLayout, dek: &Dek, host_src: &Path, sandbox_dst: &str, quota_bytes: u64) -> Result<String> {
    let src_meta = validate_host_cp_in_source(host_src)?;
    let (sbx_path, rel_buf) = workspace_rel_path(sandbox_dst)?;
    let rel = rel_to_str(&rel_buf)?;
    let mut index = load_encrypted_index(layout, dek)?;
    let mut stale_blobs = Vec::new();

    if src_meta.file_type().is_dir() {
        let resolved = if rel.is_empty() { String::new() } else { resolve_index_symlinks(&index, &rel, 40)? };
        let (added, replaced) = validate_host_dir_in_plan(host_src, &resolved, &index)?;
        check_encrypted_quota(layout, &index, added.saturating_sub(replaced), quota_bytes)?;
        enc_copy_host_dir_in(layout, dek, host_src, &resolved, &mut index, &mut stale_blobs)?;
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
        let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &resolved, f)?;
        index.entries.insert(resolved, EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode });
    }
    save_encrypted_index(layout, dek, &index)?;
    for stale in stale_blobs { if stale.is_file() { let _ = fs::remove_file(&stale); } }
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
            EncryptedEntryMeta::File { mode, .. } => decrypt_file_atomic(dek, &file_domain_aad(&layout.id, k), &layout.workspace_dir().join(k), &dst, *mode)?,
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
        Some(EncryptedEntryMeta::File { mode, .. }) => {
            validate_safe_rel(&resolved)?;
            decrypt_file_atomic(dek, &file_domain_aad(&layout.id, &resolved), &layout.workspace_dir().join(&resolved), host_dst, *mode)?;
            Ok(sbx_path)
        }
        Some(EncryptedEntryMeta::Dir { .. }) => { export_encrypted_subtree(layout, dek, &index, &format!("{resolved}/"), host_dst)?; Ok(sbx_path) }
        _ => Err(SandboxError::not_found(format!("path '{sbx_path}' not found"))),
    }
}

fn validate_host_dir_in_plan(host_dir: &Path, base_rel: &str, index: &EncryptedWorkspaceIndex) -> Result<(u64, u64)> {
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
            let (sa, sr) = validate_host_dir_in_plan(&sp, &child_rel, index)?;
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

fn enc_copy_host_dir_in(layout: &SandboxLayout, dek: &Dek, host_dir: &Path, base_rel: &str, index: &mut EncryptedWorkspaceIndex, stale_blobs: &mut Vec<PathBuf>) -> Result<()> {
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
            enc_copy_host_dir_in(layout, dek, &sp, &child_rel, index, stale_blobs)?;
        } else if meta.file_type().is_symlink() {
            let target = fs::read_link(&sp)?.to_string_lossy().into_owned();
            validate_safe_symlink_target(&child_rel, &target)?;
            if matches!(index.entries.get(&child_rel), Some(EncryptedEntryMeta::File { .. })) { stale_blobs.push(layout.workspace_dir().join(&child_rel)); }
            index.entries.insert(child_rel, EncryptedEntryMeta::Symlink { target });
        } else if meta.file_type().is_file() {
            let f = open_regular_file_nofollow(&sp, &sp.display().to_string())?;
            let mode = f.metadata()?.permissions().mode() & 0o0777;
            let (plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &child_rel, f)?;
            index.entries.insert(child_rel, EncryptedEntryMeta::File { plain_size, plain_sha256, cipher_sha256, mode });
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
    let (plain_size, file_mode) = match index.entries.get(&resolved) {
        Some(EncryptedEntryMeta::File { plain_size, mode, .. }) => (*plain_size, *mode),
        Some(EncryptedEntryMeta::Dir { .. }) => return Err(SandboxError::invalid_arg(format!("path '{sbx_path}' is a directory, not a regular file"))),
        _ => return Err(SandboxError::not_found(format!("file '{sbx_path}' not found"))),
    };
    if plain_size > MAX_FS_PATCH_BYTES as u64 {
        return Err(SandboxError::invalid_arg(format!("file '{sbx_path}' ({plain_size} bytes) exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)")));
    }
    let ct_path = layout.workspace_dir().join(&resolved);
    if !ct_path.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted ciphertext blob for '{sbx_path}'"))); }
    let mut sink = BoundedPlainSink::new(MAX_FS_PATCH_BYTES + 1);
    decrypt_stream(dek, &file_domain_aad(&layout.id, &resolved), fs::File::open(&ct_path)?, &mut sink)?;
    if sink.total_seen > MAX_FS_PATCH_BYTES as u64 || sink.buf.len() > MAX_FS_PATCH_BYTES {
        return Err(SandboxError::invalid_arg(format!("file '{sbx_path}' exceeds maximum patchable size ({MAX_FS_PATCH_BYTES} bytes)")));
    }
    let original = Zeroizing::new(String::from_utf8(std::mem::take(&mut *sink.buf))
        .map_err(|_| SandboxError::invalid_arg(format!("cannot patch non-UTF-8 binary file '{sbx_path}'")))?);
    finish_fs_patch(sbx_path, &original, spec, dry_run, |updated| {
        check_encrypted_quota(layout, &index, encrypted_framed_size(updated.len() as u64).saturating_sub(encrypted_framed_size(plain_size)), quota_bytes)?;
        let (new_plain_size, plain_sha256, cipher_sha256) = encrypt_reader_to_dir(&layout.id, &layout.workspace_dir(), dek, &resolved, Cursor::new(updated.as_bytes()))?;
        index.entries.insert(resolved.clone(), EncryptedEntryMeta::File { plain_size: new_plain_size, plain_sha256, cipher_sha256, mode: file_mode });
        save_encrypted_index(layout, dek, &index)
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

pub fn enc_fs_grep(layout: &SandboxLayout, dek: &Dek, opts: &FsGrepOptions) -> Result<FsGrepOutput> {
    let regex = compile_grep_regex(opts)?;
    let glob_matcher = opts.glob.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(compile_glob_matcher).transpose()?;
    let (max_matches, max_file_bytes) = (opts.max_matches.clamp(1, MAX_GREP_MATCHES), opts.max_file_bytes.clamp(1, MAX_GREP_FILE_BYTES));
    let (base_sbx, index, resolved_base, prefix_slash) = resolve_enc_base(layout, dek, opts.base_path.as_deref())?;
    let deadline = Instant::now() + MAX_GREP_DURATION;

    let mut candidates = Vec::new();
    for_each_index_under_base(&index, &resolved_base, &prefix_slash, |rel_str, rel_under, meta| {
        if let EncryptedEntryMeta::File { plain_size, .. } = meta && *plain_size <= max_file_bytes as u64 && matches_grep_glob_filter(glob_matcher.as_ref(), rel_str, rel_under) {
            candidates.push((rel_str.to_string(), *plain_size));
        }
        true
    });

    let (mut matches, mut files_scanned, mut bytes_scanned, mut truncated) = (Vec::<FsGrepMatch>::new(), 0usize, 0usize, false);
    let (ws_dir, sbx_id) = (layout.workspace_dir(), layout.id.as_str());

    for chunk in candidates.chunks(32) {
        if Instant::now() >= deadline || bytes_scanned >= MAX_GREP_TOTAL_SCAN_BYTES { truncated = true; break; }
        let indexed: Vec<(usize, &(String, u64))> = chunk.iter().enumerate().collect();
        let results: Mutex<Vec<(usize, usize, Vec<FsGrepMatch>, bool)>> = Mutex::new(Vec::with_capacity(indexed.len()));
        run_parallel_items_bounded(&indexed, 8, |(pos, (rel_str, plain_size))| {
            let ct_path = ws_dir.join(rel_str);
            if !ct_path.is_file() { return Err(SandboxError::crypto_auth(format!("missing encrypted ciphertext blob for '/workspace/{rel_str}'"))); }
            let plain: Zeroizing<Vec<u8>> = if *plain_size <= CHUNK_SIZE as u64 {
                Zeroizing::new(decrypt_bytes(dek, &file_domain_aad(sbx_id, rel_str), &fs::read(&ct_path)?)?)
            } else {
                let mut buf = Zeroizing::new(Vec::with_capacity((*plain_size as usize).min(64 * 1024)));
                DecryptReader::new(dek, &file_domain_aad(sbx_id, rel_str), fs::File::open(&ct_path)?)?.take((max_file_bytes as u64) + 1).read_to_end(&mut buf)?;
                buf
            };
            let oversized = plain.len() > max_file_bytes;
            let mut local_matches = Vec::new();
            let hit_cap = !oversized && grep_text_bytes(&format!("/workspace/{rel_str}"), &plain, &regex, opts.context_before, opts.context_after, max_matches, &mut local_matches);
            lock_unpoisoned(&results).push((*pos, plain.len(), local_matches, oversized || hit_cap));
            Ok(())
        })?;

        let mut ordered = results.into_inner().unwrap_or_else(|e| e.into_inner());
        ordered.sort_by_key(|(pos, _, _, _)| *pos);
        for (_, plen, local_matches, local_trunc) in ordered {
            let rem = MAX_GREP_TOTAL_SCAN_BYTES.saturating_sub(bytes_scanned);
            if rem == 0 { truncated = true; break; }
            if plen > max_file_bytes.min(rem) {
                bytes_scanned = bytes_scanned.saturating_add(max_file_bytes.min(rem));
                truncated = true;
                if bytes_scanned >= MAX_GREP_TOTAL_SCAN_BYTES { break; }
                continue;
            }
            files_scanned += 1;
            bytes_scanned = bytes_scanned.saturating_add(plen);
            for m in local_matches {
                if matches.len() >= max_matches { truncated = true; break; }
                matches.push(m);
            }
            if local_trunc || matches.len() >= max_matches { truncated = true; break; }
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
    let src_index = load_encrypted_index_at(src_scope_id, src_index_path, src_dek)?;
    let (mut dst_entries, mut files) = (BTreeMap::new(), Vec::new());
    for (rel, meta) in &src_index.entries {
        validate_safe_rel(rel)?;
        match meta {
            EncryptedEntryMeta::Dir { mode } => { dst_entries.insert(rel.clone(), EncryptedEntryMeta::Dir { mode: *mode }); }
            EncryptedEntryMeta::Symlink { target } => {
                validate_safe_symlink_target(rel, target)?;
                dst_entries.insert(rel.clone(), EncryptedEntryMeta::Symlink { target: target.clone() });
            }
            EncryptedEntryMeta::File { mode, .. } => files.push((rel.clone(), *mode)),
        }
    }
    let reencrypted: Mutex<Vec<(String, EncryptedEntryMeta)>> = Mutex::new(Vec::with_capacity(files.len()));
    run_parallel_items_bounded(&files, 8, |(rel, mode)| {
        let src_ct = src_ws_dir.join(rel);
        if !src_ct.is_file() { return Err(SandboxError::crypto_auth(format!("missing source encrypted blob for '{src_scope_id}/{rel}'"))); }
        let dec = DecryptReader::new(src_dek, &file_domain_aad(src_scope_id, rel), fs::File::open(&src_ct)?)?;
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
