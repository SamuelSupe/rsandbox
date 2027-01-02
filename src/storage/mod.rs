pub(crate) mod confined;
pub mod encrypted_ws;
pub mod fork;
pub mod fs_ops;
pub mod object_store;
pub mod overlay;
pub mod patch;
pub mod snapshot;
pub mod sqlite;
pub mod vfs;

use crate::config::{AppContext, SandboxConfig, StorageDriverKind};
use crate::error::{Result, SandboxError};
use crate::image::{count_tree_stats, force_remove_dir_all};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};

pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(dir)?;
        if let Err(e) = f.sync_all()
            && !matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EROFS | libc::EOPNOTSUPP))
        {
            return Err(e.into());
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn write_tmp_atomic(dst: &Path, mode: Option<u32>, fsync: bool, f: impl FnOnce(&mut File) -> std::io::Result<()>) -> Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_tmp_").tempfile_in(parent)?;
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file().set_permissions(fs::Permissions::from_mode(m))?;
    }
    f(tmp.as_file_mut())?;
    if fsync { tmp.as_file().sync_all()?; }
    tmp.persist(dst).map_err(|e| e.error)?;
    if fsync { sync_dir(parent)?; }
    Ok(())
}

pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: Option<u32>, fsync: bool) -> Result<()> {
    write_tmp_atomic(path, mode, fsync, |f| f.write_all(bytes))
}

pub fn copy_file_atomic(src: &Path, dst: &Path, mode: Option<u32>, fsync: bool) -> Result<()> {
    let mut src_f = File::open(src)?;
    write_tmp_atomic(dst, mode, fsync, |f| std::io::copy(&mut src_f, f).map(|_| ()))
}

pub const MAX_WORKSPACE_DEPTH: usize = 1024;
pub const RESTORE_TXN_FILE: &str = ".rsbx_restore_txn.json";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct RestoreTxn {
    old_ws_ino: Option<u64>,
    new_ws_ino: u64,
    ws_stage_name: String,
    ws_bak_name: String,
    idx_stage_name: Option<String>,
    idx_old_name: Option<String>,
    want_index: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct TxnDirOp {
    target_name: String,
    stage_name: Option<String>,
    bak_name: String,
    old_ino: Option<u64>,
    new_ino: Option<u64>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct TxnFileOp {
    target_name: String,
    stage_name: Option<String>,
    bak_name: Option<String>,
    old_ino: Option<u64>,
    want_present: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SandboxCommitTxn {
    version: u32,
    commit_pending_name: String,
    commit_done_name: String,
    dirs: Vec<TxnDirOp>,
    files: Vec<TxnFileOp>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum StoredRestoreTxn {
    V2(SandboxCommitTxn),
    V1(RestoreTxn),
}

pub(crate) struct StagedDirCommit {
    pub target_name: &'static str,
    pub stage: Option<tempfile::TempDir>,
}

pub(crate) enum StagedFileContent {
    Bytes(Vec<u8>),
    FilePath(PathBuf),
    Remove,
}

pub(crate) struct StagedFileCommit {
    pub target_name: &'static str,
    pub content: StagedFileContent,
    pub mode: Option<u32>,
    pub fsync: bool,
}

pub fn swap_backup_path(dst_dir: &Path) -> PathBuf {
    let parent = dst_dir.parent().unwrap_or_else(|| Path::new("."));
    let name = dst_dir.file_name().map_or_else(|| "dir".to_string(), |s| s.to_string_lossy().into_owned());
    parent.join(format!(".{name}.rsbx_swap_bak"))
}

pub fn recover_dir_swap(dst_dir: &Path) -> Result<()> {
    let backup_path = swap_backup_path(dst_dir);
    if fs::symlink_metadata(&backup_path).is_ok() {
        if fs::symlink_metadata(dst_dir).is_err() {
            fs::rename(&backup_path, dst_dir)?;
        } else {
            let _ = force_remove_dir_all(&backup_path);
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn try_atomic_dir_exchange(stage_dir: &Path, dst_dir: &Path) -> std::io::Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_stage = CString::new(stage_dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in stage_dir"))?;
    let c_dst = CString::new(dst_dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in dst_dir"))?;
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_stage.as_ptr(),
            libc::AT_FDCWD,
            c_dst.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 { return Ok(true); }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)) { Ok(false) } else { Err(err) }
}

#[cfg(target_os = "macos")]
fn try_atomic_dir_exchange(stage_dir: &Path, dst_dir: &Path) -> std::io::Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_stage = CString::new(stage_dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in stage_dir"))?;
    let c_dst = CString::new(dst_dir.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in dst_dir"))?;
    let rc = unsafe { libc::renamex_np(c_stage.as_ptr(), c_dst.as_ptr(), libc::RENAME_SWAP) };
    if rc == 0 { return Ok(true); }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL | libc::ENOTSUP)) { Ok(false) } else { Err(err) }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn try_atomic_dir_exchange(_stage_dir: &Path, _dst_dir: &Path) -> std::io::Result<bool> { Ok(false) }

pub fn swap_dir_atomic(stage_dir: &Path, dst_dir: &Path) -> Result<()> {
    let parent = dst_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    recover_dir_swap(dst_dir)?;
    let had_old = fs::symlink_metadata(dst_dir).is_ok();
    if !had_old {
        fs::rename(stage_dir, dst_dir)?;
        sync_dir(parent)?;
        return Ok(());
    }
    if try_atomic_dir_exchange(stage_dir, dst_dir)? {
        sync_dir(parent)?;
        let _ = force_remove_dir_all(stage_dir);
        return Ok(());
    }
    let backup_path = swap_backup_path(dst_dir);
    if fs::symlink_metadata(&backup_path).is_ok() { force_remove_dir_all(&backup_path)?; }
    fs::rename(dst_dir, &backup_path)?;
    if let Err(e) = fs::rename(stage_dir, dst_dir) {
        let _ = fs::rename(&backup_path, dst_dir);
        return Err(e.into());
    }
    sync_dir(parent)?;
    let _ = force_remove_dir_all(&backup_path);
    Ok(())
}

pub(crate) fn swap_tempdir_atomic(stage: tempfile::TempDir, dst_dir: &Path) -> Result<()> {
    let kept = stage.keep();
    if let Err(e) = swap_dir_atomic(&kept, dst_dir) { let _ = force_remove_dir_all(&kept); return Err(e); }
    Ok(())
}

pub(crate) fn check_workspace(root: &Path, encrypted: bool) -> Result<()> {
    if !fs::symlink_metadata(root.join("workspace")).is_ok_and(|m| m.is_dir()) {
        return Err(SandboxError::io_err(format!("missing workspace in '{}'", root.display())));
    }
    let index = root.join(".encrypted_index.json");
    if encrypted {
        if !fs::symlink_metadata(&index).is_ok_and(|m| m.is_file()) {
            return Err(SandboxError::crypto_auth(format!("missing encrypted index in '{}'", root.display())));
        }
    } else if index.try_exists()? {
        return Err(SandboxError::crypto_auth("unexpected encrypted index for plaintext workspace"));
    }
    Ok(())
}

fn path_ino(path: &Path) -> Result<Option<u64>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta.ino())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn recover_recorded_dir(target: &Path, stage: Option<&Path>, backup: &Path, expected: u64) -> Result<()> {
    if path_ino(target)? == Some(expected) { return Ok(()); }
    for src in stage.into_iter().chain([backup]) {
        if path_ino(src)? == Some(expected) { return restore_dir_to_target(src, target); }
    }
    Err(SandboxError::io_err(format!("cannot recover '{}': missing directory inode {expected}", target.display())))
}

fn restore_dir_to_target(src: &Path, dst: &Path) -> Result<()> {
    if fs::symlink_metadata(dst).is_err() {
        fs::rename(src, dst)?;
        return Ok(());
    }
    if try_atomic_dir_exchange(src, dst)? {
        let _ = force_remove_dir_all(src);
        return Ok(());
    }
    let name = dst.file_name().map_or_else(|| "dir".to_string(), |s| s.to_string_lossy().into_owned());
    let tmp = dst.parent().unwrap_or_else(|| Path::new(".")).join(format!(".{name}.rsbx_rb_discard"));
    if fs::symlink_metadata(&tmp).is_ok() { let _ = force_remove_dir_all(&tmp); }
    fs::rename(dst, &tmp)?;
    fs::rename(src, dst)?;
    let _ = force_remove_dir_all(&tmp);
    Ok(())
}

fn recover_restore_txn_v1(layout: &SandboxLayout, txn: &RestoreTxn) -> Result<()> {
    let (ws, ws_stage, ws_bak) = (layout.workspace_dir(), layout.root.join(&txn.ws_stage_name), layout.root.join(&txn.ws_bak_name));
    let idx_path = layout.encrypted_index_path();
    let idx_stage = txn.idx_stage_name.as_ref().map(|n| layout.root.join(n));
    let idx_old = txn.idx_old_name.as_ref().map(|n| layout.root.join(n));

    let commit_done = if txn.want_index {
        !idx_stage.as_ref().map(|p| p.try_exists()).transpose()?.unwrap_or(false)
    } else {
        !idx_path.try_exists()?
    };

    if commit_done {
        if txn.want_index && !idx_path.is_file() {
            return Err(SandboxError::io_err("missing committed encrypted index"));
        }
        recover_recorded_dir(&ws, Some(&ws_stage), &ws_bak, txn.new_ws_ino)?;
    } else {
        if let Some(old_ino) = txn.old_ws_ino {
            recover_recorded_dir(&ws, Some(&ws_stage), &ws_bak, old_ino)?;
        } else if path_ino(&ws)? == Some(txn.new_ws_ino) {
            force_remove_dir_all(&ws)?;
        }
        if !idx_path.try_exists()? && let Some(ref old_p) = idx_old {
            fs::rename(old_p, &idx_path)?;
        }
    }

    fs::remove_file(layout.restore_txn_path())?;
    if fs::symlink_metadata(&ws_stage).is_ok() { let _ = force_remove_dir_all(&ws_stage); }
    if fs::symlink_metadata(&ws_bak).is_ok() { let _ = force_remove_dir_all(&ws_bak); }
    if let Some(ref p) = idx_stage && p.exists() { let _ = fs::remove_file(p); }
    if let Some(ref p) = idx_old && p.exists() { let _ = fs::remove_file(p); }
    Ok(())
}

fn recover_restore_txn_v2(layout: &SandboxLayout, txn: &SandboxCommitTxn) -> Result<()> {
    let done_path = layout.root.join(&txn.commit_done_name);
    let pending_path = layout.root.join(&txn.commit_pending_name);
    let commit_done = done_path.try_exists()?;

    if commit_done {
        // Commit marker exists: roll forward any remaining dir/file moves, then purge backups.
        for d in &txn.dirs {
            let target = layout.root.join(&d.target_name);
            let stage = d.stage_name.as_ref().map(|n| layout.root.join(n));
            let bak = layout.root.join(&d.bak_name);
            if let Some(new_ino) = d.new_ino {
                recover_recorded_dir(&target, stage.as_deref(), &bak, new_ino)?;
            } else if d.old_ino.is_some() && path_ino(&target)? == d.old_ino {
                force_remove_dir_all(&target)?;
            }
        }
        for f in &txn.files {
            let target = layout.root.join(&f.target_name);
            if f.want_present {
                if let Some(ref st_name) = f.stage_name {
                    let st_p = layout.root.join(st_name);
                    if st_p.try_exists()? { fs::rename(st_p, &target)?; }
                }
                if !target.is_file() {
                    return Err(SandboxError::io_err(format!("missing committed file '{}'", target.display())));
                }
            } else if target.try_exists()? {
                fs::remove_file(&target)?;
            }
        }
    } else {
        // Commit marker does NOT exist: roll back EVERY directory and file to pre-transaction state.
        for d in txn.dirs.iter().rev() {
            let target = layout.root.join(&d.target_name);
            let stage = d.stage_name.as_ref().map(|n| layout.root.join(n));
            let bak = layout.root.join(&d.bak_name);
            if let Some(old_ino) = d.old_ino {
                recover_recorded_dir(&target, stage.as_deref(), &bak, old_ino)?;
            } else if let Some(new_ino) = d.new_ino && path_ino(&target)? == Some(new_ino) {
                force_remove_dir_all(&target)?;
            }
        }
        for f in txn.files.iter().rev() {
            let target = layout.root.join(&f.target_name);
            if let Some(old_ino) = f.old_ino {
                if path_ino(&target)? != Some(old_ino) {
                    let backup = f.bak_name.as_ref().ok_or_else(|| {
                        SandboxError::io_err(format!("missing backup for '{}'", target.display()))
                    })?;
                    fs::rename(layout.root.join(backup), &target)?;
                }
            } else if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target)?;
            }
        }
    }

    // Ensure rolled-forward or rolled-back directory entries are durable BEFORE purging backups.
    sync_dir(&layout.root)?;

    // Remove staged and backup artifacts BEFORE unlinking `.rsbx_restore_txn.json` so a crash
    // mid-cleanup is re-driven by `recover_restore_txn` instead of leaking multi-GB backups.
    for d in &txn.dirs {
        if let Some(ref st_name) = d.stage_name {
            let p = layout.root.join(st_name);
            if fs::symlink_metadata(&p).is_ok() { let _ = force_remove_dir_all(&p); }
        }
        let bak = layout.root.join(&d.bak_name);
        if fs::symlink_metadata(&bak).is_ok() { let _ = force_remove_dir_all(&bak); }
    }
    for f in &txn.files {
        if let Some(ref st_name) = f.stage_name {
            let p = layout.root.join(st_name);
            if fs::symlink_metadata(&p).is_ok() { let _ = fs::remove_file(&p); }
        }
        if let Some(ref bak_name) = f.bak_name {
            let p = layout.root.join(bak_name);
            if fs::symlink_metadata(&p).is_ok() { let _ = fs::remove_file(&p); }
        }
    }
    // Persist `.rsbx_restore_txn.json` unlink BEFORE removing `.rsbx_txn_commit_done` so power
    // loss can never replay a committed journal as a rollback after backups were purged (ST-06).
    fs::remove_file(layout.restore_txn_path())?;
    sync_dir(&layout.root)?;
    if fs::symlink_metadata(&done_path).is_ok() { let _ = fs::remove_file(&done_path); }
    if fs::symlink_metadata(&pending_path).is_ok() { let _ = fs::remove_file(&pending_path); }
    Ok(())
}

/// Recovers an interrupted multi-layer sandbox commit transaction (`.rsbx_restore_txn.json`).
pub(crate) fn recover_restore_txn(layout: &SandboxLayout) -> Result<()> {
    let txn_path = layout.restore_txn_path();
    let raw = match fs::read(&txn_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    // A malformed journal may describe a partially applied swap. Keep it and all backups for retry.
    let stored: StoredRestoreTxn = serde_json::from_slice(&raw)
        .map_err(|e| SandboxError::io_err(format!("invalid restore journal '{}': {e}", txn_path.display())))?;
    match stored {
        StoredRestoreTxn::V2(v2) if v2.version == 2 => recover_restore_txn_v2(layout, &v2),
        StoredRestoreTxn::V2(v2) => Err(SandboxError::io_err(format!("unsupported restore journal version {}", v2.version))),
        StoredRestoreTxn::V1(v1) => recover_restore_txn_v1(layout, &v1),
    }
}

/// Atomically commits a set of staged sandbox directories (e.g. `workspace`, `upper`, `sealed_bins`)
/// and files (e.g. `.encrypted_index.json`, `upper.enc`, `config.json`) under a single persistent
/// journaled commit marker. If any directory swap or file rename fails (e.g. `EIO`) or crashes
/// before the commit marker is published, ALL directories and files roll back cleanly to their
/// pre-transaction state.
pub(crate) fn commit_sandbox_state_atomic(
    layout: &SandboxLayout,
    dir_updates: Vec<StagedDirCommit>,
    file_updates: Vec<StagedFileCommit>,
) -> Result<()> {
    layout.recover_storage()?;
    if dir_updates.is_empty() && file_updates.is_empty() {
        return Ok(());
    }

    let commit_pending_name = ".rsbx_txn_commit_pending".to_string();
    let commit_done_name = ".rsbx_txn_commit_done".to_string();
    let pending_path = layout.root.join(&commit_pending_name);
    let done_path = layout.root.join(&commit_done_name);
    if done_path.try_exists()? { fs::remove_file(&done_path)?; }

    let mut dir_ops = Vec::with_capacity(dir_updates.len());
    let mut file_ops = Vec::with_capacity(file_updates.len());

    // Phase 0: Stage all directories, files, and pre-transaction backups without modifying any live path.
    let stage_res: Result<()> = (|| {
        for upd in dir_updates {
            let safe = upd.target_name.replace('.', "_");
            let target = layout.root.join(upd.target_name);
            let bak_name = format!(".rsbx_txn_bak_{safe}");
            let bak_path = layout.root.join(&bak_name);
            if fs::symlink_metadata(&bak_path).is_ok() { force_remove_dir_all(&bak_path)?; }
            let old_ino = path_ino(&target)?;
            let (stage_name, new_ino) = if let Some(td) = upd.stage {
                let st_name = format!(".rsbx_txn_stage_{safe}");
                let st_path = layout.root.join(&st_name);
                if fs::symlink_metadata(&st_path).is_ok() { force_remove_dir_all(&st_path)?; }
                let kept = td.keep();
                if let Err(e) = fs::rename(&kept, &st_path) {
                    let _ = force_remove_dir_all(&kept);
                    return Err(e.into());
                }
                let ino = path_ino(&st_path)?.ok_or_else(|| SandboxError::io_err(format!("staged dir '{}' disappeared", upd.target_name)))?;
                (Some(st_name), Some(ino))
            } else {
                (None, None)
            };
            dir_ops.push(TxnDirOp {
                target_name: upd.target_name.to_string(),
                stage_name,
                bak_name,
                old_ino,
                new_ino,
            });
        }

        for upd in file_updates {
            let safe = upd.target_name.replace('.', "_");
            let target = layout.root.join(upd.target_name);
            let mut old_ino = path_ino(&target)?;
            let target_meta = fs::symlink_metadata(&target).ok();
            let bak_name = if let Some(ref m) = target_meta {
                let name = format!(".rsbx_txn_bak_{safe}");
                let dst = layout.root.join(&name);
                if fs::symlink_metadata(&dst).is_ok() { let _ = fs::remove_file(&dst); }
                if m.file_type().is_file() {
                    if fs::hard_link(&target, &dst).is_err() {
                        copy_file_atomic(&target, &dst, Some(m.mode()), true)?;
                        // A copied backup has a new inode. A retry must recognize it after rollback.
                        old_ino = Some(fs::symlink_metadata(&dst)?.ino());
                    }
                    Some(name)
                } else if m.file_type().is_symlink() {
                    std::os::unix::fs::symlink(fs::read_link(&target)?, &dst)?;
                    old_ino = Some(fs::symlink_metadata(&dst)?.ino());
                    Some(name)
                } else {
                    return Err(SandboxError::io_err(format!(
                        "cannot transactionally replace non-file target '{}'",
                        target.display()
                    )));
                }
            } else {
                None
            };
            let (stage_name, want_present) = match upd.content {
                StagedFileContent::Bytes(bytes) => {
                    let name = format!(".rsbx_txn_stage_{safe}");
                    atomic_write_file(&layout.root.join(&name), &bytes, upd.mode, upd.fsync)?;
                    (Some(name), true)
                }
                StagedFileContent::FilePath(src) => {
                    let name = format!(".rsbx_txn_stage_{safe}");
                    let dst = layout.root.join(&name);
                    if fs::symlink_metadata(&dst).is_ok() { let _ = fs::remove_file(&dst); }
                    if fs::rename(&src, &dst).is_err() {
                        copy_file_atomic(&src, &dst, upd.mode, upd.fsync)?;
                    } else if upd.fsync && let Ok(f) = File::open(&dst) {
                        f.sync_data()?;
                    }
                    (Some(name), true)
                }
                StagedFileContent::Remove => (None, false),
            };
            file_ops.push(TxnFileOp {
                target_name: upd.target_name.to_string(),
                stage_name,
                bak_name,
                old_ino,
                want_present,
            });
        }
        atomic_write_file(&pending_path, b"commit\n", None, true)?;
        Ok(())
    })();

    if let Err(e) = stage_res {
        if pending_path.exists() { let _ = fs::remove_file(&pending_path); }
        for d in &dir_ops {
            if let Some(ref n) = d.stage_name { let _ = force_remove_dir_all(&layout.root.join(n)); }
        }
        for f in &file_ops {
            if let Some(ref n) = f.stage_name { let _ = fs::remove_file(layout.root.join(n)); }
            if let Some(ref n) = f.bak_name { let _ = fs::remove_file(layout.root.join(n)); }
        }
        return Err(e);
    }

    let txn = SandboxCommitTxn {
        version: 2,
        commit_pending_name: commit_pending_name.clone(),
        commit_done_name: commit_done_name.clone(),
        dirs: dir_ops,
        files: file_ops,
    };
    atomic_write_file(&layout.restore_txn_path(), &serde_json::to_vec(&txn)?, None, true)?;

    // Phase 1: Apply all directory swaps and file renames while retaining EVERY backup on disk.
    let apply_res: Result<()> = (|| {
        for d in &txn.dirs {
            let target = layout.root.join(&d.target_name);
            let bak = layout.root.join(&d.bak_name);
            match (&d.stage_name, d.old_ino) {
                (Some(st_name), None) => {
                    fs::rename(layout.root.join(st_name), &target)?;
                }
                (Some(st_name), Some(_)) => {
                    let st_path = layout.root.join(st_name);
                    if !try_atomic_dir_exchange(&st_path, &target)? {
                        fs::rename(&target, &bak)?;
                        fs::rename(&st_path, &target)?;
                    }
                }
                (None, Some(_)) => {
                    fs::rename(&target, &bak)?;
                }
                (None, None) => {}
            }
        }
        for f in &txn.files {
            let target = layout.root.join(&f.target_name);
            if let Some(ref st_name) = f.stage_name {
                fs::rename(layout.root.join(st_name), &target)?;
            } else if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target)?;
            }
        }
        // Phase 2: Ensure all Phase 1 renames/unlinks are durable on the parent directory
        // BEFORE publishing `.rsbx_txn_commit_done`, then fsync the commit marker directory entry.
        sync_dir(&layout.root)?;
        fs::rename(&pending_path, &done_path)?;
        sync_dir(&layout.root)?;
        Ok(())
    })();

    if let Err(e) = apply_res {
        let _ = recover_restore_txn(layout);
        return Err(e);
    }

    // Phase 3: Commit succeeded; purge backup artifacts BEFORE unlinking the journal so a crash
    // during slow recursive deletion of old workspace/upper trees never leaks them permanently.
    for d in &txn.dirs {
        if let Some(ref st_name) = d.stage_name {
            let p = layout.root.join(st_name);
            if fs::symlink_metadata(&p).is_ok() { let _ = force_remove_dir_all(&p); }
        }
        let bak = layout.root.join(&d.bak_name);
        if fs::symlink_metadata(&bak).is_ok() { let _ = force_remove_dir_all(&bak); }
    }
    for f in &txn.files {
        if let Some(ref bak_name) = f.bak_name {
            let p = layout.root.join(bak_name);
            if fs::symlink_metadata(&p).is_ok() { let _ = fs::remove_file(&p); }
        }
    }
    // Never remove the commit marker if the journal could still be replayed (ST-06).
    fs::remove_file(layout.restore_txn_path())?;
    sync_dir(&layout.root)?;
    if fs::symlink_metadata(&done_path).is_ok() { let _ = fs::remove_file(&done_path); }
    Ok(())
}

pub fn rel_to_str(rel: &Path) -> Result<String> {
    let mut out = String::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| SandboxError::invalid_arg("non-UTF-8 path inside workspace is not supported"))?;
                if !out.is_empty() { out.push('/'); }
                out.push_str(s);
            }
            Component::CurDir => {}
            _ => return Err(SandboxError::path_escape(format!("illegal relative path '{}'", rel.display()))),
        }
    }
    Ok(out)
}

pub fn validate_safe_rel(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0')
        || Path::new(rel).components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(SandboxError::path_escape(format!("unsafe workspace relative key '{rel}'")));
    }
    Ok(())
}

pub fn validate_safe_symlink_target(link_rel: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') {
        return Err(SandboxError::path_escape(format!("refusing absolute or empty symlink target '{target}' for '{link_rel}'")));
    }
    let parent_depth = Path::new(link_rel).parent().map_or(0, |p| p.components().filter(|c| matches!(c, Component::Normal(_))).count());
    let (mut depth, mut seen_normal) = (parent_depth as isize, false);
    for comp in Path::new(target).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => { seen_normal = true; depth += 1; }
            Component::ParentDir => {
                if seen_normal {
                    return Err(SandboxError::path_escape(format!("symlink '{link_rel}' -> '{target}' contains '..' after a path segment (chained symlink escape defense)")));
                }
                depth -= 1;
                if depth < 0 { return Err(SandboxError::path_escape(format!("symlink '{link_rel}' -> '{target}' escapes workspace root"))); }
            }
            Component::RootDir | Component::Prefix(_) => return Err(SandboxError::path_escape(format!("absolute symlink target '{target}' is forbidden"))),
        }
    }
    Ok(())
}

pub fn prune_empty_dirs(root: &Path, start: &Path) {
    let mut cur = start.to_path_buf();
    while cur != root && cur.starts_with(root) && fs::remove_dir(&cur).is_ok() && cur.pop() {}
}

#[derive(Debug, Clone)]
pub struct SandboxLayout { pub id: String, pub root: PathBuf }

macro_rules! layout_paths {
    ($($fn_name:ident => $sub:literal),* $(,)?) => { $(pub fn $fn_name(&self) -> PathBuf { self.root.join($sub) })* };
}

impl SandboxLayout {
    pub fn new(ctx: &AppContext, id: &str) -> Self { Self { id: id.to_string(), root: ctx.sandboxes_dir().join(id) } }
    pub fn lock_path(&self) -> PathBuf { self.root.parent().unwrap_or_else(|| Path::new(".")).join(".locks").join(format!("{}.lock", self.id)) }
    pub fn snapshot_lock_path(&self, snap_name: &str) -> PathBuf {
        self.root.parent().unwrap_or_else(|| Path::new(".")).join(".locks").join(format!("{}.snap.{snap_name}.lock", self.id))
    }
    pub fn vol_tmpfs_dir(&self, idx: usize) -> PathBuf { self.root.join(format!(".vol_mnt_{idx}")) }
    pub fn invalidate_usage_cache(&self) { let _ = fs::remove_file(self.usage_cache_path()); }

    layout_paths! {
        config_path => "config.json", sync_state_path => ".sync_state.json", sync_meta_path => ".sync_meta.json",
        encrypted_index_path => ".encrypted_index.json", restore_txn_path => ".rsbx_restore_txn.json",
        usage_cache_path => ".usage_cache.json", net_events_path => "net_events.jsonl",
        plain_tmpfs_dir => ".plain_mnt", upper_tmpfs_dir => ".upper_mnt", upper_merge_tmpfs_dir => ".upper_merge_mnt", upper_enc_path => "upper.enc",
        workspace_dir => "workspace", upper_dir => "upper", work_dir => "work", merged_dir => "merged",
        cmd_base_dir => "cmd_base", sealed_bins_dir => "sealed_bins", vfs_rootfs_dir => "vfs_rootfs", snapshots_dir => "snapshots",
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        self.recover_storage()?;
        self.ensure_auxiliary_dirs()?;
        fs::create_dir_all(self.workspace_dir())?;
        Ok(())
    }

    fn ensure_auxiliary_dirs(&self) -> Result<()> {
        for d in [
            &self.root, &self.upper_dir(), &self.work_dir(),
            &self.merged_dir(), &self.sealed_bins_dir(), &self.snapshots_dir(), &self.plain_tmpfs_dir(),
        ] { fs::create_dir_all(d)?; }
        Ok(())
    }

    pub fn needs_storage_recovery(&self) -> bool {
        if !matches!(path_ino(&self.restore_txn_path()), Ok(None)) { return true; }
        if crate::storage::encrypted_ws::has_pending_flush(self) { return true; }
        let dirs = [self.workspace_dir(), self.upper_dir(), self.sealed_bins_dir(), self.cmd_base_dir(), self.vfs_rootfs_dir()];
        if dirs.iter().any(|d| fs::symlink_metadata(swap_backup_path(d)).is_ok()) {
            return true;
        }
        if let Ok(rd) = fs::read_dir(self.snapshots_dir()) {
            for entry in rd.flatten() {
                if entry.file_name().to_str().is_some_and(|n| n.starts_with('.') && n.ends_with(".rsbx_swap_bak")) {
                    return true;
                }
            }
        }
        false
    }

    pub fn recover_storage(&self) -> Result<()> {
        recover_restore_txn(self)?;
        for d in [self.workspace_dir(), self.upper_dir(), self.sealed_bins_dir(), self.cmd_base_dir(), self.vfs_rootfs_dir()] {
            recover_dir_swap(&d)?;
        }
        let snaps = self.snapshots_dir();
        if let Ok(rd) = fs::read_dir(&snaps) {
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && let Some(target_name) = name.strip_prefix('.').and_then(|s| s.strip_suffix(".rsbx_swap_bak"))
                    && !target_name.is_empty()
                    && let Ok(_snap_guard) = SandboxLock::exclusive_nonblock(&self.snapshot_lock_path(target_name), target_name)
                {
                    recover_dir_swap(&snaps.join(target_name))?;
                }
            }
        }
        crate::storage::encrypted_ws::recover_flush(self)?;
        Ok(())
    }

    pub fn load_config(&self) -> Result<SandboxConfig> {
        let p = self.config_path();
        if !p.is_file() { return Err(SandboxError::sbx_not_found(format!("sandbox '{}' config not found", self.id))); }
        Ok(serde_json::from_str(&fs::read_to_string(&p)?)?)
    }

    pub fn save_config(&self, cfg: &SandboxConfig) -> Result<()> {
        atomic_write_file(&self.config_path(), &serde_json::to_vec_pretty(cfg)?, None, true)?;
        self.invalidate_usage_cache();
        Ok(())
    }

    pub fn writable_usage_bytes_with_cfg(&self, cfg: Option<&SandboxConfig>) -> u64 {
        let (ws, up) = (count_tree_stats(&self.workspace_dir()).1, count_tree_stats(&self.upper_dir()).1);
        let up_enc = fs::symlink_metadata(self.upper_enc_path()).ok().filter(|m| m.file_type().is_file()).map_or(0, |m| m.len());
        let vfs = if cfg.is_some_and(|c| c.writable_rootfs && c.storage_driver != StorageDriverKind::Overlay) && self.vfs_rootfs_dir().is_dir() {
            count_tree_stats(&self.vfs_rootfs_dir()).1
        } else { 0 };
        let kc = cfg.map_or(0, SandboxConfig::keychain_storage_bytes);
        ws.saturating_add(up).saturating_add(up_enc).saturating_add(vfs).saturating_add(kc)
    }

    pub fn writable_usage_bytes(&self) -> u64 { self.writable_usage_bytes_with_cfg(self.load_config().ok().as_ref()) }

    pub fn check_quota_with_current(&self, current: u64, additional_bytes: u64, quota_bytes: u64) -> Result<()> {
        if quota_bytes == 0 {
            return Ok(());
        }
        if current.saturating_add(additional_bytes) > quota_bytes {
            return Err(SandboxError::quota(format!(
                "storage quota exceeded for sandbox '{}': current={} bytes, write={} bytes, quota={} bytes",
                self.id, current, additional_bytes, quota_bytes
            )));
        }
        Ok(())
    }

    fn usage_mtimes(&self) -> [i64; 10] {
        let mt = |p: PathBuf| fs::symlink_metadata(p).map(|m| (m.mtime(), m.mtime_nsec())).unwrap_or((0, 0));
        let ((a, b), (c, d), (e, f), (g, h), (i, j)) = (
            mt(self.workspace_dir()),
            mt(self.upper_dir()),
            mt(self.config_path()),
            mt(self.upper_enc_path()),
            mt(self.vfs_rootfs_dir()),
        );
        [a, b, c, d, e, f, g, h, i, j]
    }

    fn now_epoch_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
    }

    fn load_usage_cache_raw(&self) -> Option<(u64, u64, [i64; 10])> {
        let raw = fs::read_to_string(self.usage_cache_path()).ok()?;
        let mut it = raw.split_ascii_whitespace();
        let bytes: u64 = it.next()?.parse().ok()?;
        let cached_at_ms: u64 = it.next()?.parse().ok()?;
        let mut mtimes = [0i64; 10];
        for slot in &mut mtimes { *slot = it.next()?.parse().ok()?; }
        Some((bytes, cached_at_ms, mtimes))
    }

    fn load_valid_usage_cache(&self) -> Option<u64> {
        const USAGE_CACHE_TTL_MS: u64 = 1_000;
        let (bytes, cached_at_ms, mtimes) = self.load_usage_cache_raw()?;
        let now_ms = Self::now_epoch_ms();
        let fresh = now_ms >= cached_at_ms && now_ms.saturating_sub(cached_at_ms) <= USAGE_CACHE_TTL_MS;
        (fresh && mtimes == self.usage_mtimes()).then_some(bytes)
    }

    fn store_usage_cache_with_ts(&self, bytes: u64, cached_at_ms: u64) {
        let m = self.usage_mtimes();
        let payload = format!(
            "{bytes} {cached_at_ms} {} {} {} {} {} {} {} {} {} {}\n",
            m[0], m[1], m[2], m[3], m[4], m[5], m[6], m[7], m[8], m[9]
        );
        let _ = atomic_write_file(&self.usage_cache_path(), payload.as_bytes(), None, false);
    }

    fn store_usage_cache(&self, bytes: u64) {
        self.store_usage_cache_with_ts(bytes, Self::now_epoch_ms());
    }

    pub fn record_usage_delta(&self, old_bytes: u64, new_bytes: u64) {
        if let Some((prev, cached_at_ms, mtimes)) = self.load_usage_cache_raw() {
            const USAGE_CACHE_TTL_MS: u64 = 1_000;
            let now_ms = Self::now_epoch_ms();
            let fresh = now_ms >= cached_at_ms && now_ms.saturating_sub(cached_at_ms) <= USAGE_CACHE_TTL_MS;
            let cur = self.usage_mtimes();
            // Only preserve the cached baseline if still within TTL and `upper/`, `config.json`,
            // `upper.enc`, and `vfs_rootfs/` mtimes still match (workspace top-level mtime may
            // legitimately advance from the write itself). Preserve `cached_at_ms` so periodic
            // writes never infinitely extend the 1s TTL past the last full tree scan (ST-09).
            if fresh && mtimes[2..10] == cur[2..10] {
                self.store_usage_cache_with_ts(prev.saturating_sub(old_bytes).saturating_add(new_bytes), cached_at_ms);
            } else {
                self.invalidate_usage_cache();
            }
        }
    }

    pub fn check_quota_for_write(&self, additional_bytes: u64, quota_bytes: u64) -> Result<()> {
        if quota_bytes == 0 {
            return Ok(());
        }
        if let Some(cached) = self.load_valid_usage_cache() && cached.saturating_add(additional_bytes) <= quota_bytes.saturating_mul(9) / 10 {
            return Ok(());
        }
        let current = self.writable_usage_bytes();
        self.store_usage_cache(current);
        self.check_quota_with_current(current, additional_bytes, quota_bytes)
    }

    /// Fast-path writable usage lookup for `db_exec` (`PE-02`): reuses the short-TTL hardened
    /// `.usage_cache.json` when safely below 90% of quota, falling back to a full tree walk
    /// whenever the cache is missing/expired/invalidated or near quota.
    pub(crate) fn cached_or_fresh_usage_for_quota(&self, quota_bytes: u64) -> u64 {
        if quota_bytes == 0 {
            return 0;
        }
        if let Some(cached) = self.load_valid_usage_cache()
            && cached <= quota_bytes.saturating_mul(9) / 10
        {
            return cached;
        }
        let current = self.writable_usage_bytes();
        self.store_usage_cache(current);
        current
    }
}

pub struct SandboxLock { file: File, exclusive: bool }
#[cfg(unix)]
unsafe extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

impl SandboxLock {
    fn acquire(lock_path: &Path, op: i32, ctx: &str, busy_sandbox_id: Option<&str>) -> Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let exclusive = (op & LOCK_EX) != 0;
        if let Some(parent) = lock_path.parent() { fs::create_dir_all(parent)?; }
        const MAX_LOCK_RETRIES: usize = 128;
        for attempt in 0..MAX_LOCK_RETRIES {
            let file = OpenOptions::new()
                .create(true).read(true).write(true).truncate(false)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(lock_path)
                .map_err(|e| {
                    if e.raw_os_error() == Some(libc::ELOOP) {
                        SandboxError::path_escape(format!("refusing to acquire lock on symlink '{}'", lock_path.display()))
                    } else {
                        SandboxError::io(ctx, e)
                    }
                })?;
            loop {
                if unsafe { flock(file.as_raw_fd(), op) } == 0 { break; }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted { continue; }
                if let Some(id) = busy_sandbox_id && err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(SandboxError::busy(format!("sandbox '{id}' is currently busy with an active operation")));
                }
                return Err(SandboxError::io(ctx, err));
            }
            if let (Ok(fm), Ok(pm)) = (file.metadata(), fs::symlink_metadata(lock_path)) && fm.dev() == pm.dev() && fm.ino() == pm.ino() {
                return Ok(Self { file, exclusive });
            }
            unsafe { let _ = flock(file.as_raw_fd(), LOCK_UN); }
            if attempt >= 4 {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
        Err(SandboxError::io(ctx, std::io::Error::other(format!("lock file '{}' changed repeatedly during acquisition", lock_path.display()))))
    }
    pub fn shared(lock_path: &Path) -> Result<Self> { Self::acquire(lock_path, LOCK_SH, "acquire shared sandbox lock", None) }
    pub fn exclusive_blocking(lock_path: &Path) -> Result<Self> { Self::acquire(lock_path, LOCK_EX, "acquire exclusive blocking lock", None) }
    pub fn exclusive_nonblock(lock_path: &Path, sandbox_id: &str) -> Result<Self> { Self::acquire(lock_path, LOCK_EX | LOCK_NB, "acquire exclusive sandbox lock", Some(sandbox_id)) }
    pub fn is_exclusive(&self) -> bool { self.exclusive }
}

impl Drop for SandboxLock {
    fn drop(&mut self) { unsafe { let _ = flock(self.file.as_raw_fd(), LOCK_UN); } }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SyncMode;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn test_layout(tmp: &TempDir, id: &str) -> SandboxLayout {
        let ctx = AppContext {
            home_dir: tmp.path().to_path_buf(),
            sync_mode: SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        let layout = SandboxLayout::new(&ctx, id);
        layout.ensure_dirs().unwrap();
        layout
    }

    #[test]
    fn st06_commit_txn_handles_dangling_symlink_target_and_recovers_cleanly() {
        let tmp = TempDir::new().unwrap();
        let layout = test_layout(&tmp, "sbx_st06");

        // Pre-existing dangling symlink at `.sync_meta.json`.
        let meta_path = layout.sync_meta_path();
        symlink("/nonexistent/dangling/target", &meta_path).unwrap();
        assert!(fs::symlink_metadata(&meta_path).is_ok());

        // Commit a replacement workspace + regular `.sync_meta.json` via commit_sandbox_state_atomic.
        let stage_ws = tempfile::Builder::new().prefix(".ws_st06_").tempdir_in(&layout.root).unwrap();
        fs::write(stage_ws.path().join("ok.txt"), b"hello").unwrap();
        commit_sandbox_state_atomic(
            &layout,
            vec![StagedDirCommit { target_name: "workspace", stage: Some(stage_ws) }],
            vec![StagedFileCommit {
                target_name: ".sync_meta.json",
                content: StagedFileContent::Bytes(b"{\"rev\":1}".to_vec()),
                mode: None,
                fsync: true,
            }],
        )
        .unwrap();
        assert_eq!(fs::read(layout.workspace_dir().join("ok.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(&meta_path).unwrap(), b"{\"rev\":1}");
        assert!(!layout.restore_txn_path().exists());

        // Simulate a crashed pre-commit transaction where `.sync_meta.json` was a dangling symlink
        // and rollback must restore the dangling symlink cleanly from backup.
        fs::remove_file(&meta_path).unwrap();
        symlink("/nonexistent/old_link_target", &meta_path).unwrap();
        let bak_name = ".rsbx_bak_sync_meta_test".to_string();
        let bak_path = layout.root.join(&bak_name);
        symlink("/nonexistent/old_link_target", &bak_path).unwrap();
        let old_ino = path_ino(&bak_path).unwrap();
        fs::remove_file(&meta_path).unwrap();
        fs::write(&meta_path, b"partial-new").unwrap();
        let txn = SandboxCommitTxn {
            version: 2,
            commit_pending_name: ".rsbx_txn_commit_pending".into(),
            commit_done_name: ".rsbx_txn_commit_done".into(),
            dirs: Vec::new(),
            files: vec![TxnFileOp {
                target_name: ".sync_meta.json".into(),
                stage_name: None,
                bak_name: Some(bak_name.clone()),
                old_ino,
                want_present: true,
            }],
        };
        atomic_write_file(&layout.restore_txn_path(), &serde_json::to_vec(&txn).unwrap(), None, true).unwrap();
        recover_restore_txn(&layout).unwrap();
        assert_eq!(
            fs::read_link(&meta_path).unwrap(),
            PathBuf::from("/nonexistent/old_link_target")
        );
        assert!(fs::symlink_metadata(layout.root.join(&bak_name)).is_err());
        assert!(!layout.restore_txn_path().exists());
    }

    #[test]
    fn st09_usage_cache_ttl_not_extended_indefinitely_by_record_usage_delta() {
        let tmp = TempDir::new().unwrap();
        let layout = test_layout(&tmp, "sbx_st09");
        fs::write(layout.workspace_dir().join("seed.bin"), vec![1u8; 4096]).unwrap();
        // Prime cache via quota check.
        layout.check_quota_for_write(0, 1024 * 1024).unwrap();
        let (_, initial_ts, _) = layout.load_usage_cache_raw().expect("cache populated");

        // Perform periodic delta updates over 1.15s; `cached_at_ms` must NOT advance, and once
        // > 1000ms elapses, the cache must expire and invalidate instead of remaining valid forever.
        std::thread::sleep(std::time::Duration::from_millis(250));
        layout.record_usage_delta(0, 64);
        let (_, ts_after_delta, _) = layout.load_usage_cache_raw().expect("cache still fresh at 250ms");
        assert_eq!(ts_after_delta, initial_ts, "record_usage_delta must preserve original cached_at_ms");

        std::thread::sleep(std::time::Duration::from_millis(850));
        layout.record_usage_delta(0, 64);
        assert!(
            layout.load_valid_usage_cache().is_none(),
            "usage cache must expire after 1s even with periodic record_usage_delta calls"
        );
    }

    #[test]
    fn st12_zero_quota_bytes_is_unlimited_in_layout_checks() {
        let tmp = TempDir::new().unwrap();
        let layout = test_layout(&tmp, "sbx_st12");
        fs::write(layout.workspace_dir().join("big.bin"), vec![0u8; 64 * 1024]).unwrap();
        layout.check_quota_with_current(64 * 1024, 1024 * 1024, 0).unwrap();
        layout.check_quota_for_write(1024 * 1024, 0).unwrap();
        assert_eq!(layout.cached_or_fresh_usage_for_quota(0), 0);
    }
}
