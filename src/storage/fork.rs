use crate::crypto::{DecryptReader, Dek, EncryptWriter, upper_domain_aad};
use crate::error::{Result, SandboxError};
use crate::image::{import::{copy_dir_rootless, copy_dir_rootless_with_whiteouts}, validate_identifier};
use crate::storage::encrypted_ws::{recover_flush, reencrypt_workspace_for_fork};
use crate::storage::object_store::{ObjectStore, sync::SyncEngine};
use crate::storage::{SandboxLayout, rel_to_str, validate_safe_symlink_target};
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct ForkOptions {
    pub name: Option<String>,
    pub from_snapshot: Option<String>,
    pub copy_keychain: bool,
    pub quota_bytes_override: Option<u64>,
}

pub fn copy_file_cow_or_stream(src: &Path, dst: &Path) -> Result<()> {
    let mut src_f = crate::storage::fs_ops::open_regular_file_nofollow(src, &src.display().to_string())?;
    copy_opened_file_cow_or_stream(&mut src_f, dst, None)
}

fn copy_opened_file_cow_or_stream(src_f: &mut File, dst: &Path, stage_dir: Option<&Path>) -> Result<()> {
    let mode = src_f.metadata()?.permissions().mode() & 0o0777;
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp_dir = stage_dir.unwrap_or(parent);
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_fork_").tempfile_in(tmp_dir)?;
    #[allow(unused_mut)]
    let mut cloned = false;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        const FICLONE: libc::c_ulong = 0x4004_9409;
        if unsafe { libc::ioctl(tmp.as_file().as_raw_fd(), FICLONE as _, src_f.as_raw_fd()) } == 0 { cloned = true; }
    }
    if !cloned { std::io::copy(src_f, tmp.as_file_mut())?; }
    tmp.as_file().set_permissions(fs::Permissions::from_mode(mode | 0o600))?;
    tmp.persist(dst).map_err(|e| SandboxError::io(dst.display(), e.error))?;
    Ok(())
}

pub fn copy_workspace_cow(src_root: &Path, dst_root: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    fs::create_dir_all(dst_root)?;
    let stage_parent = dst_root.parent().filter(|p| {
        p.is_dir()
            && fs::symlink_metadata(p).ok().map(|m| m.dev())
                == fs::symlink_metadata(dst_root).ok().map(|m| m.dev())
    });
    struct SrcModeRestore(Vec<(PathBuf, u32)>);
    impl Drop for SrcModeRestore {
        fn drop(&mut self) {
            for (p, m) in self.0.drain(..).rev() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(m));
            }
        }
    }
    let mut src_restore = SrcModeRestore(Vec::new());
    let (mut stack, mut dir_modes) = (vec![(PathBuf::new(), 0usize)], Vec::new());
    while let Some((rel, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "workspace directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        let cur_dst = if rel.as_os_str().is_empty() { dst_root.to_path_buf() } else { dst_root.join(&rel) };
        fs::create_dir_all(&cur_dst)?;
        let host_cur_src = if rel.as_os_str().is_empty() { src_root.to_path_buf() } else { src_root.join(&rel) };
        if let Ok(sm) = fs::symlink_metadata(&host_cur_src)
            && !sm.file_type().is_symlink()
            && sm.is_dir()
            && (sm.permissions().mode() & 0o500) != 0o500
        {
            let orig = sm.permissions().mode() & 0o7777;
            fs::set_permissions(&host_cur_src, fs::Permissions::from_mode(orig | 0o700))?;
            src_restore.0.push((host_cur_src.clone(), orig));
        }
        #[cfg(target_os = "linux")]
        let (_dir_fd, cur_src) = match crate::storage::fs_ops::open_confined_dir(src_root, &rel) {
            Ok(ok) => ok,
            Err(e) if e.code == crate::error::ErrorCode::IoError => {
                let sm = fs::symlink_metadata(&host_cur_src)?;
                if !sm.file_type().is_symlink() && sm.is_dir() && (sm.permissions().mode() & 0o700) != 0o700 {
                    let orig = sm.permissions().mode() & 0o7777;
                    fs::set_permissions(&host_cur_src, fs::Permissions::from_mode(orig | 0o700))?;
                    src_restore.0.push((host_cur_src.clone(), orig));
                    crate::storage::fs_ops::open_confined_dir(src_root, &rel)?
                } else {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        };
        #[cfg(not(target_os = "linux"))]
        let cur_src = host_cur_src.clone();

        let entries: Vec<_> = match fs::read_dir(&cur_src) {
            Ok(rd) => rd.collect::<std::io::Result<Vec<_>>>()?,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let sm = fs::symlink_metadata(&host_cur_src)?;
                if !sm.file_type().is_symlink() && sm.is_dir() {
                    let orig = sm.permissions().mode() & 0o7777;
                    fs::set_permissions(&host_cur_src, fs::Permissions::from_mode(orig | 0o700))?;
                    src_restore.0.push((host_cur_src.clone(), orig));
                    fs::read_dir(&cur_src)?.collect::<std::io::Result<Vec<_>>>()?
                } else {
                    return Err(e.into());
                }
            }
            Err(e) => return Err(e.into()),
        };

        for entry in entries {
            let fname = entry.file_name();
            let (sp, child_rel, dp) = (entry.path(), rel.join(&fname), cur_dst.join(&fname));
            let meta = fs::symlink_metadata(&sp)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                dir_modes.push((dp, meta.permissions().mode() & 0o0777));
                stack.push((child_rel, depth + 1));
            } else if ft.is_symlink() {
                if let Ok(target) = fs::read_link(&sp)
                    && let (Some(ts), Ok(rs)) = (target.to_str(), rel_to_str(&child_rel))
                    && validate_safe_symlink_target(&rs, ts).is_ok()
                {
                    symlink(target, &dp)?;
                }
            } else if ft.is_file() {
                let mut src_f = match crate::storage::fs_ops::open_confined_regular_file(src_root, &child_rel) {
                    Ok(f) => f,
                    Err(e) if e.code == crate::error::ErrorCode::IoError => {
                        let host_f = src_root.join(&child_rel);
                        let orig = meta.permissions().mode() & 0o7777;
                        if (orig & 0o400) == 0 {
                            fs::set_permissions(&host_f, fs::Permissions::from_mode(orig | 0o400))?;
                            src_restore.0.push((host_f, orig));
                            crate::storage::fs_ops::open_confined_regular_file(src_root, &child_rel)?
                        } else {
                            return Err(e);
                        }
                    }
                    Err(e) => return Err(e),
                };
                copy_opened_file_cow_or_stream(&mut src_f, &dp, stage_parent)?;
            }
        }
    }
    drop(src_restore);
    for (dp, mode) in dir_modes.into_iter().rev() { let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(mode | 0o700)); }
    Ok(())
}

pub fn reencrypt_upper_enc_for_fork(
    parent_id: &str, parent_dek: &Dek, src_upper_enc: &Path, child_id: &str, child_dek: &Dek, dst_upper_enc: &Path,
) -> Result<()> {
    let parent = dst_upper_enc.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new().prefix(".rsbx_fork_up_").tempfile_in(parent)?;
    let mut dec = DecryptReader::new(parent_dek, &upper_domain_aad(parent_id), File::open(src_upper_enc)?)?;
    {
        let mut enc = EncryptWriter::new(child_dek, &upper_domain_aad(child_id), tmp.as_file_mut())?;
        std::io::copy(&mut dec, &mut enc)?;
        enc.finish()?;
        tmp.as_file_mut().flush()?;
    }
    tmp.as_file().sync_data()?;
    tmp.persist(dst_upper_enc).map_err(|e| SandboxError::io(dst_upper_enc.display(), e.error))?;
    Ok(())
}

pub struct ForkSourcePaths {
    pub workspace_dir: PathBuf,
    pub encrypted_index_path: PathBuf,
    pub upper_dir: PathBuf,
    pub upper_enc_path: PathBuf,
    pub vfs_rootfs_dir: Option<PathBuf>,
    pub snapshot_keychain_b64: Option<String>,
    pub _snapshot_lock: Option<crate::storage::SandboxLock>,
}

fn tree_has_restricted_entries(root: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((cur, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH { continue; }
        let Ok(meta) = fs::symlink_metadata(&cur) else { continue };
        if meta.file_type().is_symlink() || !meta.is_dir() { continue; }
        if (meta.permissions().mode() & 0o500) != 0o500 { return true; }
        let Ok(rd) = fs::read_dir(&cur) else { return true };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(m) = fs::symlink_metadata(&p) else { continue };
            let ft = m.file_type();
            if ft.is_dir() {
                if (m.permissions().mode() & 0o500) != 0o500 { return true; }
                stack.push((p, depth + 1));
            } else if ft.is_file() && (m.permissions().mode() & 0o400) == 0 {
                return true;
            }
        }
    }
    false
}

pub fn resolve_fork_source(
    parent_layout: &SandboxLayout, from_snapshot: Option<&str>, store: Option<&dyn ObjectStore>, parent_dek: Option<&Dek>,
) -> Result<ForkSourcePaths> {
    if let Some(snap_name) = from_snapshot {
        validate_identifier(snap_name, "snapshot name")?;
        let snap_dir = parent_layout.snapshots_dir().join(snap_name);
        let mut snap_lock = if let Some(st) = store {
            let (present, lock) = SyncEngine::sync_snapshot_from_remote_locked(parent_layout, snap_name, st, parent_dek)?;
            if !present {
                return Err(SandboxError::snap_not_found(format!("snapshot '{snap_name}' not found for sandbox '{}'", parent_layout.id)));
            }
            lock
        } else {
            crate::storage::SandboxLock::shared(&parent_layout.snapshot_lock_path(snap_name))?
        };
        // ST-10: If a plaintext snapshot contains restricted (`0000`/`0100`/`0400`) dirs or files
        // that require temporary `chmod` during copy, upgrade to an exclusive lock so concurrent
        // `fork --from-snapshot` calls never race restoring permissions (EACCES).
        if parent_dek.is_none() && tree_has_restricted_entries(&snap_dir.join("workspace")) {
            drop(snap_lock);
            snap_lock = crate::storage::SandboxLock::exclusive_blocking(&parent_layout.snapshot_lock_path(snap_name))?;
            if let Some(st) = store
                && !SyncEngine::sync_snapshot_from_remote(parent_layout, snap_name, st, parent_dek)?
            {
                return Err(SandboxError::snap_not_found(format!("snapshot '{snap_name}' not found for sandbox '{}'", parent_layout.id)));
            }
        }
        if !snap_dir.join("meta.json").is_file() {
            return Err(SandboxError::snap_not_found(format!("snapshot '{snap_name}' not found for sandbox '{}'", parent_layout.id)));
        }
        crate::storage::snapshot::read_snapshot_meta(&snap_dir, snap_name, parent_dek.is_some(), store.is_some())?;
        let snapshot_keychain_b64 = match fs::read_to_string(snap_dir.join("keychain.db.b64")) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(ForkSourcePaths {
            workspace_dir: snap_dir.join("workspace"), encrypted_index_path: snap_dir.join(".encrypted_index.json"),
            upper_dir: snap_dir.join("upper"), upper_enc_path: snap_dir.join("upper.enc"),
            vfs_rootfs_dir: None, snapshot_keychain_b64, _snapshot_lock: Some(snap_lock),
        })
    } else {
        parent_layout.recover_storage()?;
        if parent_dek.is_some() { recover_flush(parent_layout)?; }
        else { let _ = crate::storage::vfs::sync_vfs_changes_to_upper_with_store(parent_layout, store)?; }
        crate::storage::check_workspace(&parent_layout.root, parent_dek.is_some())?;
        Ok(ForkSourcePaths {
            workspace_dir: parent_layout.workspace_dir(), encrypted_index_path: parent_layout.encrypted_index_path(),
            upper_dir: parent_layout.upper_dir(), upper_enc_path: parent_layout.upper_enc_path(),
            // ST-13: Do not copy derived `vfs_rootfs/` without `.rsbx_vfs_base_stats.json`;
            // all parent VFS changes were already synced into `upper_dir` above, so the child's
            // first `prepare_vfs_rootfs` rebuilds `vfs_rootfs/` cleanly with full base stats.
            vfs_rootfs_dir: None, snapshot_keychain_b64: None, _snapshot_lock: None,
        })
    }
}

pub fn populate_fork_storage(
    parent_layout: &SandboxLayout, source: &ForkSourcePaths, writable_rootfs: bool,
    parent_dek: Option<&Dek>, child_layout: &SandboxLayout, child_dek: Option<&Dek>,
) -> Result<()> {
    match (parent_dek, child_dek) {
        (Some(p_dek), Some(c_dek)) => {
            reencrypt_workspace_for_fork(&parent_layout.id, &source.workspace_dir, &source.encrypted_index_path, p_dek, child_layout, c_dek)?;
            if writable_rootfs && source.upper_enc_path.is_file() {
                reencrypt_upper_enc_for_fork(&parent_layout.id, p_dek, &source.upper_enc_path, &child_layout.id, c_dek, &child_layout.upper_enc_path())?;
            }
        }
        (None, None) => {
            copy_workspace_cow(&source.workspace_dir, &child_layout.workspace_dir())?;
            if writable_rootfs {
                if source.upper_dir.is_dir() { copy_dir_rootless_with_whiteouts(&source.upper_dir, &child_layout.upper_dir())?; }
                if let Some(ref vfs_src) = source.vfs_rootfs_dir && vfs_src.is_dir() {
                    copy_dir_rootless_with_whiteouts(vfs_src, &child_layout.vfs_rootfs_dir())?;
                }
            }
        }
        _ => return Err(SandboxError::invalid_arg("fork encryption mode mismatch between parent and child sandbox")),
    }
    if parent_layout.cmd_base_dir().is_dir() { copy_dir_rootless(&parent_layout.cmd_base_dir(), &child_layout.cmd_base_dir())?; }
    if parent_layout.sealed_bins_dir().is_dir() { copy_dir_rootless(&parent_layout.sealed_bins_dir(), &child_layout.sealed_bins_dir())?; }
    Ok(())
}
