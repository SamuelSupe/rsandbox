use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::{SandboxLayout, SandboxLock, atomic_write_file, swap_tempdir_atomic};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

const VFS_STAMP_FILE: &str = ".rsbx_vfs_stamp";
const VFS_LOCK_FILE: &str = ".rsbx_vfs.lock";

pub fn prepare_vfs_rootfs(layout: &SandboxLayout, effective_base_rootfs: &Path, writable_rootfs: bool) -> Result<()> {
    let _vfs_guard = SandboxLock::exclusive_blocking(&layout.root.join(VFS_LOCK_FILE))?;
    let (vfs_dir, sealed, stamp_path) = (layout.vfs_rootfs_dir(), layout.sealed_bins_dir(), layout.root.join(VFS_STAMP_FILE));
    let stamp = compute_vfs_stamp(effective_base_rootfs, &sealed, writable_rootfs);
    let stamp_matches = fs::read_to_string(&stamp_path).ok().as_deref() == Some(stamp.as_str());
    let has_vfs = vfs_dir.is_dir() && !fs::read_dir(&vfs_dir).map_or(true, |mut it| it.next().is_none());

    if !writable_rootfs && has_vfs && stamp_matches {
        return Ok(());
    }
    if !writable_rootfs || !has_vfs {
        let prefix = if writable_rootfs { ".rsbx_vfs_rw_stage_" } else { ".rsbx_vfs_stage_" };
        let stage = tempfile::Builder::new().prefix(prefix).tempdir_in(&layout.root)?;
        // Writable rootfs MUST copy privately (never hardlink shared base image inodes).
        clone_tree(effective_base_rootfs, stage.path(), !writable_rootfs)?;
        if sealed.is_dir() { overlay_sealed_bins_confined(&sealed, stage.path())?; }
        swap_tempdir_atomic(stage, &vfs_dir)?;
        atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
    } else if sealed.is_dir() && !stamp_matches {
        overlay_sealed_bins_confined(&sealed, &vfs_dir)?;
        atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
    }
    Ok(())
}

fn compute_vfs_stamp(base: &Path, sealed: &Path, writable: bool) -> String {
    let mut h = Sha256::new();
    h.update(base.to_string_lossy().as_bytes());
    h.update(if writable { b":rw:" } else { b":ro:" });
    if sealed.is_dir() {
        let mut entries = Vec::new();
        collect_dir_sig(sealed, sealed, &mut entries);
        entries.sort();
        for e in entries { h.update(e.as_bytes()); h.update(b"\n"); }
    }
    hex::encode(h.finalize())
}

fn collect_dir_sig(root: &Path, cur: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(cur) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        if m.file_type().is_dir() { collect_dir_sig(root, &p, out); }
        else {
            let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy();
            out.push(format!("{rel}:{}:{}:{}", m.len(), m.mtime(), m.mtime_nsec()));
        }
    }
}

fn clone_tree(src: &Path, dst: &Path, allow_hardlink: bool) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let (sp, dp) = (entry.path(), dst.join(entry.file_name()));
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            clone_tree(&sp, &dp, allow_hardlink)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700));
        } else if ft.is_symlink() {
            if fs::symlink_metadata(&dp).is_ok() { let _ = fs::remove_file(&dp); }
            symlink(fs::read_link(&sp)?, &dp)?;
        } else if ft.is_file() && !(allow_hardlink && fs::hard_link(&sp, &dp).is_ok()) {
            fs::copy(&sp, &dp)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600));
        }
    }
    Ok(())
}

fn overlay_sealed_bins_confined(src: &Path, dst: &Path) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("refusing to overlay sealed CLI through guest symlink '{}'", dst.display()),
        )),
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => { fs::remove_file(dst)?; fs::create_dir(dst)?; }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(dst)?,
        Err(e) => return Err(e.into()),
    }
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| n.starts_with('.')) { continue; }
        let (sp, dp) = (entry.path(), dst.join(&name));
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_dir() {
            overlay_sealed_bins_confined(&sp, &dp)?;
        } else if meta.file_type().is_file() {
            if fs::symlink_metadata(&dp).is_ok_and(|dm| dm.file_type().is_dir()) { force_remove_dir_all(&dp)?; }
            let mut src_f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&sp)?;
            let mut tmp = tempfile::Builder::new().prefix(".rsbx_bin_").tempfile_in(dst)?;
            std::io::copy(&mut src_f, tmp.as_file_mut())?;
            tmp.as_file().set_permissions(fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700))?;
            tmp.persist(&dp).map_err(|e| e.error)?;
        }
    }
    Ok(())
}
