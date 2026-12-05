use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::storage::{SandboxLayout, SandboxLock, atomic_write_file, swap_dir_atomic};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::Path;

const VFS_STAMP_FILE: &str = ".rsbx_vfs_stamp";
const VFS_LOCK_FILE: &str = ".rsbx_vfs.lock";

/// Prepares or refreshes `vfs_rootfs/` as a fallback when Linux OverlayFS (`userxattr`) is
/// unavailable on the backing filesystem (e.g., nested overlay2 in Docker or virtiofs).
///
/// Security invariants:
/// - Serialized under an exclusive `.rsbx_vfs.lock` so concurrent `SandboxLock::shared` `exec`s
///   never race on RO swaps or RW initialization/sealed-bin overlays.
/// - When `writable_rootfs == true`, files are always copied privately (NEVER hard-linked from
///   the shared immutable base image, which would let a guest poison base image inodes).
/// - Overlaying `sealed_bins` strictly refuses any symlink component inside `vfs_rootfs` and
///   atomically replaces each target file via sibling temp file + rename.
pub fn prepare_vfs_rootfs(
    layout: &SandboxLayout,
    effective_base_rootfs: &Path,
    writable_rootfs: bool,
) -> Result<()> {
    let _vfs_guard = SandboxLock::exclusive_blocking(&layout.root.join(VFS_LOCK_FILE))?;
    let vfs_dir = layout.vfs_rootfs_dir();
    let sealed = layout.sealed_bins_dir();
    let stamp = compute_vfs_stamp(effective_base_rootfs, &sealed, writable_rootfs);
    let stamp_path = layout.root.join(VFS_STAMP_FILE);

    if !writable_rootfs {
        if vfs_dir.is_dir()
            && !is_dir_empty(&vfs_dir)
            && fs::read_to_string(&stamp_path).ok().as_deref() == Some(stamp.as_str())
        {
            return Ok(());
        }
        // Build read-only VFS rootfs in a private staging dir, then swap atomically.
        let stage = tempfile::Builder::new()
            .prefix(".rsbx_vfs_stage_")
            .tempdir_in(&layout.root)?;
        clone_tree(effective_base_rootfs, stage.path(), true)?;
        if sealed.is_dir() {
            overlay_sealed_bins_confined(&sealed, stage.path())?;
        }
        let kept = stage.keep();
        if let Err(e) = swap_dir_atomic(&kept, &vfs_dir) {
            let _ = force_remove_dir_all(&kept);
            return Err(e);
        }
        atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
        return Ok(());
    }

    let mut fresh = false;
    if !vfs_dir.exists() || is_dir_empty(&vfs_dir) {
        // Stage fresh RW VFS rootfs in a sibling tempdir and swap atomically so ENOSPC/SIGKILL
        // mid-clone never leaves a half-populated `vfs_rootfs/` that looks initialized on next exec.
        let stage = tempfile::Builder::new()
            .prefix(".rsbx_vfs_rw_stage_")
            .tempdir_in(&layout.root)?;
        // Writable rootfs MUST copy files privately (allow_hardlink = false) so guest writes
        // can never mutate shared immutable base image inodes.
        clone_tree(effective_base_rootfs, stage.path(), false)?;
        if sealed.is_dir() {
            overlay_sealed_bins_confined(&sealed, stage.path())?;
        }
        let kept = stage.keep();
        if let Err(e) = swap_dir_atomic(&kept, &vfs_dir) {
            let _ = force_remove_dir_all(&kept);
            return Err(e);
        }
        atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
        fresh = true;
    }

    // Re-overlay `sealed_bins` on existing RW rootfs whenever `sealed_bins` stamp changed.
    if !fresh
        && sealed.is_dir()
        && fs::read_to_string(&stamp_path).ok().as_deref() != Some(stamp.as_str())
    {
        overlay_sealed_bins_confined(&sealed, &vfs_dir)?;
        atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
    }
    Ok(())
}

fn is_dir_empty(p: &Path) -> bool {
    fs::read_dir(p)
        .map(|mut it| it.next().is_none())
        .unwrap_or(true)
}

fn compute_vfs_stamp(base: &Path, sealed: &Path, writable: bool) -> String {
    let mut h = Sha256::new();
    h.update(base.to_string_lossy().as_bytes());
    h.update(if writable { b":rw:" } else { b":ro:" });
    if sealed.is_dir() {
        let mut entries = Vec::new();
        collect_dir_sig(sealed, sealed, &mut entries);
        entries.sort();
        for e in entries {
            h.update(e.as_bytes());
            h.update(b"\n");
        }
    }
    hex::encode(h.finalize())
}

fn collect_dir_sig(root: &Path, cur: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(cur) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        let Ok(m) = fs::symlink_metadata(&p) else { continue };
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy();
        if m.file_type().is_dir() {
            collect_dir_sig(root, &p, out);
        } else {
            out.push(format!("{rel}:{}:{}:{}", m.len(), m.mtime(), m.mtime_nsec()));
        }
    }
}

fn clone_tree(src: &Path, dst: &Path, allow_hardlink: bool) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            clone_tree(&sp, &dp, allow_hardlink)?;
            let _ = fs::set_permissions(
                &dp,
                fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700),
            );
        } else if ft.is_symlink() {
            let target = fs::read_link(&sp)?;
            if fs::symlink_metadata(&dp).is_ok() {
                let _ = fs::remove_file(&dp);
            }
            symlink(target, &dp)?;
        } else if ft.is_file() {
            if allow_hardlink && fs::hard_link(&sp, &dp).is_ok() {
                continue;
            }
            fs::copy(&sp, &dp)?;
            let _ = fs::set_permissions(
                &dp,
                fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600),
            );
        }
    }
    Ok(())
}

/// Copies `sealed_bins` into `vfs_dir` strictly refusing to traverse any symlink component
/// inside `vfs_dir` (preventing a writable-rootfs guest from redirecting sealed CLI copies onto host).
fn overlay_sealed_bins_confined(src: &Path, dst: &Path) -> Result<()> {
    match fs::symlink_metadata(dst) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(SandboxError::new(
                ErrorCode::PathEscapeDenied,
                format!(
                    "refusing to overlay sealed CLI through guest symlink '{}'",
                    dst.display()
                ),
            ));
        }
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            fs::remove_file(dst)?;
            fs::create_dir(dst)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(dst)?,
        Err(e) => return Err(e.into()),
    }

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        let sp = entry.path();
        let dp = dst.join(&name);
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            overlay_sealed_bins_confined(&sp, &dp)?;
        } else if ft.is_file() {
            if let Ok(dm) = fs::symlink_metadata(&dp)
                && dm.file_type().is_dir()
            {
                force_remove_dir_all(&dp)?;
            }
            // Write to a sibling temp file and atomically rename over `dp` (replaces symlinks
            // without following them and never leaves a half-written binary visible to guests).
            let mut src_f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&sp)?;
            let mut tmp = tempfile::Builder::new()
                .prefix(".rsbx_bin_")
                .tempfile_in(dst)?;
            std::io::copy(&mut src_f, tmp.as_file_mut())?;
            tmp.as_file().set_permissions(fs::Permissions::from_mode(
                (meta.permissions().mode() & 0o0777) | 0o700,
            ))?;
            tmp.persist(&dp).map_err(|e| e.error)?;
        }
    }
    Ok(())
}
