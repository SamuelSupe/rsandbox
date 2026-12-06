use crate::crypto::{DecryptReader, Dek, EncryptWriter, upper_domain_aad};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::import::{copy_dir_rootless, copy_dir_rootless_with_whiteouts};
use crate::image::validate_identifier;
use crate::storage::encrypted_ws::{recover_flush, reencrypt_workspace_for_fork};
use crate::storage::object_store::ObjectStore;
use crate::storage::object_store::sync::SyncEngine;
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

/// Attempts a zero-copy Linux `FICLONE` reflink (`ioctl(dst, 0x4004_9409, src)`) before
/// falling back seamlessly to standard streaming copy. Preserves mode permissions and refuses
/// symlinks / FIFOs via `open_regular_file_nofollow`.
pub fn copy_file_cow_or_stream(src: &Path, dst: &Path) -> Result<()> {
    let mut src_f = crate::storage::fs_ops::open_regular_file_nofollow(src, &src.display().to_string())?;
    copy_opened_file_cow_or_stream(&mut src_f, dst)
}

fn copy_opened_file_cow_or_stream(src_f: &mut File, dst: &Path) -> Result<()> {
    let meta = src_f.metadata()?;
    let mode = meta.permissions().mode() & 0o0777;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_fork_")
        .tempfile_in(dst.parent().unwrap_or_else(|| Path::new(".")))?;

    #[allow(unused_mut)]
    let mut cloned = false;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // Linux FS ioctl FICLONE = _IOW(0x94, 9, int) = 0x4004_9409
        const FICLONE: libc::c_ulong = 0x4004_9409;
        let rc = unsafe { libc::ioctl(tmp.as_file().as_raw_fd(), FICLONE as _, src_f.as_raw_fd()) };
        if rc == 0 {
            cloned = true;
        }
    }

    if !cloned {
        std::io::copy(src_f, tmp.as_file_mut())?;
    }
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode | 0o600))?;
    tmp.persist(dst).map_err(|e| SandboxError::io(dst.display(), e.error))?;
    Ok(())
}

const MAX_FORK_WALK_DEPTH: usize = 256;

/// Confined iterative CoW-reflink directory copy for plain workspaces.
/// Uses kernel-confined directory/file opens on Linux (`openat2(RESOLVE_BENEATH)`), bounds
/// nesting depth against stack/FD exhaustion, and skips escaping guest symlinks consistently
/// with encrypted flush and object-store sync.
pub fn copy_workspace_cow(src_root: &Path, dst_root: &Path) -> Result<()> {
    fs::create_dir_all(dst_root)?;
    let mut stack: Vec<(PathBuf, usize)> = vec![(PathBuf::new(), 0)];
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    while let Some((rel, depth)) = stack.pop() {
        if depth > MAX_FORK_WALK_DEPTH {
            continue;
        }
        let cur_dst = if rel.as_os_str().is_empty() {
            dst_root.to_path_buf()
        } else {
            dst_root.join(&rel)
        };
        fs::create_dir_all(&cur_dst)?;

        #[cfg(target_os = "linux")]
        let (_dir_fd, cur_src) = crate::storage::fs_ops::open_confined_dir(src_root, &rel)?;
        #[cfg(not(target_os = "linux"))]
        let cur_src = if rel.as_os_str().is_empty() {
            src_root.to_path_buf()
        } else {
            src_root.join(&rel)
        };

        let mut children: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&cur_src)? {
            let entry = entry?;
            let fname = entry.file_name();
            if fname.to_string_lossy().starts_with(".rsbx_") {
                continue;
            }
            children.push((fname, entry.path()));
        }

        for (fname, sp) in children {
            let child_rel = rel.join(&fname);
            let dp = cur_dst.join(&fname);
            let meta = match fs::symlink_metadata(&sp) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                let mode = meta.permissions().mode() & 0o0777;
                dir_modes.push((dp, mode));
                stack.push((child_rel, depth + 1));
            } else if ft.is_symlink() {
                let Ok(target) = fs::read_link(&sp) else { continue };
                if let Some(target_str) = target.to_str()
                    && let Ok(rel_str) = rel_to_str(&child_rel)
                    && validate_safe_symlink_target(&rel_str, target_str).is_ok()
                {
                    symlink(target, &dp)?;
                }
            } else if ft.is_file() {
                let mut src_f =
                    crate::storage::fs_ops::open_confined_regular_file(src_root, &child_rel)?;
                copy_opened_file_cow_or_stream(&mut src_f, &dp)?;
            }
        }
    }

    // Apply directory modes bottom-up so read-only directories don't block populating children.
    for (dp, mode) in dir_modes.into_iter().rev() {
        let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(mode | 0o700));
    }
    Ok(())
}

/// Stream-reencrypts `src_upper_enc` from `(parent_id, parent_dek)` directly to
/// `dst_upper_enc` under `(child_id, child_dek)` without writing plaintext to disk.
pub fn reencrypt_upper_enc_for_fork(
    parent_id: &str,
    parent_dek: &Dek,
    src_upper_enc: &Path,
    child_id: &str,
    child_dek: &Dek,
    dst_upper_enc: &Path,
) -> Result<()> {
    let parent = dst_upper_enc.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_fork_up_")
        .tempfile_in(parent)?;
    let mut dec = DecryptReader::new(
        parent_dek,
        &upper_domain_aad(parent_id),
        File::open(src_upper_enc)?,
    )?;
    {
        let mut enc = EncryptWriter::new(
            child_dek,
            &upper_domain_aad(child_id),
            tmp.as_file_mut(),
        )?;
        std::io::copy(&mut dec, &mut enc)?;
        enc.finish()?;
        tmp.as_file_mut().flush()?;
    }
    tmp.as_file().sync_data()?;
    tmp.persist(dst_upper_enc)
        .map_err(|e| SandboxError::io(dst_upper_enc.display(), e.error))?;
    Ok(())
}

/// Resolved source paths for a fork (either live sandbox directories or a point-in-time snapshot).
pub struct ForkSourcePaths {
    pub workspace_dir: PathBuf,
    pub encrypted_index_path: PathBuf,
    pub upper_dir: PathBuf,
    pub upper_enc_path: PathBuf,
    pub snapshot_keychain_b64: Option<String>,
}

/// Resolves source directories for forking either live storage or a named snapshot (pulling
/// the snapshot from `store` if missing locally, without mutating parent live state).
pub fn resolve_fork_source(
    parent_layout: &SandboxLayout,
    from_snapshot: Option<&str>,
    store: Option<&dyn ObjectStore>,
    parent_dek: Option<&Dek>,
) -> Result<ForkSourcePaths> {
    if let Some(snap_name) = from_snapshot {
        validate_identifier(snap_name, "snapshot name")?;
        let snap_dir = parent_layout.snapshots_dir().join(snap_name);
        if !snap_dir.join("meta.json").is_file()
            && let Some(st) = store
        {
            SyncEngine::pull_snapshot_to_local(parent_layout, snap_name, st, parent_dek)?;
        }
        if !snap_dir.join("meta.json").is_file() {
            return Err(SandboxError::new(
                ErrorCode::SnapshotNotFound,
                format!(
                    "snapshot '{snap_name}' not found for sandbox '{}'",
                    parent_layout.id
                ),
            ));
        }
        let snapshot_keychain_b64 = match fs::read_to_string(snap_dir.join("keychain.db.b64")) {
            Ok(data) => Some(data),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        Ok(ForkSourcePaths {
            workspace_dir: snap_dir.join("workspace"),
            encrypted_index_path: snap_dir.join(".encrypted_index.json"),
            upper_dir: snap_dir.join("upper"),
            upper_enc_path: snap_dir.join("upper.enc"),
            snapshot_keychain_b64,
        })
    } else {
        if parent_dek.is_some() {
            recover_flush(parent_layout)?;
        }
        Ok(ForkSourcePaths {
            workspace_dir: parent_layout.workspace_dir(),
            encrypted_index_path: parent_layout.encrypted_index_path(),
            upper_dir: parent_layout.upper_dir(),
            upper_enc_path: parent_layout.upper_enc_path(),
            snapshot_keychain_b64: None,
        })
    }
}

/// Populates `child_layout`'s workspace, upper layer, `cmd_base`, and `sealed_bins` from
/// `parent_layout` (or snapshot), choosing CoW reflink for plaintext sandboxes and full
/// stream re-encryption under `(child_dek, child_layout.id)` for encrypted sandboxes.
#[allow(clippy::too_many_arguments)]
pub fn populate_fork_storage(
    parent_layout: &SandboxLayout,
    source: &ForkSourcePaths,
    writable_rootfs: bool,
    parent_dek: Option<&Dek>,
    child_layout: &SandboxLayout,
    child_dek: Option<&Dek>,
) -> Result<()> {
    match (parent_dek, child_dek) {
        (Some(p_dek), Some(c_dek)) => {
            reencrypt_workspace_for_fork(
                &parent_layout.id,
                &source.workspace_dir,
                &source.encrypted_index_path,
                p_dek,
                child_layout,
                c_dek,
            )?;
            if writable_rootfs && source.upper_enc_path.is_file() {
                reencrypt_upper_enc_for_fork(
                    &parent_layout.id,
                    p_dek,
                    &source.upper_enc_path,
                    &child_layout.id,
                    c_dek,
                    &child_layout.upper_enc_path(),
                )?;
            }
        }
        (None, None) => {
            if source.workspace_dir.is_dir() {
                copy_workspace_cow(&source.workspace_dir, &child_layout.workspace_dir())?;
            }
            if writable_rootfs {
                if source.upper_dir.is_dir() {
                    copy_dir_rootless_with_whiteouts(&source.upper_dir, &child_layout.upper_dir())?;
                }
                if parent_layout.vfs_rootfs_dir().is_dir() {
                    copy_dir_rootless_with_whiteouts(
                        &parent_layout.vfs_rootfs_dir(),
                        &child_layout.vfs_rootfs_dir(),
                    )?;
                }
            }
        }
        _ => {
            return Err(SandboxError::invalid_arg(
                "fork encryption mode mismatch between parent and child sandbox",
            ));
        }
    }

    // Copy filtered command base and sealed per-CLI binaries if present on parent.
    if parent_layout.cmd_base_dir().is_dir() {
        copy_dir_rootless(&parent_layout.cmd_base_dir(), &child_layout.cmd_base_dir())?;
    }
    if parent_layout.sealed_bins_dir().is_dir() {
        copy_dir_rootless(
            &parent_layout.sealed_bins_dir(),
            &child_layout.sealed_bins_dir(),
        )?;
    }
    Ok(())
}
