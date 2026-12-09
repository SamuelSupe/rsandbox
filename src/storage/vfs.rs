use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::force_remove_dir_all;
use crate::image::import::{is_overlay_opaque_dir, try_create_overlay_whiteout, try_set_overlay_opaque_dir};
use crate::storage::{SandboxLayout, SandboxLock, atomic_write_file, swap_tempdir_atomic};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const VFS_STAMP_FILE: &str = ".rsbx_vfs_stamp";
const VFS_META_FILE: &str = ".rsbx_vfs_meta.json";
const VFS_BASE_STATS_FILE: &str = ".rsbx_vfs_base_stats.json";
const VFS_LOCK_FILE: &str = ".rsbx_vfs.lock";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VfsMeta {
    base_rootfs: PathBuf,
    writable_rootfs: bool,
    stamp: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct VfsBaseStat {
    ino: u64,
    len: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    mode: u32,
}

impl VfsBaseStat {
    fn from_meta(m: &fs::Metadata) -> Self {
        Self {
            ino: m.ino(),
            len: m.len(),
            mtime_sec: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime_sec: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            mode: m.permissions().mode() & 0o0777,
        }
    }
}

pub fn remove_vfs_rootfs(layout: &SandboxLayout) -> Result<()> {
    if layout.vfs_rootfs_dir().exists() {
        force_remove_dir_all(&layout.vfs_rootfs_dir())?;
    }
    for name in [VFS_STAMP_FILE, VFS_META_FILE, VFS_BASE_STATS_FILE] {
        let p = layout.root.join(name);
        if p.exists() { let _ = fs::remove_file(&p); }
    }
    Ok(())
}

/// Appends `vfs_rootfs` and VFS metadata file removals into a `commit_sandbox_state_atomic`
/// transaction so that crashing right after the commit marker is written NEVER leaves stale
/// pre-restore / pre-pull VFS rootfs files visible alongside the new workspace/upper.
pub(crate) fn push_vfs_removal_commits(
    layout: &SandboxLayout,
    dir_commits: &mut Vec<crate::storage::StagedDirCommit>,
    file_commits: &mut Vec<crate::storage::StagedFileCommit>,
) {
    if fs::symlink_metadata(layout.vfs_rootfs_dir()).is_ok() {
        dir_commits.push(crate::storage::StagedDirCommit { target_name: "vfs_rootfs", stage: None });
    }
    for name in [VFS_STAMP_FILE, VFS_META_FILE, VFS_BASE_STATS_FILE] {
        if fs::symlink_metadata(layout.root.join(name)).is_ok() {
            file_commits.push(crate::storage::StagedFileCommit {
                target_name: name,
                content: crate::storage::StagedFileContent::Remove,
                mode: None,
                fsync: false,
            });
        }
    }
}

pub fn prepare_vfs_rootfs(layout: &SandboxLayout, effective_base_rootfs: &Path, writable_rootfs: bool) -> Result<()> {
    let _vfs_guard = SandboxLock::exclusive_blocking(&layout.root.join(VFS_LOCK_FILE))?;
    let (vfs_dir, sealed, stamp_path) = (layout.vfs_rootfs_dir(), layout.sealed_bins_dir(), layout.root.join(VFS_STAMP_FILE));
    let meta_path = layout.root.join(VFS_META_FILE);
    let stats_path = layout.root.join(VFS_BASE_STATS_FILE);
    let stamp = compute_vfs_stamp(effective_base_rootfs, &sealed, writable_rootfs);
    let stamp_matches = fs::read_to_string(&stamp_path).ok().as_deref() == Some(stamp.as_str());
    let has_vfs = vfs_dir.is_dir() && !fs::read_dir(&vfs_dir).map_or(true, |mut it| it.next().is_none());

    if !writable_rootfs && has_vfs && stamp_matches {
        return Ok(());
    }
    if !writable_rootfs || !has_vfs {
        let prefix = if writable_rootfs { ".rsbx_vfs_rw_stage_" } else { ".rsbx_vfs_stage_" };
        let stage = tempfile::Builder::new().prefix(prefix).tempdir_in(&layout.root)?;
        let backdate = writable_rootfs.then(|| SystemTime::now().checked_sub(Duration::from_secs(2))).flatten();
        let mut base_stats = HashMap::new();
        // Writable rootfs MUST copy privately (never hardlink shared base image inodes).
        clone_tree(effective_base_rootfs, stage.path(), !writable_rootfs, backdate, writable_rootfs.then_some(&mut base_stats), "")?;
        if writable_rootfs && layout.upper_dir().is_dir() {
            apply_upper_to_vfs_dir(&layout.upper_dir(), stage.path(), &mut base_stats, "")?;
        }
        if sealed.is_dir() { overlay_sealed_bins_confined(&sealed, stage.path())?; }
        swap_tempdir_atomic(stage, &vfs_dir)?;
        atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
        let meta = VfsMeta { base_rootfs: effective_base_rootfs.to_path_buf(), writable_rootfs, stamp };
        atomic_write_file(&meta_path, &serde_json::to_vec(&meta)?, None, false)?;
        if writable_rootfs {
            atomic_write_file(&stats_path, &serde_json::to_vec(&base_stats)?, None, false)?;
        } else if stats_path.exists() {
            let _ = fs::remove_file(&stats_path);
        }
    } else {
        if sealed.is_dir() && !stamp_matches {
            overlay_sealed_bins_confined(&sealed, &vfs_dir)?;
            atomic_write_file(&stamp_path, stamp.as_bytes(), None, false)?;
        }
        if !meta_path.is_file() {
            let meta = VfsMeta { base_rootfs: effective_base_rootfs.to_path_buf(), writable_rootfs, stamp };
            atomic_write_file(&meta_path, &serde_json::to_vec(&meta)?, None, false)?;
        }
    }
    Ok(())
}

/// Extracts persistent rootfs modifications from `vfs_rootfs` into `layout.upper_dir()`
/// so snapshots, sync push/pull, and cross-driver restores preserve writable VFS edits.
pub fn sync_vfs_changes_to_upper(layout: &SandboxLayout) -> Result<bool> {
    sync_vfs_changes_to_upper_with_store(layout, None)
}

pub fn sync_vfs_changes_to_upper_with_store(
    layout: &SandboxLayout,
    store: Option<&dyn crate::storage::object_store::ObjectStore>,
) -> Result<bool> {
    let vfs_dir = layout.vfs_rootfs_dir();
    if !vfs_dir.is_dir() { return Ok(false); }
    let cfg = layout.load_config()?;
    if !cfg.writable_rootfs || cfg.encryption.is_some() { return Ok(false); }

    let _vfs_guard = SandboxLock::exclusive_blocking(&layout.root.join(VFS_LOCK_FILE))?;
    if !vfs_dir.is_dir() { return Ok(false); }

    let meta_path = layout.root.join(VFS_META_FILE);
    let mut recovered_legacy_meta = false;
    let base_rootfs = match fs::read_to_string(&meta_path).ok().and_then(|s| serde_json::from_str::<VfsMeta>(&s).ok()) {
        Some(m) if m.writable_rootfs && m.base_rootfs.is_dir() => m.base_rootfs,
        Some(m) if !m.writable_rootfs => return Ok(false),
        _ => {
            recovered_legacy_meta = true;
            if cfg.allow_cmds.is_some() && layout.cmd_base_dir().is_dir() {
                layout.cmd_base_dir()
            } else {
                resolve_legacy_vfs_base_rootfs(layout, &cfg, store)?
            }
        }
    };
    let base_stats: HashMap<String, VfsBaseStat> = fs::read_to_string(layout.root.join(VFS_BASE_STATS_FILE))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let stage = tempfile::Builder::new().prefix(".rsbx_vfs_up_stage_").tempdir_in(&layout.root)?;
    let sealed_dir = layout.sealed_bins_dir();
    let sealed_opt = sealed_dir.is_dir().then_some(sealed_dir.as_path());
    let has_changes = diff_vfs_dir_to_upper(
        &base_rootfs, &vfs_dir, sealed_opt, stage.path(), "", &base_stats, true,
    )?;

    if recovered_legacy_meta {
        let stamp = fs::read_to_string(layout.root.join(VFS_STAMP_FILE)).unwrap_or_default();
        let meta = VfsMeta { base_rootfs, writable_rootfs: true, stamp };
        let _ = atomic_write_file(&meta_path, &serde_json::to_vec(&meta)?, None, false);
    }

    let existing_upper = layout.upper_dir();
    let existing_non_empty = existing_upper.is_dir()
        && fs::read_dir(&existing_upper).ok().is_some_and(|mut it| it.next().is_some());
    if !has_changes && !existing_non_empty {
        return Ok(false);
    }
    swap_tempdir_atomic(stage, &existing_upper)?;
    Ok(true)
}

fn resolve_legacy_vfs_base_rootfs(
    layout: &SandboxLayout,
    cfg: &crate::config::SandboxConfig,
    store: Option<&dyn crate::storage::object_store::ObjectStore>,
) -> Result<PathBuf> {
    let home_dir = layout.root.parent().and_then(|p| p.parent());
    if let Some(hd) = home_dir {
        if let Some(ref digest) = cfg.image_digest
            && crate::image::validate_image_digest(digest).is_ok()
        {
            let gen_rootfs = hd.join("images").join(".versions").join(digest).join("rootfs");
            if gen_rootfs.is_dir() { return Ok(gen_rootfs); }
        }
        if crate::image::validate_identifier(&cfg.image, "image name").is_ok() {
            let direct_rootfs = hd.join("images").join(&cfg.image).join("rootfs");
            if direct_rootfs.is_dir() { return Ok(direct_rootfs); }
        }
        if let Some(st) = store {
            let ctx = crate::config::AppContext {
                home_dir: hd.to_path_buf(),
                sync_mode: crate::config::SyncMode::Off,
                object_store_cfg: None,
                master_kek: None,
            };
            if let Ok((_, rootfs)) = crate::image::ImageManager::resolve_generation(&ctx, &cfg.image, cfg.image_digest.as_deref(), Some(st))
                && rootfs.is_dir()
            {
                return Ok(rootfs);
            }
        }
    }
    Err(crate::error::SandboxError::invalid_arg(format!(
        "cannot extract writable VFS rootfs modifications for sandbox '{}': base image '{}' rootfs is unavailable",
        layout.id, cfg.image
    )))
}

fn is_runtime_mountpoint_skeleton(rel: &str, vfs_path: &Path, vfs_meta: &fs::Metadata) -> bool {
    if matches!(rel, "workspace" | "proc" | "dev" | "tmp" | "data") && vfs_meta.file_type().is_dir() {
        return fs::read_dir(vfs_path).ok().is_some_and(|mut it| it.next().is_none());
    }
    if rel == "etc/resolv.conf" && vfs_meta.file_type().is_file() && vfs_meta.len() == 0 {
        return true;
    }
    false
}

fn files_bytes_equal(a: &Path, b: &Path) -> Result<bool> {
    let (mut fa, mut fb) = (fs::File::open(a)?, fs::File::open(b)?);
    let (mut ba, mut bb) = ([0u8; 32 * 1024], [0u8; 32 * 1024]);
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb { return Ok(false); }
        if na == 0 { return Ok(true); }
        if ba[..na] != bb[..nb] { return Ok(false); }
    }
}

fn remove_path_if_exists(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => force_remove_dir_all(p),
        Ok(_) => { fs::remove_file(p)?; Ok(()) }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn remove_base_stats_prefix(base_stats: &mut HashMap<String, VfsBaseStat>, rel: &str) {
    base_stats.remove(rel);
    let prefix = format!("{rel}/");
    base_stats.retain(|k, _| !k.starts_with(&prefix));
}

fn apply_upper_to_vfs_dir(
    upper_dir: &Path,
    vfs_dir: &Path,
    base_stats: &mut HashMap<String, VfsBaseStat>,
    rel_prefix: &str,
) -> Result<()> {
    fs::create_dir_all(vfs_dir)?;
    for entry in fs::read_dir(upper_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let (sp, dp) = (entry.path(), vfs_dir.join(&fname));
        let rel = if rel_prefix.is_empty() {
            fname.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", fname.to_string_lossy())
        };
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_char_device() && meta.rdev() == 0 {
            remove_path_if_exists(&dp)?;
            remove_base_stats_prefix(base_stats, &rel);
        } else if ft.is_dir() {
            let opaque = is_overlay_opaque_dir(&sp);
            if opaque {
                remove_path_if_exists(&dp)?;
                remove_base_stats_prefix(base_stats, &rel);
                fs::create_dir(&dp)?;
            } else {
                match fs::symlink_metadata(&dp) {
                    Ok(dm) if dm.file_type().is_dir() && !dm.file_type().is_symlink() => {}
                    Ok(_) => { remove_path_if_exists(&dp)?; remove_base_stats_prefix(base_stats, &rel); fs::create_dir(&dp)?; }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&dp)?,
                    Err(e) => return Err(e.into()),
                }
            }
            apply_upper_to_vfs_dir(&sp, &dp, base_stats, &rel)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700));
        } else if ft.is_symlink() {
            remove_path_if_exists(&dp)?;
            remove_base_stats_prefix(base_stats, &rel);
            symlink(fs::read_link(&sp)?, &dp)?;
        } else if ft.is_file() {
            remove_path_if_exists(&dp)?;
            remove_base_stats_prefix(base_stats, &rel);
            fs::copy(&sp, &dp)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600));
        }
    }
    Ok(())
}

fn copy_vfs_subtree_to_upper(src_dir: &Path, dst_dir: &Path, sealed_dir: Option<&Path>, rel_prefix: &str) -> Result<()> {
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let (sp, dp) = (entry.path(), dst_dir.join(&fname));
        let rel = if rel_prefix.is_empty() {
            fname.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", fname.to_string_lossy())
        };
        let meta = fs::symlink_metadata(&sp)?;
        if is_runtime_mountpoint_skeleton(&rel, &sp, &meta) { continue; }
        let sealed_child = sealed_dir.map(|s| s.join(&fname));
        if let Some(ref sc) = sealed_child
            && meta.file_type().is_file()
            && fs::symlink_metadata(sc).is_ok_and(|sm| sm.file_type().is_file() && sm.len() == meta.len())
            && files_bytes_equal(sc, &sp)?
        {
            continue;
        }
        let ft = meta.file_type();
        if ft.is_dir() {
            copy_vfs_subtree_to_upper(&sp, &dp, sealed_child.as_deref().filter(|p| p.is_dir()), &rel)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700));
        } else if ft.is_symlink() {
            remove_path_if_exists(&dp)?;
            symlink(fs::read_link(&sp)?, &dp)?;
        } else if ft.is_file() {
            remove_path_if_exists(&dp)?;
            fs::copy(&sp, &dp)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn diff_vfs_dir_to_upper(
    base_dir: &Path,
    vfs_dir: &Path,
    sealed_dir: Option<&Path>,
    up_dir: &Path,
    rel_prefix: &str,
    base_stats: &HashMap<String, VfsBaseStat>,
    is_root: bool,
) -> Result<bool> {
    let mut changed = false;
    let mut vfs_names: HashSet<std::ffi::OsString> = HashSet::new();

    for entry in fs::read_dir(vfs_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        vfs_names.insert(fname.clone());
        let rel = if rel_prefix.is_empty() {
            fname.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", fname.to_string_lossy())
        };
        let (vp, bp, up) = (entry.path(), base_dir.join(&fname), up_dir.join(&fname));
        let vmeta = fs::symlink_metadata(&vp)?;
        let vft = vmeta.file_type();

        if is_runtime_mountpoint_skeleton(&rel, &vp, &vmeta) && fs::symlink_metadata(&bp).is_err() {
            continue;
        }

        let sealed_child = sealed_dir.map(|s| s.join(&fname));
        if let Some(ref sc) = sealed_child
            && vft.is_file()
            && fs::symlink_metadata(sc).is_ok_and(|sm| sm.file_type().is_file() && sm.len() == vmeta.len())
            && files_bytes_equal(sc, &vp)?
        {
            continue;
        }

        let bmeta_opt = match fs::symlink_metadata(&bp) {
            Ok(m) => Some(m),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        if vft.is_dir() {
            if let Some(ref bm) = bmeta_opt && bm.file_type().is_dir() && !bm.file_type().is_symlink() {
                let child_changed = diff_vfs_dir_to_upper(
                    &bp, &vp, sealed_child.as_deref().filter(|p| p.is_dir()), &up, &rel, base_stats, false,
                )?;
                let vmode = (vmeta.permissions().mode() & 0o0777) | 0o700;
                let bmode = (bm.permissions().mode() & 0o0777) | 0o700;
                if child_changed || vmode != bmode {
                    fs::create_dir_all(&up)?;
                    let _ = fs::set_permissions(&up, fs::Permissions::from_mode(vmode));
                    changed = true;
                }
            } else {
                fs::create_dir_all(up_dir)?;
                copy_vfs_subtree_to_upper(&vp, &up, sealed_child.as_deref().filter(|p| p.is_dir()), &rel)?;
                if bmeta_opt.is_some() && !try_set_overlay_opaque_dir(&up)? {
                    #[cfg(target_os = "linux")]
                    return Err(SandboxError::io_err(format!(
                        "cannot record directory replacement in VFS upper layer '{}': overlay opaque xattr unsupported (EOPNOTSUPP/EPERM)",
                        up.display()
                    )));
                }
                let _ = fs::set_permissions(&up, fs::Permissions::from_mode((vmeta.permissions().mode() & 0o0777) | 0o700));
                changed = true;
            }
        } else if vft.is_symlink() {
            let vtarget = fs::read_link(&vp)?;
            let same = bmeta_opt.as_ref().is_some_and(|bm| bm.file_type().is_symlink())
                && fs::read_link(&bp).ok().as_ref() == Some(&vtarget);
            if !same {
                fs::create_dir_all(up_dir)?;
                remove_path_if_exists(&up)?;
                symlink(vtarget, &up)?;
                changed = true;
            }
        } else if vft.is_file() {
            let unchanged = if let Some(ref bm) = bmeta_opt && bm.file_type().is_file() {
                if base_stats.get(&rel) == Some(&VfsBaseStat::from_meta(&vmeta)) {
                    true
                } else {
                    let vmode = (vmeta.permissions().mode() & 0o0777) | 0o600;
                    let bmode = (bm.permissions().mode() & 0o0777) | 0o600;
                    bm.len() == vmeta.len() && vmode == bmode && files_bytes_equal(&bp, &vp)?
                }
            } else {
                false
            };
            if !unchanged {
                fs::create_dir_all(up_dir)?;
                remove_path_if_exists(&up)?;
                fs::copy(&vp, &up)?;
                let _ = fs::set_permissions(&up, fs::Permissions::from_mode((vmeta.permissions().mode() & 0o0777) | 0o600));
                changed = true;
            }
        }
    }

    if base_dir.is_dir() {
        let mut deleted_names = Vec::new();
        for entry in fs::read_dir(base_dir)? {
            let entry = entry?;
            let fname = entry.file_name();
            if !vfs_names.contains(&fname) {
                deleted_names.push(fname);
            }
        }
        if !deleted_names.is_empty() {
            fs::create_dir_all(up_dir)?;
            let mut need_opaque_fallback = false;
            for fname in &deleted_names {
                let wh_path = up_dir.join(fname);
                remove_path_if_exists(&wh_path)?;
                if !try_create_overlay_whiteout(&wh_path)? {
                    need_opaque_fallback = true;
                    break;
                }
            }
            if need_opaque_fallback {
                if is_root {
                    return Err(SandboxError::io_err(
                        "cannot record root-level deletion in VFS upper layer: mknod whiteout unsupported (EPERM/EOPNOTSUPP)",
                    ));
                }
                // Rootless `mknod` whiteout is disallowed; mark this directory opaque and materialize
                // its surviving entries so deleted base entries stay hidden on both VFS and OverlayFS.
                for fname in &deleted_names { let _ = remove_path_if_exists(&up_dir.join(fname)); }
                copy_vfs_subtree_to_upper(vfs_dir, up_dir, sealed_dir, rel_prefix)?;
                if !try_set_overlay_opaque_dir(up_dir)? {
                    return Err(SandboxError::io_err(format!(
                        "cannot record deletion in VFS upper directory '{}': neither whiteout mknod nor overlay opaque xattr is supported on this filesystem",
                        up_dir.display()
                    )));
                }
            }
            changed = true;
        }
    }
    Ok(changed)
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

fn clone_tree(
    src: &Path,
    dst: &Path,
    allow_hardlink: bool,
    backdate: Option<SystemTime>,
    mut base_stats: Option<&mut HashMap<String, VfsBaseStat>>,
    rel_prefix: &str,
) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let fname = entry.file_name();
        let (sp, dp) = (entry.path(), dst.join(&fname));
        let rel = if rel_prefix.is_empty() {
            fname.to_string_lossy().into_owned()
        } else {
            format!("{rel_prefix}/{}", fname.to_string_lossy())
        };
        let meta = fs::symlink_metadata(&sp)?;
        let ft = meta.file_type();
        if ft.is_dir() {
            clone_tree(&sp, &dp, allow_hardlink, backdate, base_stats.as_deref_mut(), &rel)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o700));
        } else if ft.is_symlink() {
            if fs::symlink_metadata(&dp).is_ok() { let _ = fs::remove_file(&dp); }
            symlink(fs::read_link(&sp)?, &dp)?;
        } else if ft.is_file() && !(allow_hardlink && fs::hard_link(&sp, &dp).is_ok()) {
            fs::copy(&sp, &dp)?;
            let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600));
            if let Some(bt) = backdate
                && let Ok(wf) = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&dp)
            {
                let _ = wf.set_modified(bt);
                if let (Some(stats), Ok(m2)) = (base_stats.as_deref_mut(), wf.metadata()) {
                    stats.insert(rel, VfsBaseStat::from_meta(&m2));
                }
            } else if let (Some(stats), Ok(m2)) = (base_stats.as_deref_mut(), fs::symlink_metadata(&dp)) {
                stats.insert(rel, VfsBaseStat::from_meta(&m2));
            }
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
