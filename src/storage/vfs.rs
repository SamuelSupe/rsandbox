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
const VFS_ROOT_WHITEOUTS_FILE: &str = ".rsbx_root_whiteouts.json";

struct VfsModeRestore(Vec<(PathBuf, u32)>);

impl VfsModeRestore {
    fn new() -> Self { Self(Vec::new()) }
    fn temp_chmod_dir(&mut self, dir: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(dir) else { return false };
        if meta.file_type().is_symlink() || !meta.is_dir() { return false; }
        let orig = meta.permissions().mode() & 0o7777;
        if (orig & 0o700) == 0o700 { return false; }
        if fs::set_permissions(dir, fs::Permissions::from_mode(orig | 0o700)).is_ok() {
            self.0.push((dir.to_path_buf(), orig));
            true
        } else {
            false
        }
    }
    fn temp_chmod_file(&mut self, file: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(file) else { return false };
        if meta.file_type().is_symlink() || !meta.is_file() { return false; }
        let orig = meta.permissions().mode() & 0o7777;
        if (orig & 0o400) == 0o400 { return false; }
        if fs::set_permissions(file, fs::Permissions::from_mode(orig | 0o400)).is_ok() {
            self.0.push((file.to_path_buf(), orig));
            true
        } else {
            false
        }
    }
}

impl Drop for VfsModeRestore {
    fn drop(&mut self) {
        for (p, orig) in self.0.drain(..).rev() {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(orig));
        }
    }
}

fn read_dir_collect_eacces(dir: &Path, restore: &mut VfsModeRestore) -> std::io::Result<Vec<fs::DirEntry>> {
    // Proactively ensure both read and search bits (`0o500`) before traversing:
    // `read_dir` succeeds on `0400`/`0444`/`0644` dirs, but subsequent `symlink_metadata(child)` fails with EACCES.
    if let Ok(sm) = fs::symlink_metadata(dir) && !sm.file_type().is_symlink() && sm.is_dir() && (sm.permissions().mode() & 0o500) != 0o500 {
        let _ = restore.temp_chmod_dir(dir);
    }
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && restore.temp_chmod_dir(dir) => fs::read_dir(dir)?,
        Err(e) => return Err(e),
    };
    rd.collect::<std::io::Result<Vec<_>>>()
}

fn copy_file_handling_eacces(src: &Path, dst: &Path, restore: &mut VfsModeRestore) -> std::io::Result<u64> {
    match fs::copy(src, dst) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && restore.temp_chmod_file(src) => fs::copy(src, dst),
        Err(e) => Err(e),
    }
}

fn files_bytes_equal_eacces(a: &Path, b: &Path, restore: &mut VfsModeRestore) -> Result<bool> {
    let open_ro = |p: &Path, r: &mut VfsModeRestore| -> std::io::Result<fs::File> {
        match fs::File::open(p) {
            Ok(f) => Ok(f),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && r.temp_chmod_file(p) => fs::File::open(p),
            Err(e) => Err(e),
        }
    };
    let mut fa = open_ro(a, restore)?;
    let mut fb = open_ro(b, restore)?;
    let (mut ba, mut bb) = ([0u8; 32 * 1024], [0u8; 32 * 1024]);
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb { return Ok(false); }
        if na == 0 { return Ok(true); }
        if ba[..na] != bb[..nb] { return Ok(false); }
    }
}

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
    let existing_meta = fs::read_to_string(&meta_path).ok().and_then(|s| serde_json::from_str::<VfsMeta>(&s).ok());
    let meta_mismatch = existing_meta.as_ref().is_some_and(|m| {
        m.base_rootfs != effective_base_rootfs || m.writable_rootfs != writable_rootfs
    });
    let has_vfs = vfs_dir.is_dir() && !fs::read_dir(&vfs_dir).map_or(true, |mut it| it.next().is_none());
    let missing_base_stats = writable_rootfs && !stats_path.is_file();

    if !writable_rootfs && has_vfs && stamp_matches && !meta_mismatch {
        return Ok(());
    }
    if !writable_rootfs || !has_vfs || meta_mismatch || missing_base_stats {
        // ST-13: If a legacy/forked writable `vfs_rootfs` already exists without `.rsbx_vfs_base_stats.json`,
        // extract any live edits into `upper/` before rebuilding cleanly with fresh base stats.
        if writable_rootfs && has_vfs && !meta_mismatch && missing_base_stats {
            let sealed_opt = sealed.is_dir().then_some(sealed.as_path());
            let up_stage = tempfile::Builder::new().prefix(".rsbx_vfs_up_heal_").tempdir_in(&layout.root)?;
            if diff_vfs_dir_to_upper(
                effective_base_rootfs, &vfs_dir, sealed_opt, up_stage.path(), "", &HashMap::new(), true,
            )? {
                swap_tempdir_atomic(up_stage, &layout.upper_dir())?;
            }
        }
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
    let mut restore = VfsModeRestore::new();
    let mut stack: Vec<(PathBuf, PathBuf, String, usize)> = vec![(upper_dir.to_path_buf(), vfs_dir.to_path_buf(), rel_prefix.to_string(), 0)];
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    while let Some((cur_up, cur_vfs, cur_prefix, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "VFS upper directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        fs::create_dir_all(&cur_vfs)?;
        if cur_prefix.is_empty() {
            let root_wh = cur_up.join(VFS_ROOT_WHITEOUTS_FILE);
            if root_wh.is_file() {
                let raw = fs::read_to_string(&root_wh)?;
                let deleted: Vec<String> = serde_json::from_str(&raw)?;
                for name in deleted {
                    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
                        continue;
                    }
                    remove_path_if_exists(&cur_vfs.join(&name))?;
                    remove_base_stats_prefix(base_stats, &name);
                }
            }
        }
        let entries = read_dir_collect_eacces(&cur_up, &mut restore)?;
        for entry in entries {
            let fname = entry.file_name();
            if cur_prefix.is_empty() && fname == VFS_ROOT_WHITEOUTS_FILE {
                continue;
            }
            let (sp, dp) = (entry.path(), cur_vfs.join(&fname));
            let rel = if cur_prefix.is_empty() {
                fname.to_string_lossy().into_owned()
            } else {
                format!("{cur_prefix}/{}", fname.to_string_lossy())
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
                dir_modes.push((dp.clone(), (meta.permissions().mode() & 0o0777) | 0o700));
                stack.push((sp, dp, rel, depth + 1));
            } else if ft.is_symlink() {
                remove_path_if_exists(&dp)?;
                remove_base_stats_prefix(base_stats, &rel);
                symlink(fs::read_link(&sp)?, &dp)?;
            } else if ft.is_file() {
                remove_path_if_exists(&dp)?;
                remove_base_stats_prefix(base_stats, &rel);
                copy_file_handling_eacces(&sp, &dp, &mut restore)?;
                let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600));
            }
        }
    }
    for (dp, mode) in dir_modes.into_iter().rev() {
        let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(mode));
    }
    Ok(())
}

fn copy_vfs_subtree_to_upper(src_dir: &Path, dst_dir: &Path, sealed_dir: Option<&Path>, rel_prefix: &str) -> Result<()> {
    let mut restore = VfsModeRestore::new();
    let mut stack: Vec<(PathBuf, PathBuf, Option<PathBuf>, String, usize)> = vec![(
        src_dir.to_path_buf(),
        dst_dir.to_path_buf(),
        sealed_dir.map(Path::to_path_buf),
        rel_prefix.to_string(),
        0,
    )];
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    while let Some((cur_src, cur_dst, cur_sealed, cur_prefix, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "VFS directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        fs::create_dir_all(&cur_dst)?;
        let entries = read_dir_collect_eacces(&cur_src, &mut restore)?;
        for entry in entries {
            let fname = entry.file_name();
            let (sp, dp) = (entry.path(), cur_dst.join(&fname));
            let rel = if cur_prefix.is_empty() {
                fname.to_string_lossy().into_owned()
            } else {
                format!("{cur_prefix}/{}", fname.to_string_lossy())
            };
            let meta = fs::symlink_metadata(&sp)?;
            if is_runtime_mountpoint_skeleton(&rel, &sp, &meta) { continue; }
            let sealed_child = cur_sealed.as_ref().map(|s| s.join(&fname));
            if let Some(ref sc) = sealed_child
                && meta.file_type().is_file()
                && fs::symlink_metadata(sc).is_ok_and(|sm| sm.file_type().is_file() && sm.len() == meta.len())
                && files_bytes_equal_eacces(sc, &sp, &mut restore)?
            {
                continue;
            }
            let ft = meta.file_type();
            if ft.is_dir() {
                dir_modes.push((dp.clone(), (meta.permissions().mode() & 0o0777) | 0o700));
                stack.push((sp, dp, sealed_child.filter(|p| p.is_dir()), rel, depth + 1));
            } else if ft.is_symlink() {
                remove_path_if_exists(&dp)?;
                symlink(fs::read_link(&sp)?, &dp)?;
            } else if ft.is_file() {
                remove_path_if_exists(&dp)?;
                copy_file_handling_eacces(&sp, &dp, &mut restore)?;
                let _ = fs::set_permissions(&dp, fs::Permissions::from_mode((meta.permissions().mode() & 0o0777) | 0o600));
            }
        }
    }
    for (dp, mode) in dir_modes.into_iter().rev() {
        let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(mode));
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
    struct DiffFrame {
        base_dir: PathBuf,
        vfs_dir: PathBuf,
        sealed_dir: Option<PathBuf>,
        up_dir: PathBuf,
        rel_prefix: String,
        is_root: bool,
        depth: usize,
        entries: Vec<fs::DirEntry>,
        idx: usize,
        vfs_names: HashSet<std::ffi::OsString>,
        changed: bool,
        /// When returning to parent frame, if this child dir changed or mode differed, finalize `up_dir`.
        parent_mode_check: Option<(u32, u32)>,
    }

    let mut restore = VfsModeRestore::new();
    let root_entries = read_dir_collect_eacces(vfs_dir, &mut restore)?;
    let mut stack = vec![DiffFrame {
        base_dir: base_dir.to_path_buf(),
        vfs_dir: vfs_dir.to_path_buf(),
        sealed_dir: sealed_dir.map(Path::to_path_buf),
        up_dir: up_dir.to_path_buf(),
        rel_prefix: rel_prefix.to_string(),
        is_root,
        depth: 0,
        entries: root_entries,
        idx: 0,
        vfs_names: HashSet::new(),
        changed: false,
        parent_mode_check: None,
    }];

    let mut last_result = false;
    'frames: while let Some(mut frame) = stack.pop() {
        if frame.depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "VFS directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        while frame.idx < frame.entries.len() {
            let entry = &frame.entries[frame.idx];
            frame.idx += 1;
            let fname = entry.file_name();
            if frame.is_root && fname == VFS_ROOT_WHITEOUTS_FILE {
                continue;
            }
            frame.vfs_names.insert(fname.clone());
            let rel = if frame.rel_prefix.is_empty() {
                fname.to_string_lossy().into_owned()
            } else {
                format!("{}/{}", frame.rel_prefix, fname.to_string_lossy())
            };
            let (vp, bp, up) = (entry.path(), frame.base_dir.join(&fname), frame.up_dir.join(&fname));
            let vmeta = fs::symlink_metadata(&vp)?;
            let vft = vmeta.file_type();

            if is_runtime_mountpoint_skeleton(&rel, &vp, &vmeta) && fs::symlink_metadata(&bp).is_err() {
                continue;
            }

            let sealed_child = frame.sealed_dir.as_ref().map(|s| s.join(&fname));
            if let Some(ref sc) = sealed_child
                && vft.is_file()
                && fs::symlink_metadata(sc).is_ok_and(|sm| sm.file_type().is_file() && sm.len() == vmeta.len())
                && files_bytes_equal_eacces(sc, &vp, &mut restore)?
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
                    let child_entries = read_dir_collect_eacces(&vp, &mut restore)?;
                    let vmode = (vmeta.permissions().mode() & 0o0777) | 0o700;
                    let bmode = (bm.permissions().mode() & 0o0777) | 0o700;
                    let next_depth = frame.depth + 1;
                    stack.push(frame);
                    stack.push(DiffFrame {
                        base_dir: bp,
                        vfs_dir: vp,
                        sealed_dir: sealed_child.filter(|p| p.is_dir()),
                        up_dir: up,
                        rel_prefix: rel,
                        is_root: false,
                        depth: next_depth,
                        entries: child_entries,
                        idx: 0,
                        vfs_names: HashSet::new(),
                        changed: false,
                        parent_mode_check: Some((vmode, bmode)),
                    });
                    continue 'frames;
                } else {
                    fs::create_dir_all(&frame.up_dir)?;
                    copy_vfs_subtree_to_upper(&vp, &up, sealed_child.as_deref().filter(|p| p.is_dir()), &rel)?;
                    if bmeta_opt.is_some() && !try_set_overlay_opaque_dir(&up)? {
                        #[cfg(target_os = "linux")]
                        return Err(SandboxError::io_err(format!(
                            "cannot record directory replacement in VFS upper layer '{}': overlay opaque xattr unsupported (EOPNOTSUPP/EPERM)",
                            up.display()
                        )));
                    }
                    let _ = fs::set_permissions(&up, fs::Permissions::from_mode((vmeta.permissions().mode() & 0o0777) | 0o700));
                    frame.changed = true;
                }
            } else if vft.is_symlink() {
                let vtarget = fs::read_link(&vp)?;
                let same = bmeta_opt.as_ref().is_some_and(|bm| bm.file_type().is_symlink())
                    && fs::read_link(&bp).ok().as_ref() == Some(&vtarget);
                if !same {
                    fs::create_dir_all(&frame.up_dir)?;
                    remove_path_if_exists(&up)?;
                    symlink(vtarget, &up)?;
                    frame.changed = true;
                }
            } else if vft.is_file() {
                let unchanged = if let Some(ref bm) = bmeta_opt && bm.file_type().is_file() {
                    if base_stats.get(&rel) == Some(&VfsBaseStat::from_meta(&vmeta)) {
                        true
                    } else {
                        let vmode = (vmeta.permissions().mode() & 0o0777) | 0o600;
                        let bmode = (bm.permissions().mode() & 0o0777) | 0o600;
                        bm.len() == vmeta.len() && vmode == bmode && files_bytes_equal_eacces(&bp, &vp, &mut restore)?
                    }
                } else {
                    false
                };
                if !unchanged {
                    fs::create_dir_all(&frame.up_dir)?;
                    remove_path_if_exists(&up)?;
                    copy_file_handling_eacces(&vp, &up, &mut restore)?;
                    let _ = fs::set_permissions(&up, fs::Permissions::from_mode((vmeta.permissions().mode() & 0o0777) | 0o600));
                    frame.changed = true;
                }
            }
        }

        if frame.base_dir.is_dir() {
            let mut deleted_names = Vec::new();
            for entry in read_dir_collect_eacces(&frame.base_dir, &mut restore)? {
                let fname = entry.file_name();
                if !frame.vfs_names.contains(&fname) {
                    deleted_names.push(fname);
                }
            }
            if !deleted_names.is_empty() {
                fs::create_dir_all(&frame.up_dir)?;
                let mut need_opaque_fallback = false;
                for fname in &deleted_names {
                    let wh_path = frame.up_dir.join(fname);
                    remove_path_if_exists(&wh_path)?;
                    if !try_create_overlay_whiteout(&wh_path)? {
                        need_opaque_fallback = true;
                        break;
                    }
                }
                if need_opaque_fallback {
                    for fname in &deleted_names { let _ = remove_path_if_exists(&frame.up_dir.join(fname)); }
                    if frame.is_root {
                        // Rootless `mknod` whiteout is disallowed at `/` and root cannot be marked
                        // opaque; record deleted root entry names in a sidecar manifest applied by
                        // `apply_upper_to_vfs_dir` so root-level deletions persist cleanly without
                        // wedging snapshots or sync push.
                        let mut root_deleted: Vec<String> = deleted_names
                            .iter()
                            .filter_map(|n| n.to_str().map(str::to_string))
                            .collect();
                        root_deleted.sort();
                        atomic_write_file(
                            &frame.up_dir.join(VFS_ROOT_WHITEOUTS_FILE),
                            &serde_json::to_vec(&root_deleted)?,
                            None,
                            false,
                        )?;
                    } else {
                        // Rootless `mknod` whiteout is disallowed; mark this directory opaque and materialize
                        // its surviving entries so deleted base entries stay hidden on both VFS and OverlayFS.
                        copy_vfs_subtree_to_upper(&frame.vfs_dir, &frame.up_dir, frame.sealed_dir.as_deref(), &frame.rel_prefix)?;
                        if !try_set_overlay_opaque_dir(&frame.up_dir)? {
                            return Err(SandboxError::io_err(format!(
                                "cannot record deletion in VFS upper directory '{}': neither whiteout mknod nor overlay opaque xattr is supported on this filesystem",
                                frame.up_dir.display()
                            )));
                        }
                    }
                }
                frame.changed = true;
            }
        }

        let child_changed = frame.changed;
        if let Some((vmode, bmode)) = frame.parent_mode_check {
            if child_changed || vmode != bmode {
                fs::create_dir_all(&frame.up_dir)?;
                let _ = fs::set_permissions(&frame.up_dir, fs::Permissions::from_mode(vmode));
                if let Some(parent) = stack.last_mut() {
                    parent.changed = true;
                }
            }
        } else {
            last_result = child_changed;
        }
    }
    Ok(last_result)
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
    let mut restore = VfsModeRestore::new();
    let mut stack: Vec<(PathBuf, PathBuf, String, usize)> = vec![(src.to_path_buf(), dst.to_path_buf(), rel_prefix.to_string(), 0)];
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    while let Some((cur_src, cur_dst, cur_prefix, depth)) = stack.pop() {
        if depth > crate::storage::MAX_WORKSPACE_DEPTH {
            return Err(SandboxError::invalid_arg(format!(
                "VFS rootfs directory nesting exceeds maximum supported depth ({})",
                crate::storage::MAX_WORKSPACE_DEPTH
            )));
        }
        fs::create_dir_all(&cur_dst)?;
        let entries = read_dir_collect_eacces(&cur_src, &mut restore)?;
        for entry in entries {
            let fname = entry.file_name();
            let (sp, dp) = (entry.path(), cur_dst.join(&fname));
            let rel = if cur_prefix.is_empty() {
                fname.to_string_lossy().into_owned()
            } else {
                format!("{cur_prefix}/{}", fname.to_string_lossy())
            };
            let meta = fs::symlink_metadata(&sp)?;
            let ft = meta.file_type();
            if ft.is_dir() {
                dir_modes.push((dp.clone(), (meta.permissions().mode() & 0o0777) | 0o700));
                stack.push((sp, dp, rel, depth + 1));
            } else if ft.is_symlink() {
                if fs::symlink_metadata(&dp).is_ok() { let _ = fs::remove_file(&dp); }
                symlink(fs::read_link(&sp)?, &dp)?;
            } else if ft.is_file() && !(allow_hardlink && fs::hard_link(&sp, &dp).is_ok()) {
                copy_file_handling_eacces(&sp, &dp, &mut restore)?;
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
    }
    for (dp, mode) in dir_modes.into_iter().rev() {
        let _ = fs::set_permissions(&dp, fs::Permissions::from_mode(mode));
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
