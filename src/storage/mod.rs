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
    Ok(())
}

pub fn atomic_write_file(path: &Path, bytes: &[u8], mode: Option<u32>, fsync: bool) -> Result<()> {
    write_tmp_atomic(path, mode, fsync, |f| f.write_all(bytes))
}

pub fn copy_file_atomic(src: &Path, dst: &Path, mode: Option<u32>, fsync: bool) -> Result<()> {
    let mut src_f = File::open(src)?;
    write_tmp_atomic(dst, mode, fsync, |f| std::io::copy(&mut src_f, f).map(|_| ()))
}

pub fn swap_dir_atomic(stage_dir: &Path, dst_dir: &Path) -> Result<()> {
    let parent = dst_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let backup_path = tempfile::Builder::new().prefix(".rsbx_swap_bak_").tempdir_in(parent)?.keep();
    let _ = fs::remove_dir(&backup_path);
    let had_old = fs::symlink_metadata(dst_dir).is_ok();
    if had_old { fs::rename(dst_dir, &backup_path)?; }
    if let Err(e) = fs::rename(stage_dir, dst_dir) {
        if had_old { let _ = fs::rename(&backup_path, dst_dir); }
        return Err(e.into());
    }
    if had_old { let _ = force_remove_dir_all(&backup_path); }
    Ok(())
}

pub(crate) fn swap_tempdir_atomic(stage: tempfile::TempDir, dst_dir: &Path) -> Result<()> {
    let kept = stage.keep();
    if let Err(e) = swap_dir_atomic(&kept, dst_dir) { let _ = force_remove_dir_all(&kept); return Err(e); }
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
    pub fn vol_tmpfs_dir(&self, idx: usize) -> PathBuf { self.root.join(format!(".vol_mnt_{idx}")) }
    pub fn invalidate_usage_cache(&self) { let _ = fs::remove_file(self.usage_cache_path()); }

    layout_paths! {
        config_path => "config.json", sync_state_path => ".sync_state.json", sync_meta_path => ".sync_meta.json",
        encrypted_index_path => ".encrypted_index.json", usage_cache_path => ".usage_cache.json", net_events_path => "net_events.jsonl",
        plain_tmpfs_dir => ".plain_mnt", upper_tmpfs_dir => ".upper_mnt", upper_enc_path => "upper.enc",
        workspace_dir => "workspace", upper_dir => "upper", work_dir => "work", merged_dir => "merged",
        cmd_base_dir => "cmd_base", sealed_bins_dir => "sealed_bins", vfs_rootfs_dir => "vfs_rootfs", snapshots_dir => "snapshots",
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [
            &self.root, &self.workspace_dir(), &self.upper_dir(), &self.work_dir(),
            &self.merged_dir(), &self.sealed_bins_dir(), &self.snapshots_dir(), &self.plain_tmpfs_dir(),
        ] { fs::create_dir_all(d)?; }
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
        if current.saturating_add(additional_bytes) > quota_bytes {
            return Err(SandboxError::quota(format!(
                "storage quota exceeded for sandbox '{}': current={} bytes, write={} bytes, quota={} bytes",
                self.id, current, additional_bytes, quota_bytes
            )));
        }
        Ok(())
    }

    fn usage_mtimes(&self) -> [i64; 6] {
        let mt = |p: PathBuf| fs::symlink_metadata(p).map(|m| (m.mtime(), m.mtime_nsec())).unwrap_or((0, 0));
        let ((a, b), (c, d), (e, f)) = (mt(self.workspace_dir()), mt(self.upper_dir()), mt(self.config_path()));
        [a, b, c, d, e, f]
    }

    fn load_valid_usage_cache(&self) -> Option<u64> {
        let raw = fs::read_to_string(self.usage_cache_path()).ok()?;
        let mut it = raw.split_ascii_whitespace();
        let bytes: u64 = it.next()?.parse().ok()?;
        let mut mtimes = [0i64; 6];
        for slot in &mut mtimes { *slot = it.next()?.parse().ok()?; }
        (mtimes == self.usage_mtimes()).then_some(bytes)
    }

    fn store_usage_cache(&self, bytes: u64) {
        let m = self.usage_mtimes();
        let _ = fs::write(self.usage_cache_path(), format!("{bytes} {} {} {} {} {} {}\n", m[0], m[1], m[2], m[3], m[4], m[5]));
    }

    pub fn record_usage_delta(&self, old_bytes: u64, new_bytes: u64) {
        if let Ok(raw) = fs::read_to_string(self.usage_cache_path())
            && let Some(prev) = raw.split_ascii_whitespace().next().and_then(|s| s.parse::<u64>().ok())
        {
            self.store_usage_cache(prev.saturating_sub(old_bytes).saturating_add(new_bytes));
        }
    }

    pub fn check_quota_for_write(&self, additional_bytes: u64, quota_bytes: u64) -> Result<()> {
        if let Some(cached) = self.load_valid_usage_cache() && cached.saturating_add(additional_bytes) <= quota_bytes.saturating_mul(9) / 10 {
            return Ok(());
        }
        let current = self.writable_usage_bytes();
        self.store_usage_cache(current);
        self.check_quota_with_current(current, additional_bytes, quota_bytes)
    }
}

pub struct SandboxLock { file: File }
#[cfg(unix)]
unsafe extern "C" { fn flock(fd: i32, operation: i32) -> i32; }
const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

impl SandboxLock {
    fn acquire(lock_path: &Path, op: i32, ctx: &str, busy_sandbox_id: Option<&str>) -> Result<Self> {
        if let Some(parent) = lock_path.parent() { fs::create_dir_all(parent)?; }
        loop {
            let file = OpenOptions::new().create(true).read(true).write(true).truncate(false).open(lock_path)?;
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
                return Ok(Self { file });
            }
            unsafe { let _ = flock(file.as_raw_fd(), LOCK_UN); }
        }
    }
    pub fn shared(lock_path: &Path) -> Result<Self> { Self::acquire(lock_path, LOCK_SH, "acquire shared sandbox lock", None) }
    pub fn exclusive_blocking(lock_path: &Path) -> Result<Self> { Self::acquire(lock_path, LOCK_EX, "acquire exclusive blocking lock", None) }
    pub fn exclusive_nonblock(lock_path: &Path, sandbox_id: &str) -> Result<Self> { Self::acquire(lock_path, LOCK_EX | LOCK_NB, "acquire exclusive sandbox lock", Some(sandbox_id)) }
}

impl Drop for SandboxLock {
    fn drop(&mut self) { unsafe { let _ = flock(self.file.as_raw_fd(), LOCK_UN); } }
}
