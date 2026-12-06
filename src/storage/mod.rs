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
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::{count_tree_stats, force_remove_dir_all};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};

/// Atomically writes `bytes` to `path` using a unique sibling temporary file,
/// optional Unix mode, optional `fsync`, and atomic `persist`.
pub fn atomic_write_file(
    path: &Path,
    bytes: &[u8],
    mode: Option<u32>,
    fsync: bool,
) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_tmp_")
        .tempfile_in(parent)?;
    if let Some(m) = mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file().set_permissions(fs::Permissions::from_mode(m))?;
        }
    }
    tmp.as_file_mut().write_all(bytes)?;
    if fsync {
        tmp.as_file().sync_all()?;
    }
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

/// Atomically copies `src` to `dst` by streaming into a sibling temporary file and persisting.
pub fn copy_file_atomic(src: &Path, dst: &Path, mode: Option<u32>, fsync: bool) -> Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let mut src_f = File::open(src)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".rsbx_tmp_")
        .tempfile_in(parent)?;
    if let Some(m) = mode {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file().set_permissions(fs::Permissions::from_mode(m))?;
        }
    }
    std::io::copy(&mut src_f, tmp.as_file_mut())?;
    if fsync {
        tmp.as_file().sync_all()?;
    }
    tmp.persist(dst).map_err(|e| e.error)?;
    Ok(())
}

/// Atomically replaces `dst_dir` with `stage_dir` using a sibling backup with rollback on error.
/// On error, `dst_dir` is restored if it existed prior to the swap; caller retains ownership of
/// `stage_dir` cleanup if the rename fails.
pub fn swap_dir_atomic(stage_dir: &Path, dst_dir: &Path) -> Result<()> {
    let parent = dst_dir.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let backup = tempfile::Builder::new()
        .prefix(".rsbx_swap_bak_")
        .tempdir_in(parent)?;
    let backup_path = backup.keep();
    let _ = fs::remove_dir(&backup_path);

    let had_old = fs::symlink_metadata(dst_dir).is_ok();
    if had_old {
        fs::rename(dst_dir, &backup_path)?;
    }
    if let Err(e) = fs::rename(stage_dir, dst_dir) {
        if had_old {
            let _ = fs::rename(&backup_path, dst_dir);
        }
        return Err(e.into());
    }
    if had_old {
        let _ = force_remove_dir_all(&backup_path);
    }
    Ok(())
}

/// Converts a relative path to a forward-slash UTF-8 string.
pub fn rel_to_str(rel: &Path) -> Result<String> {
    let mut out = String::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    SandboxError::invalid_arg("non-UTF-8 path inside workspace is not supported")
                })?;
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(s);
            }
            Component::CurDir => {}
            _ => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("illegal relative path '{}'", rel.display()),
                ));
            }
        }
    }
    Ok(out)
}

/// Validates a normalized workspace-relative path (no leading `/`, no `..`, no `.`, no NUL).
pub fn validate_safe_rel(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("invalid workspace relative key '{rel}'"),
        ));
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("unsafe workspace relative key '{rel}'"),
                ));
            }
        }
    }
    Ok(())
}

/// Validates a symlink target inside a confined root (workspace/snapshot).
///
/// Rejects absolute targets, NUL bytes, leading `..` exceeding `link_rel`'s parent depth,
/// AND any `..` appearing after a normal path component (which would otherwise allow chained
/// relative symlinks such as `a/b/c/u -> ../../..` + `a/b/c/pwn -> u/../../../../etc/passwd`
/// to bypass lexical depth counting and escape the confined root).
pub fn validate_safe_symlink_target(link_rel: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!(
                "refusing absolute or empty symlink target '{target}' for '{link_rel}'"
            ),
        ));
    }
    let parent_depth = Path::new(link_rel)
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
        })
        .unwrap_or(0);
    let mut depth: isize = parent_depth as isize;
    let mut seen_normal = false;
    for comp in Path::new(target).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => {
                seen_normal = true;
                depth += 1;
            }
            Component::ParentDir => {
                if seen_normal {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!(
                            "symlink '{link_rel}' -> '{target}' contains '..' after a path segment (chained symlink escape defense)"
                        ),
                    ));
                }
                depth -= 1;
                if depth < 0 {
                    return Err(SandboxError::new(
                        ErrorCode::PathEscapeDenied,
                        format!(
                            "symlink '{link_rel}' -> '{target}' escapes workspace root"
                        ),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::new(
                    ErrorCode::PathEscapeDenied,
                    format!("absolute symlink target '{target}' is forbidden"),
                ));
            }
        }
    }
    Ok(())
}

/// Removes empty parent directories starting at `start` up to (but not including) `root`.
pub fn prune_empty_dirs(root: &Path, start: &Path) {
    let mut cur = start.to_path_buf();
    while cur != root && cur.starts_with(root) {
        if fs::remove_dir(&cur).is_err() {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxLayout {
    pub id: String,
    pub root: PathBuf,
}

impl SandboxLayout {
    pub fn new(ctx: &AppContext, id: &str) -> Self {
        Self {
            id: id.to_string(),
            root: ctx.sandboxes_dir().join(id),
        }
    }

    pub fn config_path(&self) -> PathBuf {
        self.root.join("config.json")
    }

    /// Stored outside `self.root` (`sandboxes/.locks/<id>.lock`) so destroying or evicting
    /// `self.root` never unlinks an active `flock` inode or resurrects ghost sandbox directories.
    pub fn lock_path(&self) -> PathBuf {
        self.root
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(".locks")
            .join(format!("{}.lock", self.id))
    }

    pub fn sync_state_path(&self) -> PathBuf {
        self.root.join(".sync_state.json")
    }

    pub fn encrypted_index_path(&self) -> PathBuf {
        self.root.join(".encrypted_index.json")
    }

    /// Host-protected bounded per-sandbox Per-CLI NetGateway allow/block event log (outside `/workspace`).
    pub fn net_events_path(&self) -> PathBuf {
        self.root.join("net_events.jsonl")
    }

    /// Empty mountpoint directory on host used ONLY inside Stage 1's private `CLONE_NEWNS`
    /// to mount the in-memory `tmpfs` decrypted workspace (always empty on host!).
    pub fn plain_tmpfs_dir(&self) -> PathBuf {
        self.root.join(".plain_mnt")
    }

    pub fn upper_tmpfs_dir(&self) -> PathBuf {
        self.root.join(".upper_mnt")
    }

    pub fn vol_tmpfs_dir(&self, idx: usize) -> PathBuf {
        self.root.join(format!(".vol_mnt_{idx}"))
    }

    pub fn upper_enc_path(&self) -> PathBuf {
        self.root.join("upper.enc")
    }

    pub fn workspace_dir(&self) -> PathBuf {
        self.root.join("workspace")
    }

    pub fn upper_dir(&self) -> PathBuf {
        self.root.join("upper")
    }

    pub fn work_dir(&self) -> PathBuf {
        self.root.join("work")
    }

    pub fn merged_dir(&self) -> PathBuf {
        self.root.join("merged")
    }

    pub fn cmd_base_dir(&self) -> PathBuf {
        self.root.join("cmd_base")
    }

    pub fn sealed_bins_dir(&self) -> PathBuf {
        self.root.join("sealed_bins")
    }

    pub fn vfs_rootfs_dir(&self) -> PathBuf {
        self.root.join("vfs_rootfs")
    }

    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for d in [
            &self.root,
            &self.workspace_dir(),
            &self.upper_dir(),
            &self.work_dir(),
            &self.merged_dir(),
            &self.sealed_bins_dir(),
            &self.snapshots_dir(),
            &self.plain_tmpfs_dir(),
        ] {
            fs::create_dir_all(d)?;
        }
        Ok(())
    }

    pub fn load_config(&self) -> Result<SandboxConfig> {
        let p = self.config_path();
        if !p.is_file() {
            return Err(SandboxError::new(
                ErrorCode::SandboxNotFound,
                format!("sandbox '{}' config not found", self.id),
            ));
        }
        let raw = fs::read_to_string(&p)?;
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn save_config(&self, cfg: &SandboxConfig) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(cfg)?;
        atomic_write_file(&self.config_path(), &bytes, None, true)
    }

    /// Computes persistent writable bytes used by `/workspace`, `upper/`, `upper.enc`,
    /// optional writable VFS rootfs, and private keychain metadata.
    pub fn writable_usage_bytes_with_cfg(&self, cfg: Option<&SandboxConfig>) -> u64 {
        let (_, ws_bytes) = count_tree_stats(&self.workspace_dir());
        let (_, up_bytes) = count_tree_stats(&self.upper_dir());
        let up_enc_bytes = fs::symlink_metadata(self.upper_enc_path())
            .ok()
            .filter(|m| m.file_type().is_file())
            .map_or(0, |m| m.len());
        let vfs_bytes = if cfg.is_some_and(|c| {
            c.writable_rootfs && c.storage_driver != StorageDriverKind::Overlay
        }) && self.vfs_rootfs_dir().is_dir()
        {
            count_tree_stats(&self.vfs_rootfs_dir()).1
        } else {
            0
        };
        let kc_bytes = cfg.map_or(0, SandboxConfig::keychain_storage_bytes);
        ws_bytes
            .saturating_add(up_bytes)
            .saturating_add(up_enc_bytes)
            .saturating_add(vfs_bytes)
            .saturating_add(kc_bytes)
    }

    /// Computes persistent writable bytes used by `/workspace` and writable rootfs layers.
    pub fn writable_usage_bytes(&self) -> u64 {
        let cfg = self.load_config().ok();
        self.writable_usage_bytes_with_cfg(cfg.as_ref())
    }

    pub fn check_quota_with_current(
        &self,
        current: u64,
        additional_bytes: u64,
        quota_bytes: u64,
    ) -> Result<()> {
        if current.saturating_add(additional_bytes) > quota_bytes {
            return Err(SandboxError::new(
                ErrorCode::QuotaExceeded,
                format!(
                    "storage quota exceeded for sandbox '{}': current={} bytes, write={} bytes, quota={} bytes",
                    self.id, current, additional_bytes, quota_bytes
                ),
            ));
        }
        Ok(())
    }

    pub fn check_quota_for_write(&self, additional_bytes: u64, quota_bytes: u64) -> Result<()> {
        let current = self.writable_usage_bytes();
        self.check_quota_with_current(current, additional_bytes, quota_bytes)
    }
}

pub struct SandboxLock {
    file: File,
}

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

const LOCK_SH: i32 = 1;
const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

impl SandboxLock {
    fn acquire(lock_path: &Path, op: i32, ctx: &str, busy_sandbox_id: Option<&str>) -> Result<Self> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        loop {
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(lock_path)?;
            loop {
                let rc = unsafe { flock(file.as_raw_fd(), op) };
                if rc == 0 {
                    break;
                }
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if let Some(id) = busy_sandbox_id
                    && err.kind() == std::io::ErrorKind::WouldBlock
                {
                    return Err(SandboxError::new(
                        ErrorCode::SandboxBusy,
                        format!("sandbox '{id}' is currently busy with an active operation"),
                    ));
                }
                return Err(SandboxError::io(ctx, err));
            }
            // Verify locked FD still corresponds to the path on disk (guards against unlink race).
            if let (Ok(fd_meta), Ok(path_meta)) = (file.metadata(), fs::symlink_metadata(lock_path))
                && fd_meta.dev() == path_meta.dev()
                && fd_meta.ino() == path_meta.ino()
            {
                return Ok(Self { file });
            }
            unsafe {
                let _ = flock(file.as_raw_fd(), LOCK_UN);
            }
        }
    }

    pub fn shared(lock_path: &Path) -> Result<Self> {
        Self::acquire(lock_path, LOCK_SH, "acquire shared sandbox lock", None)
    }

    pub fn exclusive_blocking(lock_path: &Path) -> Result<Self> {
        Self::acquire(
            lock_path,
            LOCK_EX,
            "acquire exclusive blocking lock",
            None,
        )
    }

    pub fn exclusive_nonblock(lock_path: &Path, sandbox_id: &str) -> Result<Self> {
        Self::acquire(
            lock_path,
            LOCK_EX | LOCK_NB,
            "acquire exclusive sandbox lock",
            Some(sandbox_id),
        )
    }
}

impl Drop for SandboxLock {
    fn drop(&mut self) {
        unsafe {
            let _ = flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}
