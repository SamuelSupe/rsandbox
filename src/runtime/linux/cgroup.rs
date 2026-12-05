//! Linux cgroups v2 hard resource isolation driver (`memory`, `cpu`, `pids`, `cgroup.kill`).
//!
//! Hierarchy:
//! ```text
//! <cgroup_root>/
//!   supervisor/                     # holds rsandboxd / supervisor processes (if migrated out of root)
//!   sandboxes/<sandbox_id>/         # sandbox-wide hard limits shared across concurrent execs
//!     exec_<tag>/                   # per-exec leaf: Stage 2 + guest descendants, memory.oom.group=1
//! ```
//! Or, when managed by `rsandboxd` Worker (multi-worker safe on a shared host):
//! ```text
//! <cgroup_root>/
//!   supervisor/
//!   workers/<node_id>/sandboxes/<sandbox_id>/
//!     exec_<exec_id>/
//! ```

use crate::config::{CgroupMode, ExecResourceUsage, ResourceLimits};
use crate::error::{ErrorCode, Result, SandboxError};
#[cfg(target_os = "linux")]
use crate::image::validate_identifier;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use nix::sys::signal::{Signal, kill};
#[cfg(target_os = "linux")]
use nix::unistd::{Pid, geteuid};
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
#[cfg(target_os = "linux")]
const CGROUP2_MOUNT_ROOT: &str = "/sys/fs/cgroup";
pub const DESIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

#[cfg(target_os = "linux")]
static EXEC_LEAF_COUNTER: AtomicU64 = AtomicU64::new(1);
#[cfg(target_os = "linux")]
static CGROUP2_MOUNT_CANON: OnceLock<PathBuf> = OnceLock::new();

/// Probed Linux cgroups v2 availability and delegated controller set on the current host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CgroupCapabilities {
    pub available: bool,
    pub root: Option<PathBuf>,
    pub controllers: Vec<String>,
    pub has_cgroup_kill: bool,
    pub reason: Option<String>,
}

impl CgroupCapabilities {
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            root: None,
            controllers: Vec::new(),
            has_cgroup_kill: false,
            reason: Some(reason.into()),
        }
    }
}

/// Parses the unified cgroups v2 relative path (`0::<path>`) from `/proc/self/cgroup` content.
pub fn parse_proc_self_cgroup(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("0::") {
            let p = rest.trim();
            if p.is_empty() {
                return Some("/".to_string());
            }
            if p.starts_with('/') {
                return Some(p.to_string());
            }
            return Some(format!("/{p}"));
        }
    }
    None
}

/// Parses space-delimited `key value` lines from cgroups v2 stat/events files
/// (`cpu.stat`, `memory.events`, `pids.events`).
pub fn parse_kv_u64_file(content: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next())
            && let Ok(n) = v.parse::<u64>()
        {
            out.insert(k.to_string(), n);
        }
    }
    out
}

/// Parses a single-value cgroup integer file (e.g. `memory.peak`, `pids.peak`), ignoring `"max"`.
pub fn parse_single_u64(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Formats the `cpu.max` value string (`"<quota> <period>"` or `"max <period>"`).
pub fn format_cpu_max(quota_us: Option<u64>, period_us: u64) -> String {
    match quota_us {
        Some(q) => format!("{q} {period_us}"),
        None => format!("max {period_us}"),
    }
}

/// Sanitizes an arbitrary identifier (e.g., node_id or exec_id) into a safe single cgroup path segment.
pub fn sanitize_cgroup_segment(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
            out.push(ch);
        } else {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Computes the deepest common ancestor path of two absolute paths.
pub fn common_ancestor_path(a: &Path, b: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb {
            out.push(ca.as_os_str());
        } else {
            break;
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Reads resource telemetry (`cpu.stat`, `memory.peak`, `memory.events`, `pids.peak`, `pids.events`)
/// from a cgroups v2 leaf directory. Safe on mock directories in unit tests as well.
pub fn collect_usage_from_dir(dir: &Path, controllers: &[String]) -> ExecResourceUsage {
    let mut usage = ExecResourceUsage {
        cgroup_enforced: !controllers.is_empty(),
        controllers: controllers.to_vec(),
        ..Default::default()
    };

    #[cfg(target_os = "linux")]
    let dir_fd = open_dir_nofollow(dir).ok();
    #[cfg(target_os = "linux")]
    let read_file = |name: &str| -> std::io::Result<String> {
        let fd = dir_fd.as_ref().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "cgroup dir unavailable")
        })?;
        read_cgroup_file_at(fd, name)
    };
    #[cfg(not(target_os = "linux"))]
    let read_file = |name: &str| -> std::io::Result<String> { fs::read_to_string(dir.join(name)) };

    if let Ok(raw) = read_file("cpu.stat") {
        let kv = parse_kv_u64_file(&raw);
        usage.cpu_usage_us = kv.get("usage_usec").copied();
        usage.cpu_nr_throttled = kv.get("nr_throttled").copied();
        usage.cpu_throttled_us = kv.get("throttled_usec").copied();
    }

    if let Ok(raw) = read_file("memory.peak") {
        usage.memory_peak_bytes = parse_single_u64(&raw);
    } else if let Ok(raw) = read_file("memory.current") {
        usage.memory_peak_bytes = parse_single_u64(&raw);
    }

    if let Ok(raw) = read_file("memory.events") {
        let kv = parse_kv_u64_file(&raw);
        let oom_kill = kv.get("oom_kill").copied().unwrap_or(0);
        let oom_group_kill = kv.get("oom_group_kill").copied().unwrap_or(0);
        usage.oom_killed = oom_kill > 0 || oom_group_kill > 0;
    }

    if let Ok(raw) = read_file("pids.peak") {
        usage.pids_peak = parse_single_u64(&raw);
    }

    if let Ok(raw) = read_file("pids.events") {
        let kv = parse_kv_u64_file(&raw);
        usage.pids_rejected = kv.get("max").copied();
    }

    usage
}

#[cfg(target_os = "linux")]
fn intersect_desired_controllers(avail: &BTreeSet<String>) -> Vec<String> {
    DESIRED_CONTROLLERS
        .iter()
        .filter(|c| avail.contains(**c))
        .map(|c| (*c).to_string())
        .collect()
}

/// Applies `ResourceLimits` onto a sandbox cgroup directory (pure filesystem logic shared by
/// Linux production code and cross-platform mock-dir unit tests).
pub fn apply_limits_to_dir_checked(
    dir: &Path,
    limits: &ResourceLimits,
    available_controllers: &BTreeSet<String>,
    effective_mode: CgroupMode,
    write_fn: &dyn Fn(&Path, &str, &str) -> std::io::Result<()>,
) -> Result<BTreeSet<String>> {
    limits.validate()?;

    let required = limits.required_controllers();
    if effective_mode == CgroupMode::Required {
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|c| !available_controllers.contains(*c))
            .collect();
        if !missing.is_empty() {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "cgroups v2 required controllers [{}] are not delegated/enabled under '{}' (available: {:?})",
                    missing.join(", "),
                    dir.display(),
                    available_controllers
                ),
            ));
        }
    }

    let write_ctrl = |file: &str, val: &str, fail_if_required: bool| -> Result<bool> {
        match write_fn(dir, file, val) {
            Ok(()) => Ok(true),
            Err(e) if effective_mode == CgroupMode::Required && fail_if_required => {
                Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("failed to write {file}='{val}' in '{}': {e}", dir.display()),
                ))
            }
            Err(_) => Ok(false),
        }
    };

    let mut applied = BTreeSet::new();

    // 1) Memory controller (`memory.max`, `memory.high`, `memory.swap.max`)
    if available_controllers.contains("memory") {
        let max_str = limits
            .memory_limit_bytes
            .map(|b| b.to_string())
            .unwrap_or_else(|| "max".to_string());
        if write_ctrl("memory.max", &max_str, limits.memory_limit_bytes.is_some())? {
            applied.insert("memory".to_string());
        }

        let high_str = limits
            .memory_high_bytes
            .map(|b| b.to_string())
            .unwrap_or_else(|| "max".to_string());
        let _ = write_ctrl("memory.high", &high_str, limits.memory_high_bytes.is_some())?;

        // Disable swap by default whenever a hard memory limit is configured (preventing swap-thrash
        // bypass), unless caller explicitly specifies `memory_swap_max_bytes`. Under `Required`,
        // fail closed on any non-`NotFound` error (and on `NotFound` if positive swap was explicitly
        // requested on a kernel without swap accounting).
        let swap_explicit = limits.memory_swap_max_bytes.is_some();
        let swap_str = match limits.memory_swap_max_bytes {
            Some(v) => v.to_string(),
            None if limits.memory_limit_bytes.is_some() => "0".to_string(),
            None => "max".to_string(),
        };
        if let Err(e) = write_fn(dir, "memory.swap.max", &swap_str)
            && effective_mode == CgroupMode::Required
        {
            let fail_closed = if e.kind() == std::io::ErrorKind::NotFound {
                limits.memory_swap_max_bytes.is_some_and(|v| v > 0)
            } else {
                limits.memory_limit_bytes.is_some() || swap_explicit
            };
            if fail_closed {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!(
                        "failed to write memory.swap.max='{swap_str}' in '{}': {e}",
                        dir.display()
                    ),
                ));
            }
        }
    }

    // 2) CPU controller (`cpu.max`, `cpu.weight`)
    if available_controllers.contains("cpu") {
        let cpu_max = format_cpu_max(limits.cpu_quota_us, limits.cpu_period_us);
        if write_ctrl("cpu.max", &cpu_max, limits.cpu_quota_us.is_some())? {
            applied.insert("cpu".to_string());
        }

        if let Some(weight) = limits.cpu_weight {
            if write_ctrl("cpu.weight", &weight.to_string(), true)? {
                applied.insert("cpu".to_string());
            }
        } else {
            let _ = write_fn(dir, "cpu.weight", "100");
        }
    }

    // 3) PIDs controller (`pids.max`)
    if available_controllers.contains("pids") {
        let pids_str = limits
            .pids_max
            .map(|p| p.to_string())
            .unwrap_or_else(|| "max".to_string());
        if write_ctrl("pids.max", &pids_str, limits.pids_max.is_some())? {
            applied.insert("pids".to_string());
        }
    }

    Ok(applied)
}

// ================================================================================================
// Linux kernel cgroups v2 implementation
// ================================================================================================

#[cfg(target_os = "linux")]
fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

#[cfg(target_os = "linux")]
fn is_cgroup2_fd(fd: &OwnedFd) -> bool {
    unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        libc::fstatfs(fd.as_raw_fd(), &mut st) == 0 && (st.f_type as u64) == CGROUP2_SUPER_MAGIC
    }
}

#[cfg(target_os = "linux")]
fn write_cgroup_file_at(dir_fd: &OwnedFd, name: &str, value: &str) -> std::io::Result<()> {
    let c = CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c.as_ptr(),
            libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    file.write_all(value.as_bytes())
}

#[cfg(target_os = "linux")]
fn write_cgroup_file_if_changed_at(
    dir_fd: &OwnedFd,
    name: &str,
    value: &str,
) -> std::io::Result<()> {
    if let Ok(cur) = read_cgroup_file_at(dir_fd, name)
        && cur.trim() == value
    {
        return Ok(());
    }
    write_cgroup_file_at(dir_fd, name, value)
}

#[cfg(target_os = "linux")]
fn write_cgroup_file(dir: &Path, name: &str, value: &str) -> std::io::Result<()> {
    let dir_fd = open_dir_nofollow(dir)?;
    if !is_cgroup2_fd(&dir_fd) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "target directory is not on cgroup2 filesystem",
        ));
    }
    write_cgroup_file_at(&dir_fd, name, value)
}

#[cfg(target_os = "linux")]
fn read_cgroup_file_at(dir_fd: &OwnedFd, name: &str) -> std::io::Result<String> {
    let c = CString::new(name)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL"))?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let mut buf = String::new();
    file.take(64 * 1024).read_to_string(&mut buf)?;
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn path_is_writable_by_euid(path: &Path) -> bool {
    let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::W_OK, libc::AT_EACCESS) == 0 }
}

#[cfg(target_os = "linux")]
fn is_cgroup_root_writable(path: &Path) -> bool {
    path_is_writable_by_euid(path)
        && path_is_writable_by_euid(&path.join("cgroup.procs"))
        && path_is_writable_by_euid(&path.join("cgroup.subtree_control"))
}

#[cfg(target_os = "linux")]
fn canonical_cgroup2_mount_root() -> Result<PathBuf> {
    if let Some(cached) = CGROUP2_MOUNT_CANON.get() {
        return Ok(cached.clone());
    }
    let canon = fs::canonicalize(CGROUP2_MOUNT_ROOT).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("cgroups v2 mount root '{CGROUP2_MOUNT_ROOT}' unavailable: {e}"),
        )
    })?;
    let _ = CGROUP2_MOUNT_CANON.set(canon.clone());
    Ok(canon)
}

#[cfg(target_os = "linux")]
fn open_validated_cgroup2_dir(path: &Path) -> Result<(PathBuf, OwnedFd)> {
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(SandboxError::invalid_arg("cgroup path contains NUL"));
    }
    let mount_root = canonical_cgroup2_mount_root()?;
    let canon = fs::canonicalize(path).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("cgroup path '{}' cannot be resolved: {e}", path.display()),
        )
    })?;
    if !canon.starts_with(&mount_root) {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!(
                "cgroup path '{}' escapes '{CGROUP2_MOUNT_ROOT}'",
                path.display()
            ),
        ));
    }
    let dir_fd = open_dir_nofollow(&canon).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("open cgroup dir '{}' failed: {e}", canon.display()),
        )
    })?;
    if !is_cgroup2_fd(&dir_fd) {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!(
                "path '{}' is not on a unified cgroups v2 filesystem (CGROUP2_SUPER_MAGIC)",
                canon.display()
            ),
        ));
    }
    Ok((canon, dir_fd))
}

#[cfg(target_os = "linux")]
fn validate_path_under_cgroup2(path: &Path) -> Result<PathBuf> {
    open_validated_cgroup2_dir(path).map(|(canon, _)| canon)
}

#[cfg(target_os = "linux")]
fn current_process_cgroup_path() -> Result<PathBuf> {
    let raw = fs::read_to_string("/proc/self/cgroup").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("failed to read /proc/self/cgroup: {e}"),
        )
    })?;
    let rel = parse_proc_self_cgroup(&raw).ok_or_else(|| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            "cgroups v2 unified hierarchy ('0::') not found in /proc/self/cgroup",
        )
    })?;
    let joined = Path::new(CGROUP2_MOUNT_ROOT).join(rel.trim_start_matches('/'));
    validate_path_under_cgroup2(&joined)
}

#[cfg(target_os = "linux")]
fn read_controllers_set_fd(dir_fd: &OwnedFd, filename: &str) -> BTreeSet<String> {
    let Ok(raw) = read_cgroup_file_at(dir_fd, filename) else {
        return BTreeSet::new();
    };
    raw.split_whitespace().map(str::to_string).collect()
}

#[cfg(target_os = "linux")]
fn read_controllers_set(dir: &Path, filename: &str) -> BTreeSet<String> {
    let Ok(dir_fd) = open_dir_nofollow(dir) else {
        return BTreeSet::new();
    };
    if !is_cgroup2_fd(&dir_fd) {
        return BTreeSet::new();
    }
    read_controllers_set_fd(&dir_fd, filename)
}

#[cfg(target_os = "linux")]
fn enable_subtree_controllers_fd(dir_fd: &OwnedFd, desired: &[&str]) -> BTreeSet<String> {
    let available = read_controllers_set_fd(dir_fd, "cgroup.controllers");
    let enabled = read_controllers_set_fd(dir_fd, "cgroup.subtree_control");
    let mut changed = false;
    for &ctrl in desired {
        if enabled.contains(ctrl) || !available.contains(ctrl) {
            continue;
        }
        let token = format!("+{ctrl}");
        if write_cgroup_file_at(dir_fd, "cgroup.subtree_control", &token).is_ok() {
            changed = true;
        }
    }
    if changed {
        read_controllers_set_fd(dir_fd, "cgroup.subtree_control")
    } else {
        enabled
    }
}

#[cfg(target_os = "linux")]
fn check_migration_permission(self_cg: &Path, target_root: &Path) -> Result<()> {
    let anc = common_ancestor_path(self_cg, target_root);
    let anc_procs = anc.join("cgroup.procs");
    if !path_is_writable_by_euid(&anc_procs) {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!(
                "cannot migrate sandbox processes from '{}' into '{}': common ancestor '{}' is not writable by uid {} \
                 (start rsandbox/rsandboxd inside a delegated cgroup, e.g. systemd Delegate=yes or DelegateSubgroup=supervisor)",
                self_cg.display(),
                target_root.display(),
                anc_procs.display(),
                geteuid().as_raw()
            ),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn resolve_rootless_delegated_root(mount_root: &Path, self_cg: &Path) -> Result<PathBuf> {
    let mut chosen = self_cg.to_path_buf();
    if chosen.file_name().and_then(|s| s.to_str()) == Some("supervisor")
        && let Some(parent) = chosen.parent()
        && parent != mount_root
        && parent.starts_with(mount_root)
        && is_cgroup_root_writable(parent)
    {
        chosen = parent.to_path_buf();
    }
    if chosen == mount_root {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            "rootless cgroups v2 requires a delegated non-root cgroup subtree (systemd Delegate=yes)",
        ));
    }
    Ok(chosen)
}

#[cfg(target_os = "linux")]
fn ensure_explicit_root_chain(mount_root: &Path, target: &Path) -> Result<(PathBuf, OwnedFd)> {
    // Walk up to the deepest existing ancestor, verify it lives under cgroup2, then create each
    // missing path component while delegating DESIRED_CONTROLLERS on every parent directory.
    let mut missing_segments: Vec<std::ffi::OsString> = Vec::new();
    let mut existing = target.to_path_buf();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        missing_segments.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent.to_path_buf();
    }
    let (mut cur_path, mut cur_fd) = open_validated_cgroup2_dir(&existing)?;
    if !cur_path.starts_with(mount_root) {
        return Err(SandboxError::new(
            ErrorCode::PathEscapeDenied,
            format!("cgroup path '{}' escapes '{CGROUP2_MOUNT_ROOT}'", target.display()),
        ));
    }
    for seg in missing_segments.into_iter().rev() {
        let _ = enable_subtree_controllers_fd(&cur_fd, &DESIRED_CONTROLLERS);
        let next = cur_path.join(&seg);
        match fs::create_dir(&next) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("create cgroup directory '{}' failed: {e}", next.display()),
                ));
            }
        }
        let pair = open_validated_cgroup2_dir(&next)?;
        cur_path = pair.0;
        cur_fd = pair.1;
    }
    // Also ensure immediate parent delegates desired controllers when target already existed.
    if cur_path != mount_root
        && let Some(parent) = cur_path.parent()
        && let Ok((_, parent_fd)) = open_validated_cgroup2_dir(parent)
    {
        let _ = enable_subtree_controllers_fd(&parent_fd, &DESIRED_CONTROLLERS);
    }
    Ok((cur_path, cur_fd))
}

#[cfg(target_os = "linux")]
fn ensure_cgroup_dir(
    parent: &Path,
    child: &str,
    allow_existing: bool,
) -> std::result::Result<(PathBuf, OwnedFd), std::io::Error> {
    let dir = parent.join(child);
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if allow_existing && e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    open_validated_cgroup2_dir(&dir)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.message))
}

#[cfg(target_os = "linux")]
fn teardown_sandbox_cgroup_dir(sbx_dir: &Path) {
    let Ok(entries) = fs::read_dir(sbx_dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            let lp = entry.path();
            kill_cgroup_dir(&lp);
            remove_cgroup_dir_retry(&lp);
        }
    }
    kill_cgroup_dir(sbx_dir);
    remove_cgroup_dir_retry(sbx_dir);
}

/// Manages a validated Linux cgroups v2 root directory (`<root>`).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct CgroupRootManager {
    root: PathBuf,
    enabled_controllers: BTreeSet<String>,
    has_cgroup_kill: bool,
}

#[cfg(target_os = "linux")]
impl CgroupRootManager {
    /// Discovers (or validates an explicit) writable cgroups v2 root directory.
    ///
    /// When `move_self_to_supervisor` is `true` and the current process resides directly in `root`
    /// while `root/cgroup.subtree_control` cannot yet be populated due to cgroups v2's "no internal
    /// processes" rule, migrates the current process into `<root>/supervisor` first.
    pub fn discover_or_open(
        explicit_root: Option<&Path>,
        move_self_to_supervisor: bool,
    ) -> Result<Self> {
        let (mount_root, _) = open_validated_cgroup2_dir(Path::new(CGROUP2_MOUNT_ROOT))?;
        let self_cg = current_process_cgroup_path()?;
        let is_root_uid = geteuid().as_raw() == 0;

        let (root, root_fd) = if let Some(exp) = explicit_root {
            if is_root_uid {
                ensure_explicit_root_chain(&mount_root, exp)?
            } else {
                open_validated_cgroup2_dir(exp)?
            }
        } else if is_root_uid {
            // Root owns /sys/fs/cgroup directly: use dedicated sibling `/sys/fs/cgroup/rsandbox`
            // instead of the caller's cgroup (e.g. `/.lxc`), avoiding EBUSY from foreign processes.
            ensure_explicit_root_chain(&mount_root, &mount_root.join("rsandbox"))?
        } else {
            let chosen = resolve_rootless_delegated_root(&mount_root, &self_cg)?;
            open_validated_cgroup2_dir(&chosen)?
        };

        if !is_cgroup_root_writable(&root) {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "cgroup root '{}' is not writable by uid {}",
                    root.display(),
                    geteuid().as_raw()
                ),
            ));
        }

        check_migration_permission(&self_cg, &root)?;

        // Handle "no internal processes" rule if current process sits directly in `root`.
        let mut enabled = enable_subtree_controllers_fd(&root_fd, &DESIRED_CONTROLLERS);
        let available_at_root = read_controllers_set_fd(&root_fd, "cgroup.controllers");
        let missing_any = DESIRED_CONTROLLERS
            .iter()
            .any(|c| available_at_root.contains(*c) && !enabled.contains(*c));

        if missing_any
            && move_self_to_supervisor
            && self_cg == root
            && let Ok((_, sup_fd)) = ensure_cgroup_dir(&root, "supervisor", true)
        {
            let my_pid = std::process::id().to_string();
            if write_cgroup_file_at(&sup_fd, "cgroup.procs", &my_pid).is_ok() {
                enabled = enable_subtree_controllers_fd(&root_fd, &DESIRED_CONTROLLERS);
            }
        }

        let has_cgroup_kill = root.join("cgroup.kill").exists()
            || (root == mount_root && self_cg.join("cgroup.kill").exists());
        Ok(Self {
            root,
            enabled_controllers: enabled,
            has_cgroup_kill,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn enabled_controllers(&self) -> &BTreeSet<String> {
        &self.enabled_controllers
    }

    pub fn controllers_vec(&self) -> Vec<String> {
        self.enabled_controllers.iter().cloned().collect()
    }

    pub fn has_cgroup_kill(&self) -> bool {
        self.has_cgroup_kill
    }

    pub fn capabilities(&self) -> CgroupCapabilities {
        CgroupCapabilities {
            available: true,
            root: Some(self.root.clone()),
            controllers: self.controllers_vec(),
            has_cgroup_kill: self.has_cgroup_kill,
            reason: None,
        }
    }

    /// Ensures `<parent>/<child>` exists inside cgroups v2 and enables `DESIRED_CONTROLLERS` on it.
    fn ensure_container_dir(&self, parent: &Path, child: &str) -> Result<(PathBuf, BTreeSet<String>)> {
        let (valid, dir_fd) = ensure_cgroup_dir(parent, child, true).map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "create cgroup directory '{}' failed: {e}",
                    parent.join(child).display()
                ),
            )
        })?;
        let enabled = enable_subtree_controllers_fd(&dir_fd, &DESIRED_CONTROLLERS);
        Ok((valid, enabled))
    }

    /// Ensures `<scope_dir>/<sandbox_id>` exists, applies `limits` (skipping unchanged control
    /// values to avoid memcg reclaim/lock contention on concurrent execs), and enables subtree
    /// controllers so child `exec_*` leaves inherit sandbox-wide limits while tracking per-exec stats/OOM.
    pub fn prepare_sandbox_dir(
        &self,
        sandboxes_parent: &Path,
        sandbox_id: &str,
        limits: &ResourceLimits,
        effective_mode: CgroupMode,
    ) -> Result<(PathBuf, BTreeSet<String>)> {
        validate_identifier(sandbox_id, "sandbox id")?;
        let (sbx_dir, sbx_fd) = ensure_cgroup_dir(sandboxes_parent, sandbox_id, true).map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "create sandbox cgroup '{}' failed: {e}",
                    sandboxes_parent.join(sandbox_id).display()
                ),
            )
        })?;
        let avail = read_controllers_set_fd(&sbx_fd, "cgroup.controllers");
        let write_at = |_: &Path, name: &str, val: &str| write_cgroup_file_if_changed_at(&sbx_fd, name, val);
        let applied = apply_limits_to_dir_checked(
            &sbx_dir,
            limits,
            &avail,
            effective_mode,
            &write_at,
        )?;
        let _ = enable_subtree_controllers_fd(&sbx_fd, &DESIRED_CONTROLLERS);
        Ok((sbx_dir, applied))
    }

    /// Creates a fresh, exclusively-owned per-exec leaf directory `<sbx_dir>/exec_<tag>` with
    /// `memory.oom.group = 1`, mirroring `cpu.max` and `pids.max` onto the leaf so per-exec kernel
    /// event/throttle counters are recorded directly on this leaf while `<sbx_dir>` enforces the
    /// shared sandbox-wide cap across concurrent execs.
    pub fn create_exec_leaf_dir(
        &self,
        sbx_dir: &Path,
        tag: &str,
        limits: &ResourceLimits,
        applied_controllers: &BTreeSet<String>,
    ) -> Result<PathBuf> {
        let safe_tag = sanitize_cgroup_segment(tag, "run");
        let mut leaf_name = format!("exec_{safe_tag}");
        let (leaf, leaf_fd) = match ensure_cgroup_dir(sbx_dir, &leaf_name, false) {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Tag collided (e.g. truncated segment): disambiguate with monotonic nonce so two
                // concurrent execs can NEVER share a leaf directory.
                let nonce = EXEC_LEAF_COUNTER.fetch_add(1, Ordering::Relaxed);
                leaf_name = format!("exec_{}_{nonce}", &safe_tag[..safe_tag.len().min(48)]);
                ensure_cgroup_dir(sbx_dir, &leaf_name, false).map_err(|err| {
                    SandboxError::new(
                        ErrorCode::IsolationFailed,
                        format!(
                            "create exec cgroup leaf '{}' failed: {err}",
                            sbx_dir.join(&leaf_name).display()
                        ),
                    )
                })?
            }
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!(
                        "create exec cgroup leaf '{}' failed: {e}",
                        sbx_dir.join(&leaf_name).display()
                    ),
                ));
            }
        };
        if applied_controllers.contains("memory") {
            let _ = write_cgroup_file_at(&leaf_fd, "memory.oom.group", "1");
        }
        if applied_controllers.contains("cpu") && limits.cpu_quota_us.is_some() {
            let cpu_max = format_cpu_max(limits.cpu_quota_us, limits.cpu_period_us);
            let _ = write_cgroup_file_at(&leaf_fd, "cpu.max", &cpu_max);
        }
        if applied_controllers.contains("pids")
            && let Some(p) = limits.pids_max
        {
            let _ = write_cgroup_file_at(&leaf_fd, "pids.max", &p.to_string());
        }
        Ok(leaf)
    }
}

/// Active per-execution cgroups v2 lease held by the Host Supervisor during `run_linux_sandbox_exec`.
#[cfg(target_os = "linux")]
pub struct ExecCgroupLease {
    leaf_dir: PathBuf,
    sandbox_dir: Option<PathBuf>,
    owns_leaf: bool,
    owns_sandbox_if_empty: bool,
    applied_controllers: Vec<String>,
    memory_enforced: bool,
    attached: bool,
}

#[cfg(target_os = "linux")]
impl ExecCgroupLease {
    /// Prepares a per-exec cgroup lease for `run_linux_sandbox_exec`:
    /// - If `external_leaf` is supplied (from `rsandboxd` Worker via `--cgroup-leaf`), validates
    ///   it under `/sys/fs/cgroup` and reuses it without taking ownership of `rmdir`.
    /// - Otherwise discovers/initializes `CgroupRootManager`, ensures `<root>/sandboxes/<sbx_id>`
    ///   with `limits`, and creates an owned `exec_<pid>_<seq>` leaf.
    pub fn prepare(
        sandbox_id: &str,
        limits: &ResourceLimits,
        explicit_root: Option<&Path>,
        external_leaf: Option<&Path>,
        mode_override: Option<CgroupMode>,
    ) -> Result<Option<Self>> {
        let effective_mode = mode_override.unwrap_or(limits.cgroup_mode);
        if effective_mode == CgroupMode::Off {
            return Ok(None);
        }

        if let Some(leaf_raw) = external_leaf {
            let res: Result<Self> = (|| {
                let (leaf, leaf_fd) = open_validated_cgroup2_dir(leaf_raw)?;
                if !path_is_writable_by_euid(&leaf.join("cgroup.procs")) {
                    return Err(SandboxError::new(
                        ErrorCode::IsolationFailed,
                        format!(
                            "external cgroup leaf '{}/cgroup.procs' is not writable by uid {}",
                            leaf.display(),
                            geteuid().as_raw()
                        ),
                    ));
                }
                let self_cg = current_process_cgroup_path()?;
                check_migration_permission(&self_cg, &leaf)?;
                let leaf_avail = read_controllers_set_fd(&leaf_fd, "cgroup.controllers");
                let required = limits.required_controllers();
                if effective_mode == CgroupMode::Required {
                    let missing: Vec<&str> = required
                        .iter()
                        .copied()
                        .filter(|c| !leaf_avail.contains(*c))
                        .collect();
                    if !missing.is_empty() {
                        return Err(SandboxError::new(
                            ErrorCode::IsolationFailed,
                            format!(
                                "external cgroup leaf '{}' lacks required controllers [{}]",
                                leaf.display(),
                                missing.join(", ")
                            ),
                        ));
                    }
                }
                // Verify a finite numeric `memory.max` is actually enforced on this leaf or its
                // parent sandbox cgroup before decoupling Stage 2's `RLIMIT_AS` fallback.
                let has_finite_mem_cap = leaf_avail.contains("memory")
                    && (read_cgroup_file_at(&leaf_fd, "memory.max")
                        .ok()
                        .and_then(|s| parse_single_u64(&s))
                        .is_some()
                        || leaf
                            .parent()
                            .and_then(|p| open_validated_cgroup2_dir(p).ok())
                            .and_then(|(_, pfd)| read_cgroup_file_at(&pfd, "memory.max").ok())
                            .and_then(|s| parse_single_u64(&s))
                            .is_some());
                let memory_enforced = has_finite_mem_cap && limits.memory_limit_bytes.is_some();
                if leaf_avail.contains("memory") {
                    let _ = write_cgroup_file_at(&leaf_fd, "memory.oom.group", "1");
                }
                Ok(Self {
                    leaf_dir: leaf,
                    sandbox_dir: None,
                    owns_leaf: false,
                    owns_sandbox_if_empty: false,
                    applied_controllers: intersect_desired_controllers(&leaf_avail),
                    memory_enforced,
                    attached: false,
                })
            })();
            return match res {
                Ok(lease) => Ok(Some(lease)),
                Err(e) if effective_mode == CgroupMode::Required => Err(e),
                Err(_) => Ok(None),
            };
        }

        let res: Result<Self> = (|| {
            let mgr = CgroupRootManager::discover_or_open(explicit_root, true)?;
            let (sandboxes_dir, _) = mgr.ensure_container_dir(mgr.root(), "sandboxes")?;
            // Retry up to 3 times if a concurrent standalone exec finishes and removes the
            // shared `<sbx_dir>` between `prepare_sandbox_dir` and `create_exec_leaf_dir`.
            let mut last_err = None;
            for _ in 0..3 {
                let (sbx_dir, applied) =
                    mgr.prepare_sandbox_dir(&sandboxes_dir, sandbox_id, limits, effective_mode)?;
                let seq = EXEC_LEAF_COUNTER.fetch_add(1, Ordering::Relaxed);
                let tag = format!("{}_{}", std::process::id(), seq);
                match mgr.create_exec_leaf_dir(&sbx_dir, &tag, limits, &applied) {
                    Ok(leaf_dir) => {
                        let memory_enforced =
                            applied.contains("memory") && limits.memory_limit_bytes.is_some();
                        return Ok(Self {
                            leaf_dir,
                            sandbox_dir: Some(sbx_dir),
                            owns_leaf: true,
                            owns_sandbox_if_empty: true,
                            applied_controllers: intersect_desired_controllers(&applied),
                            memory_enforced,
                            attached: false,
                        });
                    }
                    Err(e) if e.message.contains("No such file or directory") => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                SandboxError::new(
                    ErrorCode::IsolationFailed,
                    "exhausted retries creating standalone exec cgroup leaf",
                )
            }))
        })();

        match res {
            Ok(lease) => Ok(Some(lease)),
            Err(e) if effective_mode == CgroupMode::Required => Err(e),
            Err(_) => Ok(None),
        }
    }

    pub fn leaf_dir(&self) -> &Path {
        &self.leaf_dir
    }

    pub fn memory_enforced(&self) -> bool {
        self.attached && self.memory_enforced
    }

    pub fn is_attached(&self) -> bool {
        self.attached
    }

    /// Moves Stage 2's host PID into this exec leaf cgroup BEFORE Stage 2 runs `execve`.
    pub fn attach_pid(&mut self, pid: Pid) -> Result<()> {
        let pid_str = pid.as_raw().to_string();
        write_cgroup_file(&self.leaf_dir, "cgroup.procs", &pid_str).map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "failed to attach pid {} to cgroup '{}': {e}",
                    pid.as_raw(),
                    self.leaf_dir.display()
                ),
            )
        })?;
        self.attached = true;
        Ok(())
    }

    /// Atomically terminates every process inside this exec leaf cgroup (without touching Stage 1).
    pub fn kill_all(&self) {
        kill_cgroup_dir(&self.leaf_dir);
    }

    /// Collects final CPU, memory peak, OOM, and PID usage telemetry from this leaf cgroup.
    pub fn collect_usage(&self) -> ExecResourceUsage {
        if !self.attached {
            return ExecResourceUsage {
                cgroup_enforced: false,
                ..Default::default()
            };
        }
        collect_usage_from_dir(&self.leaf_dir, &self.applied_controllers)
    }

    /// Tears down the owned leaf cgroup (and parent sandbox dir if empty).
    pub fn cleanup(&mut self) {
        if self.owns_leaf {
            remove_cgroup_dir_retry(&self.leaf_dir);
            self.owns_leaf = false;
        }
        if self.owns_sandbox_if_empty
            && let Some(ref sbx_dir) = self.sandbox_dir
        {
            let _ = fs::remove_dir(sbx_dir);
            self.owns_sandbox_if_empty = false;
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for ExecCgroupLease {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Atomically kills every process in a cgroups v2 directory using `cgroup.kill` (Linux 5.14+),
/// falling back to `cgroup.freeze` (Linux 5.2+) + `cgroup.procs` `SIGKILL` rounds on older kernels
/// so active fork bombs cannot outpace killing.
#[cfg(target_os = "linux")]
pub fn kill_cgroup_dir(dir: &Path) {
    let Ok(dir_fd) = open_dir_nofollow(dir) else {
        return;
    };
    if !is_cgroup2_fd(&dir_fd) {
        return;
    }
    if write_cgroup_file_at(&dir_fd, "cgroup.kill", "1").is_ok() {
        return;
    }
    let froze = write_cgroup_file_at(&dir_fd, "cgroup.freeze", "1").is_ok();
    for _ in 0..10 {
        let Ok(raw) = read_cgroup_file_at(&dir_fd, "cgroup.procs") else {
            break;
        };
        let mut any = false;
        for line in raw.lines() {
            if let Ok(pid_raw) = line.trim().parse::<i32>()
                && pid_raw > 0
            {
                any = true;
                let _ = kill(Pid::from_raw(pid_raw), Signal::SIGKILL);
            }
        }
        if !any {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if froze {
        let _ = write_cgroup_file_at(&dir_fd, "cgroup.freeze", "0");
    }
}

#[cfg(not(target_os = "linux"))]
pub fn kill_cgroup_dir(_dir: &Path) {}

/// Removes a cgroup leaf directory with short backoff retries to handle asynchronous kernel teardown.
#[cfg(target_os = "linux")]
pub fn remove_cgroup_dir_retry(dir: &Path) {
    for (idx, delay_ms) in [0u64, 2, 5, 10, 20, 40, 60, 60].into_iter().enumerate() {
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
        match fs::remove_dir(dir) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) => {
                if idx == 0 || idx == 3 {
                    kill_cgroup_dir(dir);
                }
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn remove_cgroup_dir_retry(_dir: &Path) {}

/// Probes Linux cgroups v2 capabilities on the current host without mutating state (unless root
/// creates the dedicated `/sys/fs/cgroup/rsandbox` slice? No — pure read-only probe for `NodeCapabilities`!).
pub fn detect_capabilities(explicit_root: Option<&Path>) -> CgroupCapabilities {
    #[cfg(target_os = "linux")]
    {
        let mount_root = match validate_path_under_cgroup2(Path::new(CGROUP2_MOUNT_ROOT)) {
            Ok(p) => p,
            Err(e) => return CgroupCapabilities::unavailable(e.message),
        };
        let self_cg = match current_process_cgroup_path() {
            Ok(p) => p,
            Err(e) => return CgroupCapabilities::unavailable(e.message),
        };
        let is_root_uid = geteuid().as_raw() == 0;

        let target = if let Some(exp) = explicit_root {
            if exp.exists() {
                match validate_path_under_cgroup2(exp) {
                    Ok(p) => p,
                    Err(e) => return CgroupCapabilities::unavailable(e.message),
                }
            } else if is_root_uid {
                // Walk up ancestors to find the nearest existing directory (matching `ensure_explicit_root_chain`
                // for multi-level uncreated paths like `/sys/fs/cgroup/rsandbox/workers/node-1`).
                let mut ancestor = exp.parent();
                while let Some(a) = ancestor {
                    if a.exists() {
                        break;
                    }
                    ancestor = a.parent();
                }
                match ancestor.map(validate_path_under_cgroup2) {
                    Some(Ok(p)) => p,
                    Some(Err(e)) => return CgroupCapabilities::unavailable(e.message),
                    None => return CgroupCapabilities::unavailable("invalid --cgroup-root"),
                }
            } else {
                return CgroupCapabilities::unavailable(format!(
                    "explicit cgroup root '{}' does not exist",
                    exp.display()
                ));
            }
        } else if is_root_uid {
            let dedicated = mount_root.join("rsandbox");
            if dedicated.is_dir() {
                dedicated
            } else {
                mount_root.clone()
            }
        } else {
            match resolve_rootless_delegated_root(&mount_root, &self_cg) {
                Ok(p) => p,
                Err(e) => return CgroupCapabilities::unavailable(e.message),
            }
        };

        if !is_cgroup_root_writable(&target) {
            return CgroupCapabilities::unavailable(format!(
                "cgroup directory '{}' is not writable by uid {}",
                target.display(),
                geteuid().as_raw()
            ));
        }
        if let Err(e) = check_migration_permission(&self_cg, &target) {
            return CgroupCapabilities::unavailable(e.message);
        }

        // Report controllers delegated to this root (`cgroup.controllers`, intersected with DESIRED_CONTROLLERS).
        let available = read_controllers_set(&target, "cgroup.controllers");
        let controllers = intersect_desired_controllers(&available);
        // Linux marks `cgroup.kill` as CFTYPE_NOT_ON_ROOT, so check `self_cg` when probing root.
        let has_cgroup_kill = target.join("cgroup.kill").exists()
            || (target == mount_root && self_cg.join("cgroup.kill").exists());
        CgroupCapabilities {
            available: true,
            root: Some(target),
            controllers,
            has_cgroup_kill,
            reason: None,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = explicit_root;
        CgroupCapabilities::unavailable("cgroups v2 is only supported on Linux")
    }
}

/// Worker-scoped two-level cgroups v2 manager (`<root>/workers/<node_id>/sandboxes/<sbx>/exec_<id>`).
#[derive(Debug, Clone)]
pub struct WorkerCgroupManager {
    #[cfg(target_os = "linux")]
    root_mgr: CgroupRootManager,
    #[cfg(target_os = "linux")]
    sandboxes_dir: PathBuf,
    capabilities: CgroupCapabilities,
}

impl WorkerCgroupManager {
    /// Initializes the worker's cgroup hierarchy and sweeps any orphaned cgroups from a previous crash.
    pub fn init(
        node_id: &str,
        explicit_root: Option<&Path>,
        worker_mode: CgroupMode,
    ) -> Result<Option<Self>> {
        if worker_mode == CgroupMode::Off {
            return Ok(None);
        }
        #[cfg(target_os = "linux")]
        {
            let res: Result<Self> = (|| {
                let root_mgr = CgroupRootManager::discover_or_open(explicit_root, true)?;
                let (workers_dir, _) = root_mgr.ensure_container_dir(root_mgr.root(), "workers")?;
                let safe_node = sanitize_cgroup_segment(node_id, "worker");
                let (node_dir, _) = root_mgr.ensure_container_dir(&workers_dir, &safe_node)?;
                let (sandboxes_dir, sbx_enabled) =
                    root_mgr.ensure_container_dir(&node_dir, "sandboxes")?;
                let mut capabilities = root_mgr.capabilities();
                capabilities.controllers = intersect_desired_controllers(&sbx_enabled);
                let mgr = Self {
                    root_mgr,
                    sandboxes_dir,
                    capabilities,
                };
                mgr.cleanup_orphaned_sandboxes();
                Ok(mgr)
            })();
            match res {
                Ok(mgr) => Ok(Some(mgr)),
                Err(e) if worker_mode == CgroupMode::Required => Err(e),
                Err(_) => Ok(None),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (node_id, explicit_root);
            if worker_mode == CgroupMode::Required {
                return Err(SandboxError::new(
                    ErrorCode::UnsupportedPlatform,
                    "cgroups v2 required mode is only supported on Linux",
                ));
            }
            Ok(None)
        }
    }

    pub fn capabilities(&self) -> &CgroupCapabilities {
        &self.capabilities
    }

    /// Sweeps any orphaned `exec_*` leaves and sandbox cgroups left behind by a crashed worker.
    pub fn cleanup_orphaned_sandboxes(&self) {
        #[cfg(target_os = "linux")]
        {
            let Ok(entries) = fs::read_dir(&self.sandboxes_dir) else {
                return;
            };
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    teardown_sandbox_cgroup_dir(&entry.path());
                }
            }
        }
    }

    /// Prepares `<worker_sandboxes>/<sandbox_id>` with the sandbox profile's hard limits.
    pub fn prepare_sandbox(
        &self,
        sandbox_id: &str,
        limits: &ResourceLimits,
        effective_mode: CgroupMode,
    ) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            let (dir, _) = self.root_mgr.prepare_sandbox_dir(
                &self.sandboxes_dir,
                sandbox_id,
                limits,
                effective_mode,
            )?;
            Ok(dir)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (sandbox_id, limits, effective_mode);
            Err(SandboxError::new(
                ErrorCode::UnsupportedPlatform,
                "cgroups v2 is only supported on Linux",
            ))
        }
    }

    /// Creates a fresh per-exec leaf directory under `<worker_sandboxes>/<sandbox_id>/exec_<exec_id>`.
    pub fn create_exec_leaf(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        limits: &ResourceLimits,
        effective_mode: CgroupMode,
    ) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            let (sbx_dir, applied) = self.root_mgr.prepare_sandbox_dir(
                &self.sandboxes_dir,
                sandbox_id,
                limits,
                effective_mode,
            )?;
            self.root_mgr
                .create_exec_leaf_dir(&sbx_dir, exec_id, limits, &applied)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (sandbox_id, exec_id, limits, effective_mode);
            Err(SandboxError::new(
                ErrorCode::UnsupportedPlatform,
                "cgroups v2 is only supported on Linux",
            ))
        }
    }

    /// Collects final telemetry from an exec leaf, terminates any stragglers, and removes the leaf.
    pub fn finish_and_remove_exec_leaf(&self, leaf_dir: &Path) -> ExecResourceUsage {
        #[cfg(target_os = "linux")]
        {
            let leaf_avail = read_controllers_set(leaf_dir, "cgroup.controllers");
            let controllers = intersect_desired_controllers(&leaf_avail);
            let mut usage = collect_usage_from_dir(leaf_dir, &controllers);
            // Only mark enforced if the leaf had controllers and actually ran workload or triggered events.
            if usage.cpu_usage_us.is_none()
                && usage.memory_peak_bytes.is_none()
                && usage.pids_peak.is_none()
                && !usage.oom_killed
            {
                usage.cgroup_enforced = false;
            }
            remove_cgroup_dir_retry(leaf_dir);
            usage
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = leaf_dir;
            ExecResourceUsage::default()
        }
    }

    /// Kills any remaining processes inside `<worker_sandboxes>/<sandbox_id>` and removes the directory.
    pub fn remove_sandbox(&self, sandbox_id: &str) {
        #[cfg(target_os = "linux")]
        {
            if validate_identifier(sandbox_id, "sandbox id").is_err() {
                return;
            }
            let sbx_dir = self.sandboxes_dir.join(sandbox_id);
            if sbx_dir.is_dir() {
                teardown_sandbox_cgroup_dir(&sbx_dir);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sandbox_id;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn parse_cgroup_proc_and_stat_files() {
        assert_eq!(
            parse_proc_self_cgroup("0::/user.slice/user-501.slice/rsandbox.service\n"),
            Some("/user.slice/user-501.slice/rsandbox.service".to_string())
        );
        assert_eq!(parse_proc_self_cgroup("0::/\n"), Some("/".to_string()));
        assert_eq!(
            parse_proc_self_cgroup("12:pids:/foo\n0::/bar\n"),
            Some("/bar".to_string())
        );
        assert_eq!(parse_proc_self_cgroup("12:pids:/foo\n"), None);

        let kv = parse_kv_u64_file(
            "usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\nnr_throttled 7\nthrottled_usec 89000\n",
        );
        assert_eq!(kv.get("usage_usec"), Some(&123_456));
        assert_eq!(kv.get("nr_throttled"), Some(&7));
        assert_eq!(kv.get("throttled_usec"), Some(&89_000));

        assert_eq!(parse_single_u64("max\n"), None);
        assert_eq!(parse_single_u64("4194304\n"), Some(4_194_304));
        assert_eq!(format_cpu_max(Some(50_000), 100_000), "50000 100000");
        assert_eq!(format_cpu_max(None, 100_000), "max 100000");
        assert_eq!(
            common_ancestor_path(Path::new("/sys/fs/cgroup/a/b"), Path::new("/sys/fs/cgroup/a/c")),
            PathBuf::from("/sys/fs/cgroup/a")
        );
    }

    #[test]
    fn apply_limits_writes_expected_controls_and_enforces_required_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let writes: RefCell<BTreeMap<String, String>> = RefCell::new(BTreeMap::new());
        let writer = |_dir: &Path, name: &str, val: &str| -> std::io::Result<()> {
            writes.borrow_mut().insert(name.to_string(), val.to_string());
            Ok(())
        };

        let limits = ResourceLimits {
            memory_limit_bytes: Some(64 * 1024 * 1024),
            memory_high_bytes: Some(48 * 1024 * 1024),
            cpu_quota_us: Some(50_000),
            cpu_period_us: 100_000,
            cpu_weight: Some(250),
            pids_max: Some(32),
            cgroup_mode: CgroupMode::Required,
            ..Default::default()
        };

        let all_ctrls: BTreeSet<String> = ["cpu", "memory", "pids"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let applied =
            apply_limits_to_dir_checked(tmp.path(), &limits, &all_ctrls, CgroupMode::Required, &writer)
                .unwrap();
        assert_eq!(applied, all_ctrls);
        let w = writes.borrow();
        assert_eq!(w.get("memory.max").map(String::as_str), Some("67108864"));
        assert_eq!(w.get("memory.high").map(String::as_str), Some("50331648"));
        // Default swap=0 when hard memory limit is set!
        assert_eq!(w.get("memory.swap.max").map(String::as_str), Some("0"));
        assert_eq!(w.get("cpu.max").map(String::as_str), Some("50000 100000"));
        assert_eq!(w.get("cpu.weight").map(String::as_str), Some("250"));
        assert_eq!(w.get("pids.max").map(String::as_str), Some("32"));
        drop(w);

        // Missing `pids` under CgroupMode::Required MUST fail closed!
        let partial: BTreeSet<String> = ["cpu", "memory"].into_iter().map(str::to_string).collect();
        let err = apply_limits_to_dir_checked(
            tmp.path(),
            &limits,
            &partial,
            CgroupMode::Required,
            &writer,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::IsolationFailed);
        assert!(err.message.contains("pids"));

        // Under CgroupMode::Auto, partial controllers succeed gracefully without error.
        let applied_auto =
            apply_limits_to_dir_checked(tmp.path(), &limits, &partial, CgroupMode::Auto, &writer)
                .unwrap();
        assert_eq!(applied_auto, partial);
    }

    #[test]
    fn collect_usage_reads_oom_cpu_memory_and_pids_telemetry() {
        let tmp = tempfile::tempdir().unwrap();
        fs::write(
            tmp.path().join("cpu.stat"),
            "usage_usec 240500\nnr_throttled 12\nthrottled_usec 950000\n",
        )
        .unwrap();
        fs::write(tmp.path().join("memory.peak"), "33554432\n").unwrap();
        fs::write(
            tmp.path().join("memory.events"),
            "low 0\nhigh 3\nmax 1\noom 1\noom_kill 1\noom_group_kill 1\n",
        )
        .unwrap();
        fs::write(tmp.path().join("pids.peak"), "12\n").unwrap();
        fs::write(tmp.path().join("pids.events"), "max 4\n").unwrap();

        let usage = collect_usage_from_dir(
            tmp.path(),
            &["cpu".into(), "memory".into(), "pids".into()],
        );
        assert!(usage.cgroup_enforced);
        assert!(usage.oom_killed);
        assert_eq!(usage.cpu_usage_us, Some(240_500));
        assert_eq!(usage.cpu_nr_throttled, Some(12));
        assert_eq!(usage.cpu_throttled_us, Some(950_000));
        assert_eq!(usage.memory_peak_bytes, Some(33_554_432));
        assert_eq!(usage.pids_peak, Some(12));
        assert_eq!(usage.pids_rejected, Some(4));

        // Empty controller list must report cgroup_enforced = false.
        let unenforced = collect_usage_from_dir(tmp.path(), &[]);
        assert!(!unenforced.cgroup_enforced);
    }

    #[test]
    fn pass6_swap_required_fail_closed_on_permission_and_explicit_missing_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let all_ctrls: BTreeSet<String> = ["memory"].into_iter().map(str::to_string).collect();

        // 1) Implicit default swap=0 under Required mode MUST fail closed on non-NotFound errors (e.g. EACCES).
        let limits_default_swap = ResourceLimits {
            memory_limit_bytes: Some(64 * 1024 * 1024),
            memory_swap_max_bytes: None,
            pids_max: None,
            cgroup_mode: CgroupMode::Required,
            ..Default::default()
        };
        let deny_swap_writer = |_dir: &Path, name: &str, _val: &str| -> std::io::Result<()> {
            if name == "memory.swap.max" {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            } else {
                Ok(())
            }
        };
        let err = apply_limits_to_dir_checked(
            tmp.path(),
            &limits_default_swap,
            &all_ctrls,
            CgroupMode::Required,
            &deny_swap_writer,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::IsolationFailed);
        assert!(err.message.contains("memory.swap.max"));

        // 2) Implicit swap=0 when kernel has no swap accounting (`NotFound`) still succeeds cleanly.
        let not_found_swap_writer = |_dir: &Path, name: &str, _val: &str| -> std::io::Result<()> {
            if name == "memory.swap.max" {
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            } else {
                Ok(())
            }
        };
        assert!(apply_limits_to_dir_checked(
            tmp.path(),
            &limits_default_swap,
            &all_ctrls,
            CgroupMode::Required,
            &not_found_swap_writer,
        )
        .is_ok());

        // 3) Explicitly requested positive swap limit under Required mode MUST fail closed on `NotFound`.
        let limits_pos_swap = ResourceLimits {
            memory_limit_bytes: Some(64 * 1024 * 1024),
            memory_swap_max_bytes: Some(32 * 1024 * 1024),
            pids_max: None,
            cgroup_mode: CgroupMode::Required,
            ..Default::default()
        };
        let err_pos = apply_limits_to_dir_checked(
            tmp.path(),
            &limits_pos_swap,
            &all_ctrls,
            CgroupMode::Required,
            &not_found_swap_writer,
        )
        .unwrap_err();
        assert_eq!(err_pos.code, ErrorCode::IsolationFailed);
    }
}
