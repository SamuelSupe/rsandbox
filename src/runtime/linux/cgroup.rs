//! Linux cgroups v2 hard resource isolation driver (`memory`, `cpu`, `pids`, `cgroup.kill`).

use crate::config::{CgroupMode, ExecResourceUsage, ResourceLimits};
use crate::error::{Result, SandboxError};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const DESIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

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
        Self { available: false, root: None, controllers: Vec::new(), has_cgroup_kill: false, reason: Some(reason.into()) }
    }
}

pub fn parse_proc_self_cgroup(content: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let p = line.trim().strip_prefix("0::")?.trim();
        Some(if p.is_empty() { "/".to_string() } else if p.starts_with('/') { p.to_string() } else { format!("/{p}") })
    })
}

pub fn parse_kv_u64_file(content: &str) -> BTreeMap<String, u64> {
    content.lines().filter_map(|line| {
        let mut parts = line.split_whitespace();
        Some((parts.next()?.to_string(), parts.next()?.parse::<u64>().ok()?))
    }).collect()
}

pub fn parse_single_u64(content: &str) -> Option<u64> {
    let trimmed = content.trim();
    (!trimmed.is_empty() && trimmed != "max").then(|| trimmed.parse::<u64>().ok()).flatten()
}

pub fn format_cpu_max(quota_us: Option<u64>, period_us: u64) -> String {
    quota_us.map_or_else(|| format!("max {period_us}"), |q| format!("{q} {period_us}"))
}

pub fn sanitize_cgroup_segment(raw: &str, fallback: &str) -> String {
    let out: String = raw.chars().take(64)
        .map(|ch| if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') { ch } else { '_' })
        .collect();
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() { fallback.to_string() } else { trimmed.to_string() }
}

pub fn common_ancestor_path(a: &Path, b: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for (ca, cb) in a.components().zip(b.components()) {
        if ca == cb { out.push(ca.as_os_str()); } else { break; }
    }
    if out.as_os_str().is_empty() { PathBuf::from("/") } else { out }
}

pub fn collect_usage_from_dir(dir: &Path, controllers: &[String]) -> ExecResourceUsage {
    let mut usage = ExecResourceUsage { cgroup_enforced: !controllers.is_empty(), controllers: controllers.to_vec(), ..Default::default() };
    #[cfg(target_os = "linux")]
    let dir_fd = linux_imp::open_dir_nofollow(dir).ok();
    #[cfg(target_os = "linux")]
    let read_file = |name: &str| -> std::io::Result<String> {
        let fd = dir_fd.as_ref().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "cgroup dir unavailable"))?;
        linux_imp::read_cgroup_file_at(fd, name)
    };
    #[cfg(not(target_os = "linux"))]
    let read_file = |name: &str| -> std::io::Result<String> { std::fs::read_to_string(dir.join(name)) };

    if let Ok(raw) = read_file("cpu.stat") {
        let kv = parse_kv_u64_file(&raw);
        usage.cpu_usage_us = kv.get("usage_usec").copied();
        usage.cpu_nr_throttled = kv.get("nr_throttled").copied();
        usage.cpu_throttled_us = kv.get("throttled_usec").copied();
    }
    if let Ok(raw) = read_file("memory.peak").or_else(|_| read_file("memory.current")) {
        usage.memory_peak_bytes = parse_single_u64(&raw);
    }
    if let Ok(raw) = read_file("memory.events") {
        let kv = parse_kv_u64_file(&raw);
        usage.oom_killed = kv.get("oom_kill").copied().unwrap_or(0) > 0 || kv.get("oom_group_kill").copied().unwrap_or(0) > 0;
    }
    if let Ok(raw) = read_file("pids.peak") { usage.pids_peak = parse_single_u64(&raw); }
    if let Ok(raw) = read_file("pids.events") { usage.pids_rejected = parse_kv_u64_file(&raw).get("max").copied(); }
    usage
}

pub fn apply_limits_to_dir_checked(
    dir: &Path,
    limits: &ResourceLimits,
    available_controllers: &BTreeSet<String>,
    effective_mode: CgroupMode,
    write_fn: &dyn Fn(&Path, &str, &str) -> std::io::Result<()>,
) -> Result<BTreeSet<String>> {
    limits.validate()?;
    if effective_mode == CgroupMode::Required {
        let missing: Vec<&str> = limits.required_controllers().iter().copied().filter(|c| !available_controllers.contains(*c)).collect();
        if !missing.is_empty() {
            return Err(SandboxError::isolation(format!(
                "cgroups v2 required controllers [{}] are not delegated/enabled under '{}' (available: {:?})",
                missing.join(", "), dir.display(), available_controllers
            )));
        }
    }
    let write_ctrl = |file: &str, val: &str, fail_if_required: bool| -> Result<bool> {
        match write_fn(dir, file, val) {
            Ok(()) => Ok(true),
            Err(e) if effective_mode == CgroupMode::Required && fail_if_required => {
                Err(SandboxError::isolation(format!("failed to write {file}='{val}' in '{}': {e}", dir.display())))
            }
            Err(_) => Ok(false),
        }
    };

    let mut applied = BTreeSet::new();
    let max_or = |v: Option<u64>| v.map_or_else(|| "max".to_string(), |b| b.to_string());
    if available_controllers.contains("memory") {
        if write_ctrl("memory.max", &max_or(limits.memory_limit_bytes), limits.memory_limit_bytes.is_some())? {
            applied.insert("memory".to_string());
        }
        let _ = write_ctrl("memory.high", &max_or(limits.memory_high_bytes), limits.memory_high_bytes.is_some())?;
        let swap_str = match limits.memory_swap_max_bytes {
            Some(v) => v.to_string(),
            None if limits.memory_limit_bytes.is_some() => "0".to_string(),
            None => "max".to_string(),
        };
        if let Err(e) = write_fn(dir, "memory.swap.max", &swap_str) && effective_mode == CgroupMode::Required {
            let fail_closed = if e.kind() == std::io::ErrorKind::NotFound {
                limits.memory_swap_max_bytes.is_some_and(|v| v > 0)
            } else {
                limits.memory_limit_bytes.is_some() || limits.memory_swap_max_bytes.is_some()
            };
            if fail_closed {
                return Err(SandboxError::isolation(format!("failed to write memory.swap.max='{swap_str}' in '{}': {e}", dir.display())));
            }
        }
    }
    if available_controllers.contains("cpu") {
        if write_ctrl("cpu.max", &format_cpu_max(limits.cpu_quota_us, limits.cpu_period_us), limits.cpu_quota_us.is_some())? {
            applied.insert("cpu".to_string());
        }
        if let Some(weight) = limits.cpu_weight {
            if write_ctrl("cpu.weight", &weight.to_string(), true)? { applied.insert("cpu".to_string()); }
        } else {
            let _ = write_fn(dir, "cpu.weight", "100");
        }
    }
    if available_controllers.contains("pids")
        && write_ctrl("pids.max", &max_or(limits.pids_max.map(u64::from)), limits.pids_max.is_some())?
    {
        applied.insert("pids".to_string());
    }
    Ok(applied)
}

#[cfg(target_os = "linux")]
mod linux_imp {
    use super::*;
    use crate::image::validate_identifier;
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::{Pid, geteuid};
    use std::ffi::CString;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
    const CGROUP2_MOUNT_ROOT: &str = "/sys/fs/cgroup";
    static EXEC_LEAF_COUNTER: AtomicU64 = AtomicU64::new(1);
    static CGROUP2_MOUNT_CANON: OnceLock<PathBuf> = OnceLock::new();

    pub(super) fn intersect_desired_controllers(avail: &BTreeSet<String>) -> Vec<String> {
        DESIRED_CONTROLLERS.iter().filter(|c| avail.contains(**c)).map(|c| (*c).to_string()).collect()
    }

    pub(super) fn open_dir_nofollow(path: &Path) -> std::io::Result<OwnedFd> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains NUL"))?;
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { OwnedFd::from_raw_fd(fd) }) }
    }

    fn is_cgroup2_fd(fd: &OwnedFd) -> bool {
        unsafe {
            let mut st: libc::statfs = std::mem::zeroed();
            libc::fstatfs(fd.as_raw_fd(), &mut st) == 0 && (st.f_type as u64) == CGROUP2_SUPER_MAGIC
        }
    }

    fn open_cgroup_file_at(dir_fd: &OwnedFd, name: &str, flags: libc::c_int) -> std::io::Result<fs::File> {
        let c = CString::new(name).map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "name contains NUL"))?;
        let fd = unsafe { libc::openat(dir_fd.as_raw_fd(), c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { Err(std::io::Error::last_os_error()) } else { Ok(unsafe { fs::File::from_raw_fd(fd) }) }
    }

    fn write_cgroup_file_at(dir_fd: &OwnedFd, name: &str, value: &str) -> std::io::Result<()> {
        open_cgroup_file_at(dir_fd, name, libc::O_WRONLY)?.write_all(value.as_bytes())
    }

    fn write_cgroup_file_if_changed_at(dir_fd: &OwnedFd, name: &str, value: &str) -> std::io::Result<()> {
        if read_cgroup_file_at(dir_fd, name).ok().as_deref().map(str::trim) == Some(value) { return Ok(()); }
        write_cgroup_file_at(dir_fd, name, value)
    }

    fn write_cgroup_file(dir: &Path, name: &str, value: &str) -> std::io::Result<()> {
        let dir_fd = open_dir_nofollow(dir)?;
        if !is_cgroup2_fd(&dir_fd) {
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "target directory is not on cgroup2 filesystem"));
        }
        write_cgroup_file_at(&dir_fd, name, value)
    }

    pub(super) fn read_cgroup_file_at(dir_fd: &OwnedFd, name: &str) -> std::io::Result<String> {
        let mut buf = String::new();
        open_cgroup_file_at(dir_fd, name, libc::O_RDONLY)?.take(64 * 1024).read_to_string(&mut buf)?;
        Ok(buf)
    }

    fn path_is_writable_by_euid(path: &Path) -> bool {
        CString::new(path.as_os_str().as_bytes())
            .is_ok_and(|c| unsafe { libc::faccessat(libc::AT_FDCWD, c.as_ptr(), libc::W_OK, libc::AT_EACCESS) == 0 })
    }

    fn is_cgroup_root_writable(path: &Path) -> bool {
        path_is_writable_by_euid(path) && path_is_writable_by_euid(&path.join("cgroup.procs")) && path_is_writable_by_euid(&path.join("cgroup.subtree_control"))
    }

    fn canonical_cgroup2_mount_root() -> Result<PathBuf> {
        if let Some(cached) = CGROUP2_MOUNT_CANON.get() { return Ok(cached.clone()); }
        let canon = fs::canonicalize(CGROUP2_MOUNT_ROOT)
            .map_err(|e| SandboxError::isolation(format!("cgroups v2 mount root '{CGROUP2_MOUNT_ROOT}' unavailable: {e}")))?;
        let _ = CGROUP2_MOUNT_CANON.set(canon.clone());
        Ok(canon)
    }

    fn open_validated_cgroup2_dir(path: &Path) -> Result<(PathBuf, OwnedFd)> {
        if path.as_os_str().as_bytes().contains(&0) { return Err(SandboxError::invalid_arg("cgroup path contains NUL")); }
        let mount_root = canonical_cgroup2_mount_root()?;
        let canon = fs::canonicalize(path).map_err(|e| SandboxError::isolation(format!("cgroup path '{}' cannot be resolved: {e}", path.display())))?;
        if !canon.starts_with(&mount_root) {
            return Err(SandboxError::path_escape(format!("cgroup path '{}' escapes '{CGROUP2_MOUNT_ROOT}'", path.display())));
        }
        let dir_fd = open_dir_nofollow(&canon).map_err(|e| SandboxError::isolation(format!("open cgroup dir '{}' failed: {e}", canon.display())))?;
        if !is_cgroup2_fd(&dir_fd) {
            return Err(SandboxError::isolation(format!("path '{}' is not on a unified cgroups v2 filesystem (CGROUP2_SUPER_MAGIC)", canon.display())));
        }
        Ok((canon, dir_fd))
    }

    fn validate_path_under_cgroup2(path: &Path) -> Result<PathBuf> { open_validated_cgroup2_dir(path).map(|(c, _)| c) }

    fn current_process_cgroup_path() -> Result<PathBuf> {
        let raw = fs::read_to_string("/proc/self/cgroup").map_err(|e| SandboxError::isolation(format!("failed to read /proc/self/cgroup: {e}")))?;
        let rel = parse_proc_self_cgroup(&raw).ok_or_else(|| SandboxError::isolation("cgroups v2 unified hierarchy ('0::') not found in /proc/self/cgroup"))?;
        validate_path_under_cgroup2(&Path::new(CGROUP2_MOUNT_ROOT).join(rel.trim_start_matches('/')))
    }

    fn read_controllers_set_fd(dir_fd: &OwnedFd, filename: &str) -> BTreeSet<String> {
        read_cgroup_file_at(dir_fd, filename).map(|r| r.split_whitespace().map(str::to_string).collect()).unwrap_or_default()
    }

    pub(super) fn read_controllers_set(dir: &Path, filename: &str) -> BTreeSet<String> {
        open_dir_nofollow(dir).ok().filter(is_cgroup2_fd).map(|fd| read_controllers_set_fd(&fd, filename)).unwrap_or_default()
    }

    fn enable_subtree_controllers_fd(dir_fd: &OwnedFd, desired: &[&str]) -> BTreeSet<String> {
        let (available, enabled) = (read_controllers_set_fd(dir_fd, "cgroup.controllers"), read_controllers_set_fd(dir_fd, "cgroup.subtree_control"));
        let mut changed = false;
        for &ctrl in desired {
            if !enabled.contains(ctrl) && available.contains(ctrl) && write_cgroup_file_at(dir_fd, "cgroup.subtree_control", &format!("+{ctrl}")).is_ok() {
                changed = true;
            }
        }
        if changed { read_controllers_set_fd(dir_fd, "cgroup.subtree_control") } else { enabled }
    }

    fn check_migration_permission(self_cg: &Path, target_root: &Path) -> Result<()> {
        let anc_procs = common_ancestor_path(self_cg, target_root).join("cgroup.procs");
        if !path_is_writable_by_euid(&anc_procs) {
            return Err(SandboxError::isolation(format!(
                "cannot migrate sandbox processes from '{}' into '{}': common ancestor '{}' is not writable by uid {} \
                 (start rsandbox/rsandboxd inside a delegated cgroup, e.g. systemd Delegate=yes or DelegateSubgroup=supervisor)",
                self_cg.display(), target_root.display(), anc_procs.display(), geteuid().as_raw()
            )));
        }
        Ok(())
    }

    fn resolve_rootless_delegated_root(mount_root: &Path, self_cg: &Path) -> Result<PathBuf> {
        let mut chosen = self_cg.to_path_buf();
        if chosen.file_name().and_then(|s| s.to_str()) == Some("supervisor")
            && let Some(parent) = chosen.parent()
            && parent != mount_root && parent.starts_with(mount_root) && is_cgroup_root_writable(parent)
        {
            chosen = parent.to_path_buf();
        }
        if chosen == mount_root {
            return Err(SandboxError::isolation("rootless cgroups v2 requires a delegated non-root cgroup subtree (systemd Delegate=yes)"));
        }
        Ok(chosen)
    }

    fn ensure_explicit_root_chain(mount_root: &Path, target: &Path) -> Result<(PathBuf, OwnedFd)> {
        let (mut missing, mut existing) = (Vec::new(), target.to_path_buf());
        while !existing.exists() {
            let (Some(name), Some(parent)) = (existing.file_name(), existing.parent()) else { break };
            missing.push(name.to_os_string());
            existing = parent.to_path_buf();
        }
        let (mut cur_path, mut cur_fd) = open_validated_cgroup2_dir(&existing)?;
        if !cur_path.starts_with(mount_root) {
            return Err(SandboxError::path_escape(format!("cgroup path '{}' escapes '{CGROUP2_MOUNT_ROOT}'", target.display())));
        }
        for seg in missing.into_iter().rev() {
            let _ = enable_subtree_controllers_fd(&cur_fd, &DESIRED_CONTROLLERS);
            let next = cur_path.join(&seg);
            match fs::create_dir(&next) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(SandboxError::isolation(format!("create cgroup directory '{}' failed: {e}", next.display()))),
            }
            (cur_path, cur_fd) = open_validated_cgroup2_dir(&next)?;
        }
        if cur_path != mount_root && let Some(parent) = cur_path.parent() && let Ok((_, pfd)) = open_validated_cgroup2_dir(parent) {
            let _ = enable_subtree_controllers_fd(&pfd, &DESIRED_CONTROLLERS);
        }
        Ok((cur_path, cur_fd))
    }

    fn ensure_cgroup_dir(parent: &Path, child: &str, allow_existing: bool) -> std::io::Result<(PathBuf, OwnedFd)> {
        let dir = parent.join(child);
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if allow_existing && e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        open_validated_cgroup2_dir(&dir).map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.message))
    }

    pub(super) fn teardown_sandbox_cgroup_dir(sbx_dir: &Path) {
        if let Ok(entries) = fs::read_dir(sbx_dir) {
            for entry in entries.flatten().filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir())) {
                kill_cgroup_dir(&entry.path());
                remove_cgroup_dir_retry(&entry.path());
            }
        }
        kill_cgroup_dir(sbx_dir);
        remove_cgroup_dir_retry(sbx_dir);
    }

    #[derive(Debug, Clone)]
    pub struct CgroupRootManager {
        root: PathBuf,
        enabled_controllers: BTreeSet<String>,
        has_cgroup_kill: bool,
    }

    impl CgroupRootManager {
        pub fn discover_or_open(explicit_root: Option<&Path>, move_self_to_supervisor: bool) -> Result<Self> {
            let (mount_root, _) = open_validated_cgroup2_dir(Path::new(CGROUP2_MOUNT_ROOT))?;
            let (self_cg, is_root_uid) = (current_process_cgroup_path()?, geteuid().as_raw() == 0);
            let (root, root_fd) = if let Some(exp) = explicit_root {
                if is_root_uid { ensure_explicit_root_chain(&mount_root, exp)? } else { open_validated_cgroup2_dir(exp)? }
            } else if is_root_uid {
                ensure_explicit_root_chain(&mount_root, &mount_root.join("rsandbox"))?
            } else {
                open_validated_cgroup2_dir(&resolve_rootless_delegated_root(&mount_root, &self_cg)?)?
            };
            if !is_cgroup_root_writable(&root) {
                return Err(SandboxError::isolation(format!("cgroup root '{}' is not writable by uid {}", root.display(), geteuid().as_raw())));
            }
            check_migration_permission(&self_cg, &root)?;

            let mut enabled = enable_subtree_controllers_fd(&root_fd, &DESIRED_CONTROLLERS);
            let available_at_root = read_controllers_set_fd(&root_fd, "cgroup.controllers");
            if DESIRED_CONTROLLERS.iter().any(|c| available_at_root.contains(*c) && !enabled.contains(*c))
                && move_self_to_supervisor && self_cg == root
                && let Ok((_, sup_fd)) = ensure_cgroup_dir(&root, "supervisor", true)
                && write_cgroup_file_at(&sup_fd, "cgroup.procs", &std::process::id().to_string()).is_ok()
            {
                enabled = enable_subtree_controllers_fd(&root_fd, &DESIRED_CONTROLLERS);
            }
            let has_cgroup_kill = root.join("cgroup.kill").exists() || (root == mount_root && self_cg.join("cgroup.kill").exists());
            Ok(Self { root, enabled_controllers: enabled, has_cgroup_kill })
        }

        pub fn root(&self) -> &Path { &self.root }
        pub fn enabled_controllers(&self) -> &BTreeSet<String> { &self.enabled_controllers }
        pub fn controllers_vec(&self) -> Vec<String> { self.enabled_controllers.iter().cloned().collect() }
        pub fn has_cgroup_kill(&self) -> bool { self.has_cgroup_kill }
        pub fn capabilities(&self) -> CgroupCapabilities {
            CgroupCapabilities { available: true, root: Some(self.root.clone()), controllers: self.controllers_vec(), has_cgroup_kill: self.has_cgroup_kill, reason: None }
        }

        pub(super) fn ensure_container_dir(&self, parent: &Path, child: &str) -> Result<(PathBuf, BTreeSet<String>)> {
            let (valid, dir_fd) = ensure_cgroup_dir(parent, child, true)
                .map_err(|e| SandboxError::isolation(format!("create cgroup directory '{}' failed: {e}", parent.join(child).display())))?;
            Ok((valid, enable_subtree_controllers_fd(&dir_fd, &DESIRED_CONTROLLERS)))
        }

        pub fn prepare_sandbox_dir(
            &self,
            sandboxes_parent: &Path,
            sandbox_id: &str,
            limits: &ResourceLimits,
            effective_mode: CgroupMode,
        ) -> Result<(PathBuf, BTreeSet<String>)> {
            validate_identifier(sandbox_id, "sandbox id")?;
            let (sbx_dir, sbx_fd) = ensure_cgroup_dir(sandboxes_parent, sandbox_id, true)
                .map_err(|e| SandboxError::isolation(format!("create sandbox cgroup '{}' failed: {e}", sandboxes_parent.join(sandbox_id).display())))?;
            let avail = read_controllers_set_fd(&sbx_fd, "cgroup.controllers");
            let write_at = |_: &Path, name: &str, val: &str| write_cgroup_file_if_changed_at(&sbx_fd, name, val);
            let applied = apply_limits_to_dir_checked(&sbx_dir, limits, &avail, effective_mode, &write_at)?;
            let _ = enable_subtree_controllers_fd(&sbx_fd, &DESIRED_CONTROLLERS);
            Ok((sbx_dir, applied))
        }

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
                    leaf_name = format!("exec_{}_{}", &safe_tag[..safe_tag.len().min(48)], EXEC_LEAF_COUNTER.fetch_add(1, Ordering::Relaxed));
                    ensure_cgroup_dir(sbx_dir, &leaf_name, false)
                        .map_err(|err| SandboxError::isolation(format!("create exec cgroup leaf '{}' failed: {err}", sbx_dir.join(&leaf_name).display())))?
                }
                Err(e) => return Err(SandboxError::isolation(format!("create exec cgroup leaf '{}' failed: {e}", sbx_dir.join(&leaf_name).display()))),
            };
            if applied_controllers.contains("memory") { let _ = write_cgroup_file_at(&leaf_fd, "memory.oom.group", "1"); }
            if applied_controllers.contains("cpu") && limits.cpu_quota_us.is_some() {
                let _ = write_cgroup_file_at(&leaf_fd, "cpu.max", &format_cpu_max(limits.cpu_quota_us, limits.cpu_period_us));
            }
            if applied_controllers.contains("pids") && let Some(p) = limits.pids_max {
                let _ = write_cgroup_file_at(&leaf_fd, "pids.max", &p.to_string());
            }
            Ok(leaf)
        }
    }

    pub struct ExecCgroupLease {
        leaf_dir: PathBuf,
        sandbox_dir: Option<PathBuf>,
        owns_leaf: bool,
        owns_sandbox_if_empty: bool,
        applied_controllers: Vec<String>,
        memory_enforced: bool,
        attached: bool,
    }

    impl ExecCgroupLease {
        pub fn prepare(
            sandbox_id: &str,
            limits: &ResourceLimits,
            explicit_root: Option<&Path>,
            external_leaf: Option<&Path>,
            mode_override: Option<CgroupMode>,
        ) -> Result<Option<Self>> {
            let effective_mode = mode_override.unwrap_or(limits.cgroup_mode);
            if effective_mode == CgroupMode::Off { return Ok(None); }
            let res: Result<Self> = if let Some(leaf_raw) = external_leaf {
                (|| {
                    let (leaf, leaf_fd) = open_validated_cgroup2_dir(leaf_raw)?;
                    if !path_is_writable_by_euid(&leaf.join("cgroup.procs")) {
                        return Err(SandboxError::isolation(format!("external cgroup leaf '{}/cgroup.procs' is not writable by uid {}", leaf.display(), geteuid().as_raw())));
                    }
                    check_migration_permission(&current_process_cgroup_path()?, &leaf)?;
                    let leaf_avail = read_controllers_set_fd(&leaf_fd, "cgroup.controllers");
                    if effective_mode == CgroupMode::Required {
                        let missing: Vec<&str> = limits.required_controllers().iter().copied().filter(|c| !leaf_avail.contains(*c)).collect();
                        if !missing.is_empty() {
                            return Err(SandboxError::isolation(format!("external cgroup leaf '{}' lacks required controllers [{}]", leaf.display(), missing.join(", "))));
                        }
                    }
                    let has_finite_mem_cap = leaf_avail.contains("memory")
                        && (read_cgroup_file_at(&leaf_fd, "memory.max").ok().and_then(|s| parse_single_u64(&s)).is_some()
                            || leaf.parent().and_then(|p| open_validated_cgroup2_dir(p).ok())
                                .and_then(|(_, pfd)| read_cgroup_file_at(&pfd, "memory.max").ok())
                                .and_then(|s| parse_single_u64(&s)).is_some());
                    if leaf_avail.contains("memory") { let _ = write_cgroup_file_at(&leaf_fd, "memory.oom.group", "1"); }
                    Ok(Self {
                        leaf_dir: leaf, sandbox_dir: None, owns_leaf: false, owns_sandbox_if_empty: false,
                        applied_controllers: intersect_desired_controllers(&leaf_avail),
                        memory_enforced: has_finite_mem_cap && limits.memory_limit_bytes.is_some(), attached: false,
                    })
                })()
            } else {
                (|| {
                    let mgr = CgroupRootManager::discover_or_open(explicit_root, true)?;
                    let (sandboxes_dir, _) = mgr.ensure_container_dir(mgr.root(), "sandboxes")?;
                    let mut last_err = None;
                    for _ in 0..3 {
                        let (sbx_dir, applied) = mgr.prepare_sandbox_dir(&sandboxes_dir, sandbox_id, limits, effective_mode)?;
                        let tag = format!("{}_{}", std::process::id(), EXEC_LEAF_COUNTER.fetch_add(1, Ordering::Relaxed));
                        match mgr.create_exec_leaf_dir(&sbx_dir, &tag, limits, &applied) {
                            Ok(leaf_dir) => return Ok(Self {
                                leaf_dir, sandbox_dir: Some(sbx_dir), owns_leaf: true, owns_sandbox_if_empty: true,
                                applied_controllers: intersect_desired_controllers(&applied),
                                memory_enforced: applied.contains("memory") && limits.memory_limit_bytes.is_some(), attached: false,
                            }),
                            Err(e) if e.message.contains("No such file or directory") => last_err = Some(e),
                            Err(e) => return Err(e),
                        }
                    }
                    Err(last_err.unwrap_or_else(|| SandboxError::isolation("exhausted retries creating standalone exec cgroup leaf")))
                })()
            };
            match res {
                Ok(lease) => Ok(Some(lease)),
                Err(e) if effective_mode == CgroupMode::Required => Err(e),
                Err(_) => Ok(None),
            }
        }

        pub fn leaf_dir(&self) -> &Path { &self.leaf_dir }
        pub fn memory_enforced(&self) -> bool { self.attached && self.memory_enforced }
        pub fn is_attached(&self) -> bool { self.attached }

        pub fn attach_pid(&mut self, pid: Pid) -> Result<()> {
            write_cgroup_file(&self.leaf_dir, "cgroup.procs", &pid.as_raw().to_string())
                .map_err(|e| SandboxError::isolation(format!("failed to attach pid {} to cgroup '{}': {e}", pid.as_raw(), self.leaf_dir.display())))?;
            self.attached = true;
            Ok(())
        }
        pub fn kill_all(&self) { kill_cgroup_dir(&self.leaf_dir); }
        pub fn collect_usage(&self) -> ExecResourceUsage {
            if !self.attached { ExecResourceUsage { cgroup_enforced: false, ..Default::default() } }
            else { collect_usage_from_dir(&self.leaf_dir, &self.applied_controllers) }
        }
        pub fn cleanup(&mut self) {
            if self.owns_leaf { remove_cgroup_dir_retry(&self.leaf_dir); self.owns_leaf = false; }
            if self.owns_sandbox_if_empty && let Some(ref sbx_dir) = self.sandbox_dir {
                let _ = fs::remove_dir(sbx_dir);
                self.owns_sandbox_if_empty = false;
            }
        }
    }

    impl Drop for ExecCgroupLease { fn drop(&mut self) { self.cleanup(); } }

    pub fn kill_cgroup_dir(dir: &Path) {
        let Ok(dir_fd) = open_dir_nofollow(dir) else { return };
        if !is_cgroup2_fd(&dir_fd) || write_cgroup_file_at(&dir_fd, "cgroup.kill", "1").is_ok() { return; }
        let froze = write_cgroup_file_at(&dir_fd, "cgroup.freeze", "1").is_ok();
        for _ in 0..10 {
            let Ok(raw) = read_cgroup_file_at(&dir_fd, "cgroup.procs") else { break };
            let mut any = false;
            for pid_raw in raw.lines().filter_map(|l| l.trim().parse::<i32>().ok()).filter(|&p| p > 0) {
                any = true;
                let _ = kill(Pid::from_raw(pid_raw), Signal::SIGKILL);
            }
            if !any { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        if froze { let _ = write_cgroup_file_at(&dir_fd, "cgroup.freeze", "0"); }
    }

    pub fn remove_cgroup_dir_retry(dir: &Path) {
        for (idx, delay_ms) in [0u64, 2, 5, 10, 20, 40, 60, 60].into_iter().enumerate() {
            if delay_ms > 0 { std::thread::sleep(Duration::from_millis(delay_ms)); }
            match fs::remove_dir(dir) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) if idx == 0 || idx == 3 => kill_cgroup_dir(dir),
                Err(_) => {}
            }
        }
    }

    pub(super) fn detect_capabilities_linux(explicit_root: Option<&Path>) -> CgroupCapabilities {
        let res = (|| -> Result<CgroupCapabilities> {
            let (mount_root, self_cg, is_root_uid) = (
                validate_path_under_cgroup2(Path::new(CGROUP2_MOUNT_ROOT))?,
                current_process_cgroup_path()?,
                geteuid().as_raw() == 0,
            );
            let target = if let Some(exp) = explicit_root {
                if exp.exists() { validate_path_under_cgroup2(exp)? }
                else if is_root_uid {
                    let mut anc = exp.parent();
                    while let Some(a) = anc { if a.exists() { break; } anc = a.parent(); }
                    validate_path_under_cgroup2(anc.ok_or_else(|| SandboxError::isolation("invalid --cgroup-root"))?)?
                } else {
                    return Err(SandboxError::isolation(format!("explicit cgroup root '{}' does not exist", exp.display())));
                }
            } else if is_root_uid {
                let dedicated = mount_root.join("rsandbox");
                if dedicated.is_dir() { dedicated } else { mount_root.clone() }
            } else {
                resolve_rootless_delegated_root(&mount_root, &self_cg)?
            };
            if !is_cgroup_root_writable(&target) {
                return Err(SandboxError::isolation(format!("cgroup directory '{}' is not writable by uid {}", target.display(), geteuid().as_raw())));
            }
            check_migration_permission(&self_cg, &target)?;
            let controllers = intersect_desired_controllers(&read_controllers_set(&target, "cgroup.controllers"));
            let has_cgroup_kill = target.join("cgroup.kill").exists() || (target == mount_root && self_cg.join("cgroup.kill").exists());
            Ok(CgroupCapabilities { available: true, root: Some(target), controllers, has_cgroup_kill, reason: None })
        })();
        res.unwrap_or_else(|e| CgroupCapabilities::unavailable(e.message))
    }
}

#[cfg(target_os = "linux")]
pub use linux_imp::{CgroupRootManager, ExecCgroupLease, kill_cgroup_dir, remove_cgroup_dir_retry};
#[cfg(not(target_os = "linux"))]
pub fn kill_cgroup_dir(_dir: &Path) {}
#[cfg(not(target_os = "linux"))]
pub fn remove_cgroup_dir_retry(_dir: &Path) {}

pub fn detect_capabilities(explicit_root: Option<&Path>) -> CgroupCapabilities {
    #[cfg(target_os = "linux")]
    { linux_imp::detect_capabilities_linux(explicit_root) }
    #[cfg(not(target_os = "linux"))]
    { let _ = explicit_root; CgroupCapabilities::unavailable("cgroups v2 is only supported on Linux") }
}

#[derive(Debug, Clone)]
pub struct WorkerCgroupManager {
    #[cfg(target_os = "linux")]
    root_mgr: CgroupRootManager,
    #[cfg(target_os = "linux")]
    sandboxes_dir: PathBuf,
    capabilities: CgroupCapabilities,
}

impl WorkerCgroupManager {
    pub fn init(node_id: &str, explicit_root: Option<&Path>, worker_mode: CgroupMode) -> Result<Option<Self>> {
        if worker_mode == CgroupMode::Off { return Ok(None); }
        #[cfg(target_os = "linux")]
        {
            let res: Result<Self> = (|| {
                let root_mgr = CgroupRootManager::discover_or_open(explicit_root, true)?;
                let (workers_dir, _) = root_mgr.ensure_container_dir(root_mgr.root(), "workers")?;
                let (node_dir, _) = root_mgr.ensure_container_dir(&workers_dir, &sanitize_cgroup_segment(node_id, "worker"))?;
                let (sandboxes_dir, sbx_enabled) = root_mgr.ensure_container_dir(&node_dir, "sandboxes")?;
                let mut capabilities = root_mgr.capabilities();
                capabilities.controllers = linux_imp::intersect_desired_controllers(&sbx_enabled);
                let mgr = Self { root_mgr, sandboxes_dir, capabilities };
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
                return Err(SandboxError::unsupported("cgroups v2 required mode is only supported on Linux"));
            }
            Ok(None)
        }
    }

    pub fn capabilities(&self) -> &CgroupCapabilities { &self.capabilities }

    pub fn cleanup_orphaned_sandboxes(&self) {
        #[cfg(target_os = "linux")]
        if let Ok(entries) = std::fs::read_dir(&self.sandboxes_dir) {
            for entry in entries.flatten().filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir())) {
                linux_imp::teardown_sandbox_cgroup_dir(&entry.path());
            }
        }
    }

    pub fn prepare_sandbox(&self, sandbox_id: &str, limits: &ResourceLimits, effective_mode: CgroupMode) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        { Ok(self.root_mgr.prepare_sandbox_dir(&self.sandboxes_dir, sandbox_id, limits, effective_mode)?.0) }
        #[cfg(not(target_os = "linux"))]
        { let _ = (sandbox_id, limits, effective_mode); Err(SandboxError::unsupported("cgroups v2 is only supported on Linux")) }
    }

    pub fn create_exec_leaf(&self, sandbox_id: &str, exec_id: &str, limits: &ResourceLimits, effective_mode: CgroupMode) -> Result<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            let (sbx_dir, applied) = self.root_mgr.prepare_sandbox_dir(&self.sandboxes_dir, sandbox_id, limits, effective_mode)?;
            self.root_mgr.create_exec_leaf_dir(&sbx_dir, exec_id, limits, &applied)
        }
        #[cfg(not(target_os = "linux"))]
        { let _ = (sandbox_id, exec_id, limits, effective_mode); Err(SandboxError::unsupported("cgroups v2 is only supported on Linux")) }
    }

    pub fn finish_and_remove_exec_leaf(&self, leaf_dir: &Path) -> ExecResourceUsage {
        #[cfg(target_os = "linux")]
        {
            let controllers = linux_imp::intersect_desired_controllers(&linux_imp::read_controllers_set(leaf_dir, "cgroup.controllers"));
            let mut usage = collect_usage_from_dir(leaf_dir, &controllers);
            if usage.cpu_usage_us.is_none() && usage.memory_peak_bytes.is_none() && usage.pids_peak.is_none() && !usage.oom_killed {
                usage.cgroup_enforced = false;
            }
            remove_cgroup_dir_retry(leaf_dir);
            usage
        }
        #[cfg(not(target_os = "linux"))]
        { let _ = leaf_dir; ExecResourceUsage::default() }
    }

    pub fn remove_sandbox(&self, sandbox_id: &str) {
        #[cfg(target_os = "linux")]
        if crate::image::validate_identifier(sandbox_id, "sandbox id").is_ok() {
            let sbx_dir = self.sandboxes_dir.join(sandbox_id);
            if sbx_dir.is_dir() { linux_imp::teardown_sandbox_cgroup_dir(&sbx_dir); }
        }
        #[cfg(not(target_os = "linux"))]
        { let _ = sandbox_id; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use std::cell::RefCell;

    #[test]
    fn parse_cgroup_proc_and_stat_files() {
        assert_eq!(parse_proc_self_cgroup("0::/user.slice/user-501.slice/rsandbox.service\n"), Some("/user.slice/user-501.slice/rsandbox.service".to_string()));
        assert_eq!(parse_proc_self_cgroup("0::/\n"), Some("/".to_string()));
        assert_eq!(parse_proc_self_cgroup("12:pids:/foo\n0::/bar\n"), Some("/bar".to_string()));
        assert_eq!(parse_proc_self_cgroup("12:pids:/foo\n"), None);
        let kv = parse_kv_u64_file("usage_usec 123456\nuser_usec 100000\nsystem_usec 23456\nnr_throttled 7\nthrottled_usec 89000\n");
        assert_eq!((kv.get("usage_usec"), kv.get("nr_throttled"), kv.get("throttled_usec")), (Some(&123_456), Some(&7), Some(&89_000)));
        assert_eq!((parse_single_u64("max\n"), parse_single_u64("4194304\n")), (None, Some(4_194_304)));
        assert_eq!((format_cpu_max(Some(50_000), 100_000), format_cpu_max(None, 100_000)), ("50000 100000".into(), "max 100000".into()));
        assert_eq!(common_ancestor_path(Path::new("/sys/fs/cgroup/a/b"), Path::new("/sys/fs/cgroup/a/c")), PathBuf::from("/sys/fs/cgroup/a"));
    }

    #[test]
    fn apply_limits_writes_expected_controls_and_enforces_required_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let writes: RefCell<BTreeMap<String, String>> = RefCell::new(BTreeMap::new());
        let writer = |_: &Path, name: &str, val: &str| { writes.borrow_mut().insert(name.to_string(), val.to_string()); Ok(()) };
        let limits = ResourceLimits {
            memory_limit_bytes: Some(64 * 1024 * 1024), memory_high_bytes: Some(48 * 1024 * 1024),
            cpu_quota_us: Some(50_000), cpu_period_us: 100_000, cpu_weight: Some(250), pids_max: Some(32),
            cgroup_mode: CgroupMode::Required, ..Default::default()
        };
        let all_ctrls: BTreeSet<String> = ["cpu", "memory", "pids"].into_iter().map(str::to_string).collect();
        assert_eq!(apply_limits_to_dir_checked(tmp.path(), &limits, &all_ctrls, CgroupMode::Required, &writer).unwrap(), all_ctrls);
        {
            let w = writes.borrow();
            for (k, v) in [("memory.max", "67108864"), ("memory.high", "50331648"), ("memory.swap.max", "0"), ("cpu.max", "50000 100000"), ("cpu.weight", "250"), ("pids.max", "32")] {
                assert_eq!(w.get(k).map(String::as_str), Some(v));
            }
        }
        let partial: BTreeSet<String> = ["cpu", "memory"].into_iter().map(str::to_string).collect();
        let err = apply_limits_to_dir_checked(tmp.path(), &limits, &partial, CgroupMode::Required, &writer).unwrap_err();
        assert_eq!(err.code, ErrorCode::IsolationFailed);
        assert!(err.message.contains("pids"));
        assert_eq!(apply_limits_to_dir_checked(tmp.path(), &limits, &partial, CgroupMode::Auto, &writer).unwrap(), partial);
    }

    #[test]
    fn collect_usage_reads_oom_cpu_memory_and_pids_telemetry() {
        let tmp = tempfile::tempdir().unwrap();
        for (f, body) in [
            ("cpu.stat", "usage_usec 240500\nnr_throttled 12\nthrottled_usec 950000\n"),
            ("memory.peak", "33554432\n"),
            ("memory.events", "low 0\nhigh 3\nmax 1\noom 1\noom_kill 1\noom_group_kill 1\n"),
            ("pids.peak", "12\n"),
            ("pids.events", "max 4\n"),
        ] { std::fs::write(tmp.path().join(f), body).unwrap(); }
        let usage = collect_usage_from_dir(tmp.path(), &["cpu".into(), "memory".into(), "pids".into()]);
        assert!(usage.cgroup_enforced && usage.oom_killed);
        assert_eq!((usage.cpu_usage_us, usage.cpu_nr_throttled, usage.cpu_throttled_us), (Some(240_500), Some(12), Some(950_000)));
        assert_eq!((usage.memory_peak_bytes, usage.pids_peak, usage.pids_rejected), (Some(33_554_432), Some(12), Some(4)));
        assert!(!collect_usage_from_dir(tmp.path(), &[]).cgroup_enforced);
    }

    #[test]
    fn pass6_swap_required_fail_closed_on_permission_and_explicit_missing_swap() {
        let tmp = tempfile::tempdir().unwrap();
        let all_ctrls: BTreeSet<String> = ["memory"].into_iter().map(str::to_string).collect();
        let limits_default_swap = ResourceLimits {
            memory_limit_bytes: Some(64 * 1024 * 1024), memory_swap_max_bytes: None, pids_max: None,
            cgroup_mode: CgroupMode::Required, ..Default::default()
        };
        let deny_swap = |_: &Path, name: &str, _: &str| if name == "memory.swap.max" { Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)) } else { Ok(()) };
        let err = apply_limits_to_dir_checked(tmp.path(), &limits_default_swap, &all_ctrls, CgroupMode::Required, &deny_swap).unwrap_err();
        assert_eq!(err.code, ErrorCode::IsolationFailed);
        assert!(err.message.contains("memory.swap.max"));

        let not_found_swap = |_: &Path, name: &str, _: &str| if name == "memory.swap.max" { Err(std::io::Error::from(std::io::ErrorKind::NotFound)) } else { Ok(()) };
        assert!(apply_limits_to_dir_checked(tmp.path(), &limits_default_swap, &all_ctrls, CgroupMode::Required, &not_found_swap).is_ok());

        let limits_pos_swap = ResourceLimits { memory_swap_max_bytes: Some(32 * 1024 * 1024), ..limits_default_swap };
        assert_eq!(apply_limits_to_dir_checked(tmp.path(), &limits_pos_swap, &all_ctrls, CgroupMode::Required, &not_found_swap).unwrap_err().code, ErrorCode::IsolationFailed);
    }
}
