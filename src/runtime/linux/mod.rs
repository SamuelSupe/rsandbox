pub mod cgroup;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod rlimit;
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod userns;

/// Canonical read-only system library directories (deepest-first for mount locking so usrmerge
/// symlinks `/lib* -> usr/lib*` resolve into already-locked directories).
pub const LOCKED_RO_LIB_REL_DIRS: &[&str] = &[
    "usr/local/lib64", "usr/local/lib", "usr/lib64", "usr/lib", "usr/libexec", "lib64", "lib",
];

/// Canonical absolute read-only system library prefixes enforced by `caller_id` and `mount`/`landlock`.
pub const LOCKED_RO_LIB_PREFIXES: &[&str] = &[
    "/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/local/lib", "/usr/local/lib64",
];

/// Top-level `/etc` entries excluded from Landlock RW and locked/masked RO under `lock_system_trees`.
pub const LOCKED_ETC_STATIC_ENTRIES: &[&str] = &[
    "ssl", "pki", "ld.so.preload", "ld.so.cache", "ld.so.conf", "ld.so.conf.d",
];

pub fn is_locked_etc_entry(entry_name: &str, extra_locked_paths: &[String]) -> bool {
    LOCKED_ETC_STATIC_ENTRIES.contains(&entry_name)
        || (entry_name.starts_with("ld-musl-") && entry_name.ends_with(".path"))
        || extra_locked_paths.iter().any(|p| p.strip_prefix("etc/") == Some(entry_name))
}

/// Dynamic linker preload/musl search-path masks generalized to the target CPU architecture.
pub fn default_ld_mask_files_for_arch(arch: &str) -> Vec<String> {
    let mut out = vec!["etc/ld.so.preload".to_string()];
    let musl_arch = match arch {
        "arm" => "armhf",
        "powerpc64" => "powerpc64le",
        other => other,
    };
    for a in [musl_arch, arch, "x86_64", "aarch64"] {
        let rel = format!("etc/ld-musl-{a}.path");
        if !out.contains(&rel) {
            out.push(rel);
        }
    }
    out
}

/// Unescapes `/proc/*/mountinfo` octal path escape sequences (e.g. `\040` -> `' '`).
pub fn unescape_mountinfo_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            out.push(((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Formats Linux `tmpfs` mount options for encrypted workspace/upper/volume mounts.
/// `storage_quota_bytes == 0` denotes an unlimited quota (`"mode=0700"`, delegating to kernel default).
pub fn format_encrypted_tmpfs_opts(storage_quota_bytes: u64, multiplier: u64) -> String {
    if storage_quota_bytes == 0 {
        "mode=0700".to_string()
    } else {
        let mult = multiplier.max(1);
        let min_bytes = (1024 * 1024u64).saturating_mul(mult);
        let size = storage_quota_bytes.saturating_mul(mult).max(min_bytes);
        format!("size={size},mode=0700")
    }
}

/// Canonical trusted read-only binary directories for `--allow-cmds`, derived strictly from
/// creation-time `cfg.env["PATH"]` (sanitized) plus `STANDARD_SYSTEM_BIN_DIRS` — never mutable
/// per-exec `extra_env["PATH"]`.
pub fn allow_cmds_trusted_bin_dirs(cfg: &crate::config::SandboxConfig) -> Vec<String> {
    let mut dirs = Vec::new();
    if let Some(path_env) = cfg.env.get("PATH") {
        for extra in crate::image::oci::safe_readonly_path_dirs(path_env) {
            if !dirs.iter().any(|d| d == &extra) {
                dirs.push(extra);
            }
        }
    }
    for std_dir in crate::util::STANDARD_SYSTEM_BIN_DIRS {
        if !dirs.iter().any(|d| d == std_dir) {
            dirs.push((*std_dir).to_string());
        }
    }
    dirs
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{cgroup, landlock, mount, net, rlimit, seccomp, userns};
    use crate::config::{
        CgroupMode, DataMountSpec, ExecResourceUsage, MountAccessMode, NetworkPolicy, SandboxConfig,
        normalize_sandbox_abs_path,
    };
    use crate::crypto::{DecryptReader, Dek, EncryptWriter, upper_domain_aad};
    use crate::error::{ErrorCode, Result, SandboxError};
    use crate::image::pack_dir_targz_to_writer;
    use crate::runtime::ExecResultData;
    use crate::runtime::keychain_srv::{KeychainServerContext, start_keychain_http_server};
    use crate::runtime::linux::mount::ResolvedDataMount;
    use crate::runtime::net_gateway::{NetExecSummary, PerCliNetFirewall, ShutdownSignal};
    use crate::runtime::supervisor::{kill_stage2, open_pidfd, supervise_execution};
    use crate::storage::encrypted_ws::{
        EncryptedWorkspaceIndex, flush_tmpfs_to_encrypted_cache,
        flush_tmpfs_to_encrypted_cache_returning_index, flush_tmpfs_to_encrypted_dir,
        flush_tmpfs_to_encrypted_dir_returning_index, populate_tmpfs_from_encrypted_cache,
        populate_tmpfs_from_encrypted_dir, sync_encrypted_cache_into_tmpfs,
    };
    use crate::storage::sqlite::KeychainEntry;
    use crate::storage::{SandboxLayout, SandboxLock};
    use nix::fcntl::OFlag;
    use nix::mount::{MntFlags, MsFlags, mount as nix_mount, umount2};
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sched::{CloneFlags, unshare};
    use nix::sys::signal::{Signal, kill};
    use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::{ForkResult, Pid, chdir, dup2, fork, geteuid, getpid, getppid, pipe2, read, write};
    use std::collections::{BTreeMap, HashSet, VecDeque};
    use std::ffi::CString;
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Instant;
    use zeroize::{Zeroize, Zeroizing};

    pub struct LinuxExecParams<'a> {
        pub layout: &'a SandboxLayout,
        pub cfg: &'a SandboxConfig,
        pub effective_base_rootfs: &'a Path,
        pub workdir: &'a str,
        pub extra_env: &'a BTreeMap<String, String>,
        pub timeout_ms: u64,
        pub max_output_bytes: usize,
        pub stdin_data: Option<&'a [u8]>,
        pub command: &'a [String],
        pub data_mounts: &'a [DataMountSpec],
        pub stream_stdio: bool,
        pub tty: bool,
        pub interactive: bool,
        pub sync_ctrl_fd: Option<i32>,
        pub encryption_dek: Option<Dek>,
        pub keychain_enabled: bool,
        pub keychain_entries: BTreeMap<String, KeychainEntry>,
        pub keychain_token: String,
        pub cgroup_root: Option<&'a Path>,
        pub cgroup_leaf: Option<&'a Path>,
        pub cgroup_mode_override: Option<CgroupMode>,
    }

    struct SupervisorCleanupGuard {
        stage1_pid: Pid,
        stage2_pid: Option<Pid>,
        stage2_pidfd: Option<OwnedFd>,
        stage1_ack_w: Option<OwnedFd>,
        cgroup_lease: Option<cgroup::ExecCgroupLease>,
        reaped: bool,
        shutdown: Option<Arc<ShutdownSignal>>,
        firewall: Option<Arc<PerCliNetFirewall>>,
        kc_handle: Option<std::thread::JoinHandle<()>>,
        net_handles: Vec<std::thread::JoinHandle<()>>,
    }

    impl SupervisorCleanupGuard {
        fn new(stage1_pid: Pid, stage1_ack_w: OwnedFd, cgroup_lease: Option<cgroup::ExecCgroupLease>) -> Self {
            Self {
                stage1_pid, stage2_pid: None, stage2_pidfd: None, stage1_ack_w: Some(stage1_ack_w),
                cgroup_lease, reaped: false, shutdown: None, firewall: None, kc_handle: None, net_handles: Vec::new(),
            }
        }
        fn ack_stage1(&mut self) {
            if let Some(fd) = self.stage1_ack_w.take() {
                let _ = write_all_fd(&fd, b"A");
            }
        }
        fn finish_and_join(&mut self) {
            let _ = self.stage1_ack_w.take();
            if let Some(ref sd) = self.shutdown { sd.trigger(); }
            if let Some(ref fw) = self.firewall { fw.close_helper_sock(); }
            if let Some(h) = self.kc_handle.take() { let _ = h.join(); }
            for h in self.net_handles.drain(..) { let _ = h.join(); }
            if !self.reaped { let _ = waitpid_retry(self.stage1_pid); self.reaped = true; }
        }
        fn cleanup_cgroup(&mut self) {
            if let Some(mut lease) = self.cgroup_lease.take() { lease.cleanup(); }
        }
    }

    impl Drop for SupervisorCleanupGuard {
        fn drop(&mut self) {
            if !self.reaped {
                if let Some(ref cg) = self.cgroup_lease && cg.is_attached() { cg.kill_all(); }
                if let Some(s2) = self.stage2_pid { kill_stage2(s2, self.stage2_pidfd.as_ref()); }
                let _ = kill(self.stage1_pid, Signal::SIGKILL);
            }
            self.finish_and_join();
            self.cleanup_cgroup();
        }
    }

    fn parse_stage_error(raw: &str, fallback: &str) -> SandboxError {
        for (prefix, code) in [
            ("CRYPTO_AUTH_FAILED:", ErrorCode::CryptoAuthFailed),
            ("CRYPTO_KEY_REQUIRED:", ErrorCode::CryptoKeyRequired),
            ("CMD_NOT_ALLOWED:", ErrorCode::CommandNotAllowed),
        ] {
            if let Some(msg) = raw.strip_prefix(prefix) { return SandboxError::new(code, msg.trim()); }
        }
        SandboxError::isolation(if raw.is_empty() { fallback } else { raw })
    }

    fn waitpid_retry(pid: Pid) -> Option<WaitStatus> {
        loop {
            match waitpid(pid, None) {
                Ok(ws) => return Some(ws),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => return None,
            }
        }
    }

    fn write_all_fd(fd: &OwnedFd, bytes: &[u8]) -> bool {
        let mut off = 0;
        while off < bytes.len() {
            match write(fd, &bytes[off..]) {
                Ok(0) => return false,
                Ok(n) => off += n,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => return false,
            }
        }
        true
    }

    fn mount_private_tmpfs(target: &Path, opts: &str, label: &str) -> Result<()> {
        std::fs::create_dir_all(target)?;
        nix_mount(Some("tmpfs"), target, Some("tmpfs"), MsFlags::MS_NOSUID | MsFlags::MS_NODEV, Some(opts))
            .map_err(|e| SandboxError::isolation(format!("mount {label} failed: {e}")))
    }

    fn pidfd_has_exited(pidfd: Option<&OwnedFd>) -> bool {
        pidfd.is_some_and(|fd| {
            let mut pfd = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
            matches!(poll(&mut pfd, PollTimeout::ZERO), Ok(n) if n > 0)
        })
    }

    fn seqpacket_pair(label: &str) -> Result<(OwnedFd, OwnedFd)> {
        socketpair(AddressFamily::Unix, SockType::SeqPacket, None, SockFlag::SOCK_CLOEXEC)
            .map_err(|e| SandboxError::isolation(format!("socketpair(AF_UNIX, SOCK_SEQPACKET){label} failed: {e}")))
    }

    fn create_cloexec_pipe() -> Result<(OwnedFd, OwnedFd)> {
        pipe2(OFlag::O_CLOEXEC).map_err(|e| SandboxError::isolation(format!("pipe2(O_CLOEXEC) failed: {e}")))
    }

    fn read_exact_fd(fd: &OwnedFd, buf: &mut [u8]) -> bool {
        let mut off = 0;
        while off < buf.len() {
            match read(fd.as_raw_fd(), &mut buf[off..]) {
                Ok(0) => return false,
                Ok(n) => off += n,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => return false,
            }
        }
        true
    }

    fn drain_fd_string(fd: &OwnedFd) -> String {
        let (mut out, mut tmp) = (Vec::new(), [0u8; 512]);
        loop {
            match read(fd.as_raw_fd(), &mut tmp) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&tmp[..n]),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&out).trim().to_string()
    }

    pub fn run_linux_sandbox_exec(params: LinuxExecParams<'_>) -> Result<ExecResultData> {
        let span = tracing::info_span!(
            "rsandbox.linux_exec", sandbox_id = %params.cfg.id,
            encrypted = params.cfg.encryption.is_some(), writable_rootfs = params.cfg.writable_rootfs
        );
        let _enter = span.enter();
        let (started, sandbox_id) = (Instant::now(), params.cfg.id.clone());
        let res = run_linux_sandbox_exec_inner(params, started);
        let outcome = match &res {
            Ok(d) if d.oom_killed => "oom",
            Ok(d) if d.timed_out => "timeout",
            Ok(d) if d.exit_code == Some(0) => "ok",
            Ok(_) => "nonzero",
            Err(_) => "error",
        };
        metrics::counter!("rsandbox_linux_exec_total", "outcome" => outcome).increment(1);
        metrics::histogram!("rsandbox_linux_exec_duration_seconds").record(started.elapsed().as_secs_f64());
        match &res {
            Ok(d) => tracing::debug!(
                sandbox_id = %sandbox_id, exit_code = ?d.exit_code, signal = ?d.signal,
                timed_out = d.timed_out, oom_killed = d.oom_killed,
                cgroup_enforced = d.resource_usage.as_ref().is_some_and(|u| u.cgroup_enforced),
                duration_ms = d.duration_ms, "linux sandbox execution finished"
            ),
            Err(e) => tracing::warn!(sandbox_id = %sandbox_id, error_code = %e.code.as_str(), error = %e.message, "linux sandbox execution failed"),
        }
        res
    }

    /// Ensures decrypted keychain entry values are zeroized on every exit path (including early errors).
    struct ZeroizingKeychainMap(BTreeMap<String, KeychainEntry>);
    impl Drop for ZeroizingKeychainMap {
        fn drop(&mut self) {
            for entry in self.0.values_mut() {
                entry.value.zeroize();
            }
        }
    }

    fn run_linux_sandbox_exec_inner(params: LinuxExecParams<'_>, started: Instant) -> Result<ExecResultData> {
        let mut kc_entries_host = ZeroizingKeychainMap(params.keychain_entries);
        let kc_token = Zeroizing::new(params.keychain_token);
        let mut dek_handoff = params.encryption_dek;
        if params.command.is_empty() { return Err(SandboxError::invalid_arg("command cannot be empty")); }
        let norm_workdir = normalize_sandbox_abs_path(params.workdir)?;
        let (is_rootless, isolate_net, enable_cli_net_fw) = (
            geteuid().as_raw() != 0,
            !matches!(params.cfg.network_policy, NetworkPolicy::Host),
            matches!(params.cfg.network_policy, NetworkPolicy::CliBound),
        );
        mount::prepare_resolv_conf_on_host(params.layout, params.cfg.network_policy)?;
        let effective_cgroup_mode = params.cgroup_mode_override.unwrap_or(params.cfg.limits.cgroup_mode);
        let cgroup_lease = cgroup::ExecCgroupLease::prepare(
            &params.cfg.id, &params.cfg.limits, params.cgroup_root, params.cgroup_leaf, params.cgroup_mode_override,
        )?;

        let (stdin_r, stdin_w) = create_cloexec_pipe()?;
        let (stdout_r, stdout_w) = create_cloexec_pipe()?;
        let (stderr_r, stderr_w) = create_cloexec_pipe()?;
        let (err_r, err_w) = create_cloexec_pipe()?;
        let (status_r, status_w) = create_cloexec_pipe()?;
        let (ready_r, ready_w) = create_cloexec_pipe()?;
        let (stage1_ack_r, stage1_ack_w) = create_cloexec_pipe()?;
        let net_pair = enable_cli_net_fw.then(|| seqpacket_pair("")).transpose()?;
        let kc_pair = params.keychain_enabled.then(|| seqpacket_pair(" for keychain")).transpose()?;
        let parent_pid = getpid();

        match unsafe { fork() }.map_err(|e| SandboxError::isolation(format!("fork Stage 1 failed: {e}")))? {
            ForkResult::Child => {
                std::mem::forget(cgroup_lease);
                unsafe { let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 }; let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero); }
                drop(kc_entries_host);
                let kc_s1_fd = kc_pair.map(|(sup, s1)| { drop(sup); s1 });
                let net_s1_fd = net_pair.map(|(sup, s1)| { drop(sup); s1 });
                drop((stdout_r, stderr_r, err_r, status_r, ready_w, stdin_w, stage1_ack_w));

                unsafe { let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL); }
                if getppid() != parent_pid { unsafe { libc::_exit(125) }; }

                if let Err(e) = stage1_main(
                    params.layout, params.cfg, params.effective_base_rootfs, &norm_workdir,
                    params.extra_env, params.command, params.data_mounts, is_rootless, isolate_net,
                    params.tty, params.interactive, params.sync_ctrl_fd, stdin_r, stdout_w, stderr_w,
                    &err_w, status_w, ready_r, stage1_ack_r, net_s1_fd, kc_s1_fd, kc_token, dek_handoff,
                ) {
                    let payload = match e.code {
                        ErrorCode::CryptoAuthFailed => format!("CRYPTO_AUTH_FAILED:{}", e.message),
                        ErrorCode::CryptoKeyRequired => format!("CRYPTO_KEY_REQUIRED:{}", e.message),
                        _ => e.message,
                    };
                    let bytes = payload.as_bytes();
                    let _ = write_all_fd(&err_w, &bytes[..bytes.len().min(1024)]);
                    unsafe { libc::_exit(125) };
                }
                unsafe { libc::_exit(0) };
            }
            ForkResult::Parent { child: stage1_pid } => {
                if let Some(ctrl_fd) = params.sync_ctrl_fd.filter(|&fd| fd > 2) { unsafe { let _ = libc::close(ctrl_fd); } }
                let encrypted_persistence = dek_handoff.is_some() || params.data_mounts.iter().any(|m| m.encrypted);
                if let Some(ref mut d) = dek_handoff { d.zeroize_now(); }
                drop(dek_handoff);
                let kc_sup_fd = kc_pair.map(|(sup, s1)| { drop(s1); sup });
                let net_sup_fd = net_pair.map(|(sup, s1)| { drop(s1); sup });
                drop((stdin_r, stdout_w, stderr_w, err_w, status_w, ready_r, stage1_ack_r));

                let mut guard = SupervisorCleanupGuard::new(stage1_pid, stage1_ack_w, cgroup_lease);
                let mut pid_buf = [0u8; 4];
                if !read_exact_fd(&status_r, &mut pid_buf) {
                    let err_msg = drain_fd_string(&err_r);
                    guard.finish_and_join();
                    return Err(parse_stage_error(&err_msg, "Stage 1 failed before spawning sandbox PID 1"));
                }
                let stage2_host_pid = i32::from_le_bytes(pid_buf);
                let s2_pid = Pid::from_raw(stage2_host_pid);
                guard.stage2_pid = Some(s2_pid);
                guard.stage2_pidfd = open_pidfd(s2_pid);

                if kc_sup_fd.is_some() || net_sup_fd.is_some() {
                    let shutdown = Arc::new(ShutdownSignal::new()?);
                    guard.shutdown = Some(Arc::clone(&shutdown));
                    if let Some(kc_fd) = kc_sup_fd {
                        let kc_listener = net::recv_keychain_listener(kc_fd.as_raw_fd())?;
                        drop(kc_fd);
                        guard.kc_handle = Some(start_keychain_http_server(
                            kc_listener, KeychainServerContext { entries: std::mem::take(&mut kc_entries_host.0), token: (*kc_token).clone() }, Arc::clone(&shutdown),
                        ));
                    }
                    if let Some(sup_fd) = net_sup_fd {
                        let (dns_udp, dns_tcp, http_proxy, socks_proxy) = net::recv_initial_gateway_sockets(sup_fd.as_raw_fd())?;
                        let fw = Arc::new(PerCliNetFirewall::new(
                            stage2_host_pid, params.layout.sealed_bins_dir(), params.cfg.cli_net_bindings.clone(), sup_fd, Arc::clone(&shutdown),
                        )?);
                        guard.net_handles = fw.start_gateway_workers(dns_udp, dns_tcp, http_proxy, socks_proxy)?;
                        guard.firewall = Some(fw);
                    }
                }

                let mut cgroup_mem_active = false;
                if let Some(ref mut lease) = guard.cgroup_lease && !pidfd_has_exited(guard.stage2_pidfd.as_ref()) {
                    match lease.attach_pid(s2_pid) {
                        Ok(()) => cgroup_mem_active = lease.memory_enforced(),
                        Err(e) if effective_cgroup_mode == CgroupMode::Required => {
                            guard.ack_stage1();
                            drop(ready_w);
                            if pidfd_has_exited(guard.stage2_pidfd.as_ref()) || e.message.contains("No such process") {
                                guard.finish_and_join();
                                let setup_err = drain_fd_string(&err_r);
                                if !setup_err.is_empty() { return Err(parse_stage_error(&setup_err, "sandbox execution failed")); }
                            }
                            return Err(e);
                        }
                        Err(_) => {}
                    }
                }
                // Release Stage 1 to reap Stage 2 only AFTER Supervisor has pinned `stage2_pidfd`
                // and completed cgroup attachment, eliminating host PID reuse races.
                guard.ack_stage1();
                let _ = write_all_fd(&ready_w, if cgroup_mem_active { b"C" } else { b"F" });
                drop(ready_w);

                let cg_kill = guard.cgroup_lease.as_ref().and_then(|l| {
                    l.is_attached().then(|| { let leaf = l.leaf_dir().to_path_buf(); move || cgroup::kill_cgroup_dir(&leaf) })
                });
                let (sup_stdin_w, sup_stdin_data, sup_stream) = if params.tty || params.interactive {
                    drop(stdin_w); (None, None, false)
                } else { (Some(stdin_w), params.stdin_data, params.stream_stdio) };

                let sup = supervise_execution(
                    stage1_pid, s2_pid, guard.stage2_pidfd.as_ref(), cg_kill.as_ref().map(|f| f as &dyn Fn()),
                    sup_stdin_w, sup_stdin_data, stdout_r, stderr_r, status_r,
                    params.timeout_ms, params.max_output_bytes, sup_stream, encrypted_persistence,
                )?;
                guard.finish_and_join();

                let resource_usage = match guard.cgroup_lease.as_ref() {
                    Some(l) if l.is_attached() => Some(l.collect_usage()),
                    _ => Some(ExecResourceUsage { cgroup_enforced: false, ..Default::default() }),
                };
                let oom_killed = resource_usage.as_ref().is_some_and(|u| u.oom_killed);
                guard.cleanup_cgroup();

                let setup_err = drain_fd_string(&err_r);
                if !setup_err.is_empty() { return Err(parse_stage_error(&setup_err, "sandbox execution failed")); }
                if sup.missing_status { return Err(SandboxError::isolation("supervisor lost final persistence and process status")); }
                let net_summary = match (&guard.firewall, params.cfg.network_policy) {
                    (Some(fw), _) => Some(fw.build_summary()),
                    (None, NetworkPolicy::Isolated) => Some(NetExecSummary::empty("isolated")),
                    (None, NetworkPolicy::Host) => Some(NetExecSummary::empty("host")),
                    _ => None,
                };
                Ok(ExecResultData {
                    exit_code: sup.exit_code, signal: sup.signal, timed_out: sup.timed_out, oom_killed,
                    duration_ms: started.elapsed().as_millis() as u64,
                    stdout: String::from_utf8_lossy(&sup.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&sup.stderr).into_owned(),
                    stdout_truncated: sup.stdout_truncated, stderr_truncated: sup.stderr_truncated,
                    net: net_summary, resource_usage,
                })
            }
        }
    }

    struct Stage1EncryptedVolume {
        scope_id: String,
        ct_root: PathBuf,
        index_path: PathBuf,
        tmpfs_dir: PathBuf,
        vol_dek: Dek,
        prev_index: EncryptedWorkspaceIndex,
        mode: MountAccessMode,
    }

    #[allow(clippy::too_many_arguments)]
    fn stage1_main(
        layout: &SandboxLayout,
        cfg: &SandboxConfig,
        effective_base_rootfs: &Path,
        workdir: &str,
        extra_env: &BTreeMap<String, String>,
        command: &[String],
        data_mounts: &[DataMountSpec],
        is_rootless: bool,
        isolate_net: bool,
        tty: bool,
        interactive: bool,
        sync_ctrl_fd: Option<i32>,
        stdin_r: OwnedFd,
        stdout_w: OwnedFd,
        stderr_w: OwnedFd,
        err_w: &OwnedFd,
        status_w: OwnedFd,
        ready_r: OwnedFd,
        stage1_ack_r: OwnedFd,
        net_s1_fd: Option<OwnedFd>,
        kc_s1_fd: Option<OwnedFd>,
        mut keychain_token: Zeroizing<String>,
        mut encryption_dek: Option<Dek>,
    ) -> Result<()> {
        userns::enter_sandbox_namespaces(isolate_net)?;
        unsafe { let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); }
        if isolate_net { net::bring_up_loopback()?; }
        let keychain_url = kc_s1_fd.map(|fd| net::bind_and_pass_keychain_listener(fd.as_raw_fd())).transpose()?;
        if let Some(ref helper_fd) = net_s1_fd { net::bind_and_pass_initial_gateway_sockets(helper_fd.as_raw_fd())?; }
        nix_mount(None::<&str>, "/", None::<&str>, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None::<&str>)
            .map_err(|e| SandboxError::isolation(format!("Stage 1 mount('/', MS_REC|MS_PRIVATE) failed: {e}")))?;

        let sync_ctrl_owned = sync_ctrl_fd.filter(|&fd| fd > 2).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        let quota_opts = super::format_encrypted_tmpfs_opts(cfg.limits.storage_quota_bytes, 1);
        let (mut prev_enc_index, mut mounted_upper_tmpfs, mut upper_flush_state) = (None, false, UpperFlushState::default());
        let has_enc_vols = data_mounts.iter().any(|dm| dm.encrypted);
        let _hydrate_lock = (sync_ctrl_owned.is_some() && (encryption_dek.is_some() || has_enc_vols))
            .then(|| SandboxLock::exclusive_blocking(&layout.lock_path()))
            .transpose()?;
        if let Some(ref dek) = encryption_dek {
            let plain_mnt = layout.plain_tmpfs_dir();
            mount_private_tmpfs(&plain_mnt, &quota_opts, "private encrypted workspace tmpfs")?;
            prev_enc_index = Some(populate_tmpfs_from_encrypted_cache(layout, dek, &plain_mnt)?);
            if cfg.writable_rootfs {
                let up_base = layout.upper_tmpfs_dir();
                mount_private_tmpfs(&up_base, &quota_opts, "private encrypted upper/work tmpfs")?;
                let (up_sub, wk_sub) = (up_base.join("upper"), up_base.join("work"));
                std::fs::create_dir_all(&up_sub)?;
                std::fs::create_dir_all(&wk_sub)?;
                mounted_upper_tmpfs = true;
                if layout.upper_enc_path().is_file() {
                    let disk_sha = crate::image::sha256_file(&layout.upper_enc_path())?;
                    let mut dec = DecryptReader::new(dek, &upper_domain_aad(&layout.id), std::fs::File::open(layout.upper_enc_path())?)?;
                    crate::image::unpack_overlay_upper_targz_from_reader(&mut dec, &up_sub)?;
                    dec.finish_auth()?;
                    upper_flush_state.last_disk_sha256 = Some(disk_sha);
                }
                upper_flush_state.baseline = scan_upper_baseline(&up_sub)?;
            }
        }

        let (mut stage1_enc_vols, mut resolved_data_mounts) = (Vec::new(), Vec::with_capacity(data_mounts.len()));
        for (idx, dm) in data_mounts.iter().enumerate() {
            if dm.encrypted {
                let sandbox_dek = encryption_dek.as_ref().ok_or_else(|| {
                    SandboxError::crypto_key(format!("encrypted data mount '{}' requires an --encrypted sandbox with master KEK", dm.target))
                })?;
                let vol_id = dm.volume_id.clone().unwrap_or_else(|| dm.target.trim_start_matches("/data/").replace('/', "_"));
                let vol_dek = sandbox_dek.derive_volume_key(&vol_id)?;
                let scope_id = format!("{}:vol:{vol_id}", layout.id);
                let (ct_root, index_path) = (dm.host_source.join("blobs"), dm.host_source.join(".encrypted_index.json"));
                if dm.mode == MountAccessMode::Rw { std::fs::create_dir_all(&ct_root)?; }
                let tmpfs_dir = layout.vol_tmpfs_dir(idx);
                mount_private_tmpfs(&tmpfs_dir, &quota_opts, &format!("private encrypted volume tmpfs '{}'", dm.target))?;
                let prev_index = populate_tmpfs_from_encrypted_dir(&scope_id, &ct_root, &index_path, &vol_dek, &tmpfs_dir)?;
                resolved_data_mounts.push(ResolvedDataMount { spec: dm.clone(), effective_host_source: tmpfs_dir.clone() });
                stage1_enc_vols.push(Stage1EncryptedVolume { scope_id, ct_root, index_path, tmpfs_dir, vol_dek, prev_index, mode: dm.mode });
            } else {
                resolved_data_mounts.push(ResolvedDataMount { spec: dm.clone(), effective_host_source: dm.host_source.clone() });
            }
        }
        drop(_hydrate_lock);

        match unsafe { fork() }.map_err(|e| SandboxError::isolation(format!("fork Stage 2 (PID 1) failed: {e}")))? {
            ForkResult::Child => {
                let is_encrypted = encryption_dek.is_some();
                if let Some(ref mut d) = encryption_dek { d.zeroize_now(); }
                drop(encryption_dek);
                for mut ev in stage1_enc_vols { ev.vol_dek.zeroize_now(); }
                drop((prev_enc_index, net_s1_fd, status_w, sync_ctrl_owned, stage1_ack_r));
                unsafe { let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL); }
                // Unconditionally isolate Stage 2 into its own mount namespace so Stage 2's
                // `pivot_root` + inner `/proc` mount NEVER hijacks Stage 1's `/` or host `/proc`.
                if let Err(e) = unshare(CloneFlags::CLONE_NEWNS) {
                    let _ = write_all_fd(err_w, format!("Stage 2 unshare(CLONE_NEWNS) failed: {e}").as_bytes());
                    unsafe { libc::_exit(126) };
                }
                let (plain_mnt, up_base) = (layout.plain_tmpfs_dir(), layout.upper_tmpfs_dir());
                let (up_sub, wk_sub) = (up_base.join("upper"), up_base.join("work"));
                if let Err(e) = stage2_pid1_main(
                    layout, cfg, effective_base_rootfs, workdir, extra_env, command, is_rootless,
                    tty, interactive, stdin_r, stdout_w, stderr_w, ready_r,
                    is_encrypted.then_some(plain_mnt.as_path()),
                    mounted_upper_tmpfs.then_some((up_sub.as_path(), wk_sub.as_path())),
                    &resolved_data_mounts, keychain_url.as_deref(), &keychain_token,
                ) {
                    let payload = if e.code == ErrorCode::CommandNotAllowed { format!("CMD_NOT_ALLOWED:{}", e.message) } else { e.message };
                    let _ = write_all_fd(err_w, payload.as_bytes());
                    unsafe { libc::_exit(126) };
                }
                unsafe { libc::_exit(0) };
            }
            ForkResult::Parent { child: stage2_pid } => {
                keychain_token.zeroize();
                drop((stdin_r, stdout_w, stderr_w, ready_r));
                let _ = write_all_fd(&status_w, &stage2_pid.as_raw().to_le_bytes());
                // Wait for Supervisor to pin `stage2_pid` via `pidfd_open` + cgroup attach before
                // reaping Stage 2, preventing PID reuse if Stage 2 fails early during mount setup.
                let mut ack_buf = [0u8; 1];
                let _ = read_exact_fd(&stage1_ack_r, &mut ack_buf);
                drop(stage1_ack_r);

                let final_status = if net_s1_fd.is_some() || sync_ctrl_owned.is_some() {
                    wait_stage2_with_controls(
                        stage2_pid, net_s1_fd, sync_ctrl_owned.as_ref(), layout,
                        encryption_dek.as_ref(), &mut prev_enc_index, mounted_upper_tmpfs,
                        &mut upper_flush_state, &mut stage1_enc_vols, cfg.limits.storage_quota_bytes,
                    )
                } else { waitpid_retry(stage2_pid) };

                let mut persistence_error = None;
                let _final_lock = (sync_ctrl_owned.is_some() && (encryption_dek.is_some() || !stage1_enc_vols.is_empty()))
                    .then(|| SandboxLock::exclusive_blocking(&layout.lock_path())).transpose()?;
                if let (Some(dek), Some(prev_idx)) = (encryption_dek.as_mut(), prev_enc_index.as_ref()) {
                    let plain_mnt = layout.plain_tmpfs_dir();
                    let flush_res = flush_tmpfs_to_encrypted_cache(layout, dek, &plain_mnt, prev_idx);
                    let _ = umount2(&plain_mnt, MntFlags::MNT_DETACH);
                    if mounted_upper_tmpfs {
                        let up_base = layout.upper_tmpfs_dir();
                        if let Err(e) = persist_stage1_upper_tmpfs(layout, dek, &up_base, &mut upper_flush_state, cfg.limits.storage_quota_bytes) { persistence_error = Some(e); }
                        let _ = umount2(&up_base, MntFlags::MNT_DETACH);
                    }
                    dek.zeroize_now();
                    if let Err(e) = flush_res { persistence_error = Some(e); }
                }
                for mut ev in stage1_enc_vols {
                    if ev.mode == MountAccessMode::Rw
                        && let Err(e) = flush_tmpfs_to_encrypted_dir(&ev.scope_id, &ev.ct_root, &ev.index_path, &ev.vol_dek, &ev.tmpfs_dir, &ev.prev_index)
                    {
                        persistence_error.get_or_insert(e);
                    }
                    // Do NOT rmdir(&ev.tmpfs_dir): removing the shared host mountpoint directory
                    // detaches concurrent sibling Stage 1 mount namespaces on Linux (>= 3.18).
                    let _ = umount2(&ev.tmpfs_dir, MntFlags::MNT_DETACH);
                    ev.vol_dek.zeroize_now();
                }
                drop(_final_lock);
                if let Some(err) = persistence_error { return Err(err); }

                let (exit_code, sig) = match final_status {
                    Some(WaitStatus::Exited(_, code)) => (code, 0i32),
                    Some(WaitStatus::Signaled(_, signal, _)) => (-1i32, signal as i32),
                    _ => (-1i32, libc::SIGKILL),
                };
                let mut report = [0u8; 8];
                report[..4].copy_from_slice(&exit_code.to_le_bytes());
                report[4..8].copy_from_slice(&sig.to_le_bytes());
                let _ = write_all_fd(&status_w, &report);
                Ok(())
            }
        }
    }

    #[derive(Clone, PartialEq, Eq)]
    enum UpperEntrySig {
        File { len: u64, sha256: String, mode: u32 },
        Dir { mode: u32, opaque: bool },
        Symlink { target: String },
        Whiteout,
    }

    #[derive(Default)]
    struct UpperFlushState {
        baseline: BTreeMap<String, UpperEntrySig>,
        last_disk_sha256: Option<String>,
        /// Set once a 3-way merge runs: `up_sub` lacks sibling sessions' entries, so all
        /// subsequent flushes from this Stage 1 MUST stay on the 3-way merge path.
        diverged_from_disk: bool,
    }

    fn sha256_open_file(f: &mut std::fs::File) -> Result<(u64, String)> {
        use sha2::{Digest, Sha256};
        use std::io::Read as _;
        let (mut hasher, mut buf, mut total) = (Sha256::new(), [0u8; 64 * 1024], 0u64);
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 { break; }
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        Ok((total, hex::encode(hasher.finalize())))
    }

    fn scan_upper_baseline(dir: &Path) -> Result<BTreeMap<String, UpperEntrySig>> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
        let mut out = BTreeMap::new();
        if !dir.is_dir() { return Ok(out); }
        let root_c = std::ffi::CString::new(dir.as_os_str().as_bytes())
            .map_err(|_| SandboxError::invalid_arg("NUL in upper dir path"))?;
        let root_raw = unsafe { libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if root_raw < 0 { return Err(std::io::Error::last_os_error().into()); }
        let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
        fn is_benign_walk_err(err: &std::io::Error) -> bool {
            matches!(err.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP))
        }
        struct Frame {
            fd: OwnedFd,
            pending_dirs: Vec<(std::ffi::OsString, String)>,
        }
        fn scan_dir_frame(fd: OwnedFd, cur_rel: String, out: &mut BTreeMap<String, UpperEntrySig>) -> Result<Frame> {
            let fd_dir_path = format!("/proc/self/fd/{}", fd.as_raw_fd());
            let mut entries = Vec::new();
            match std::fs::read_dir(&fd_dir_path) {
                Ok(rd) => {
                    for ent in rd {
                        entries.push(ent?.file_name());
                    }
                }
                Err(e) if is_benign_walk_err(&e) => {
                    return Ok(Frame { fd, pending_dirs: Vec::new() });
                }
                Err(e) => return Err(e.into()),
            }
            // `read_dir` FD is now closed before opening any child file/dir FDs,
            // bounding peak open FDs strictly to tree depth rather than sibling breadth.
            let mut pending_dirs = Vec::new();
            for fname in entries {
                let Some(name_str) = fname.to_str() else { continue };
                if name_str == "." || name_str == ".." { continue; }
                let rel = if cur_rel.is_empty() { name_str.to_string() } else { format!("{cur_rel}/{name_str}") };
                let p = format!("{fd_dir_path}/{name_str}");
                let m = match std::fs::symlink_metadata(&p) {
                    Ok(m) => m,
                    Err(e) if is_benign_walk_err(&e) => continue,
                    Err(e) => return Err(e.into()),
                };
                let ft = m.file_type();
                let mode = m.permissions().mode() & 0o0777;
                if ft.is_dir() {
                    let opaque = crate::image::import::is_overlay_opaque_dir(Path::new(&p));
                    out.insert(rel.clone(), UpperEntrySig::Dir { mode, opaque });
                    pending_dirs.push((fname, rel));
                } else if ft.is_symlink() {
                    let target = match std::fs::read_link(&p) {
                        Ok(t) => t.to_string_lossy().into_owned(),
                        Err(e) if is_benign_walk_err(&e) || e.raw_os_error() == Some(libc::EINVAL) => continue,
                        Err(e) => return Err(e.into()),
                    };
                    out.insert(rel, UpperEntrySig::Symlink { target });
                } else if ft.is_file() {
                    let Ok(cname) = std::ffi::CString::new(fname.as_bytes()) else { continue };
                    let fraw = unsafe {
                        libc::openat(fd.as_raw_fd(), cname.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    };
                    if fraw < 0 {
                        let err = std::io::Error::last_os_error();
                        if is_benign_walk_err(&err) { continue; }
                        return Err(err.into());
                    }
                    let mut f = unsafe { std::fs::File::from_raw_fd(fraw) };
                    if !f.metadata().is_ok_and(|fm| fm.file_type().is_file()) { continue; }
                    let (len, sha256) = sha256_open_file(&mut f)?;
                    out.insert(rel, UpperEntrySig::File { len, sha256, mode });
                } else if ft.is_char_device() && m.rdev() == 0 {
                    out.insert(rel, UpperEntrySig::Whiteout);
                }
            }
            Ok(Frame { fd, pending_dirs })
        }
        let mut stack: Vec<Frame> = vec![scan_dir_frame(root_fd, String::new(), &mut out)?];
        while let Some(top) = stack.last_mut() {
            if let Some((fname, child_rel)) = top.pending_dirs.pop() {
                let Ok(cname) = std::ffi::CString::new(fname.as_bytes()) else { continue };
                let sub = unsafe {
                    libc::openat(top.fd.as_raw_fd(), cname.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                };
                if sub < 0 {
                    let err = std::io::Error::last_os_error();
                    if is_benign_walk_err(&err) { continue; }
                    return Err(err.into());
                }
                let sub_fd = unsafe { OwnedFd::from_raw_fd(sub) };
                let child_frame = scan_dir_frame(sub_fd, child_rel, &mut out)?;
                stack.push(child_frame);
            } else {
                stack.pop();
            }
        }
        Ok(out)
    }

    fn write_encrypted_upper_archive(layout: &SandboxLayout, dek: &Dek, src_dir: &Path) -> Result<Option<String>> {
        use std::io::Write as _;
        let has_entries = src_dir.is_dir() && std::fs::read_dir(src_dir)?.next().is_some();
        if !has_entries {
            if layout.upper_enc_path().exists() { std::fs::remove_file(layout.upper_enc_path())?; }
            return Ok(None);
        }
        let tmp = tempfile::Builder::new().prefix(".upper_enc_").tempfile_in(&layout.root)?;
        let bw = std::io::BufWriter::with_capacity(64 * 1024, tmp.as_file());
        let enc = EncryptWriter::new(dek, &upper_domain_aad(&layout.id), bw)?;
        let mut bw = pack_dir_targz_to_writer(src_dir, enc)?.finish()?;
        bw.flush()?;
        drop(bw);
        tmp.as_file().sync_data()?;
        let new_sha = crate::image::sha256_file(tmp.path())?;
        tmp.persist(layout.upper_enc_path()).map_err(|e| e.error)?;
        Ok(Some(new_sha))
    }

    fn remove_merge_path(path: &Path, dir_only_if_empty: bool) {
        if let Ok(m) = std::fs::symlink_metadata(path) {
            if m.file_type().is_dir() && !m.file_type().is_symlink() {
                if dir_only_if_empty { let _ = std::fs::remove_dir(path); }
                else { let _ = crate::image::force_remove_dir_all(path); }
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    fn remove_dir_contents_confined(dir_fd: std::os::fd::RawFd, depth: usize) {
        use std::os::unix::ffi::OsStrExt;
        if depth > 512 { return; }
        let dir_p = format!("/proc/self/fd/{dir_fd}");
        let entries: Vec<std::ffi::OsString> = match std::fs::read_dir(&dir_p) {
            Ok(rd) => rd.flatten().map(|e| e.file_name()).collect(),
            Err(_) => return,
        };
        for fname in entries {
            if fname == "." || fname == ".." { continue; }
            let Ok(cname) = std::ffi::CString::new(fname.as_bytes()) else { continue };
            let rc = unsafe { libc::unlinkat(dir_fd, cname.as_ptr(), 0) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EISDIR | libc::EPERM)) {
                    let sub = unsafe {
                        libc::openat(dir_fd, cname.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    };
                    if sub >= 0 {
                        let sub_fd = unsafe { OwnedFd::from_raw_fd(sub) };
                        remove_dir_contents_confined(sub_fd.as_raw_fd(), depth + 1);
                        drop(sub_fd);
                    }
                    unsafe { let _ = libc::unlinkat(dir_fd, cname.as_ptr(), libc::AT_REMOVEDIR); }
                }
            }
        }
    }

    /// Confined dirfd-anchored removal inside `root`: walks every ancestor with
    /// `O_DIRECTORY | O_NOFOLLOW` so symlinks unpacked into `merge_stage` can NEVER redirect
    /// `unlink`/`rmdir` onto the host filesystem.
    fn remove_merge_rel_confined(root: &Path, rel: &str, dir_only_if_empty: bool) {
        use std::os::unix::ffi::OsStrExt;
        let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() || parts.iter().any(|&p| p == "." || p == "..") { return; }
        let Ok(root_c) = std::ffi::CString::new(root.as_os_str().as_bytes()) else { return };
        let root_raw = unsafe { libc::open(root_c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if root_raw < 0 { return; }
        let mut parent_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
        for &seg in &parts[..parts.len() - 1] {
            let Ok(cseg) = std::ffi::CString::new(seg) else { return };
            let next = unsafe {
                libc::openat(parent_fd.as_raw_fd(), cseg.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            };
            if next < 0 { return; }
            parent_fd = unsafe { OwnedFd::from_raw_fd(next) };
        }
        let Ok(cleaf) = std::ffi::CString::new(parts[parts.len() - 1]) else { return };
        let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), cleaf.as_ptr(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EISDIR | libc::EPERM)) {
                if dir_only_if_empty {
                    unsafe { let _ = libc::unlinkat(parent_fd.as_raw_fd(), cleaf.as_ptr(), libc::AT_REMOVEDIR); }
                } else {
                    let sub = unsafe {
                        libc::openat(parent_fd.as_raw_fd(), cleaf.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    };
                    if sub >= 0 {
                        let sub_fd = unsafe { OwnedFd::from_raw_fd(sub) };
                        remove_dir_contents_confined(sub_fd.as_raw_fd(), 0);
                        drop(sub_fd);
                        unsafe { let _ = libc::unlinkat(parent_fd.as_raw_fd(), cleaf.as_ptr(), libc::AT_REMOVEDIR); }
                    }
                }
            }
        }
    }

    fn ensure_merge_parents(root: &Path, rel: &str) -> Result<()> {
        let mut cur = root.to_path_buf();
        let parts: Vec<&str> = rel.split('/').collect();
        for seg in &parts[..parts.len().saturating_sub(1)] {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {}
                Ok(_) => { remove_merge_path(&cur, false); std::fs::create_dir(&cur)?; }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(&cur)?,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Persists Stage 1 writable rootfs `upper` tmpfs into `layout.upper_enc_path()` using
    /// a 3-way merge against on-disk `upper.enc` whenever another concurrent session/service
    /// has updated `upper.enc` since this child hydrated or last flushed.
    fn persist_stage1_upper_tmpfs(
        layout: &SandboxLayout,
        dek: &Dek,
        up_base: &Path,
        state: &mut UpperFlushState,
        storage_quota_bytes: u64,
    ) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        struct TempTmpfsGuard(PathBuf);
        impl Drop for TempTmpfsGuard {
            fn drop(&mut self) {
                // Only detach the private mount; never rmdir the host mountpoint directory.
                let _ = umount2(&self.0, MntFlags::MNT_DETACH);
            }
        }
        let up_sub = up_base.join("upper");
        let cur_baseline = scan_upper_baseline(&up_sub)?;
        if cur_baseline == state.baseline && (cur_baseline.is_empty() || layout.upper_enc_path().is_file()) {
            return Ok(());
        }

        let disk_sha = layout.upper_enc_path().is_file()
            .then(|| crate::image::sha256_file(&layout.upper_enc_path()))
            .transpose()?;
        let new_disk_sha = if !state.diverged_from_disk && disk_sha == state.last_disk_sha256 {
            // Fast path: no sibling has ever diverged `upper.enc` from our `up_sub`.
            write_encrypted_upper_archive(layout, dek, &up_sub)?
        } else {
            // 3-way merge inside a dedicated private in-memory tmpfs outside the quota-capped
            // `up_base` tmpfs so merging >50% quota usage never hits ENOSPC (zero plaintext on host disk!).
            state.diverged_from_disk = true;
            let merge_mnt = layout.upper_merge_tmpfs_dir();
            let merge_opts = super::format_encrypted_tmpfs_opts(storage_quota_bytes, 2);
            mount_private_tmpfs(&merge_mnt, &merge_opts, "private encrypted upper 3-way merge tmpfs")?;
            let _merge_guard = TempTmpfsGuard(merge_mnt.clone());
            let merge_stage = tempfile::Builder::new().prefix(".upper_merge_").tempdir_in(&merge_mnt)?;
            if layout.upper_enc_path().is_file() {
                let mut dec = DecryptReader::new(dek, &upper_domain_aad(&layout.id), std::fs::File::open(layout.upper_enc_path())?)?;
                crate::image::unpack_overlay_upper_targz_from_reader(&mut dec, merge_stage.path())?;
                dec.finish_auth()?;
            }
            // Apply deletions from this service's view (deepest-first; dirfd-confined so symlinks
            // inside `merge_stage` can NEVER redirect deletion onto the host filesystem).
            let mut deleted: Vec<&String> = state.baseline.keys().filter(|k| !cur_baseline.contains_key(*k)).collect();
            deleted.sort_by(|a, b| b.matches('/').count().cmp(&a.matches('/').count()).then_with(|| b.cmp(a)));
            for rel in deleted {
                remove_merge_rel_confined(merge_stage.path(), rel, true);
            }
            // Apply additions/modifications from this service's view (shallowest-first).
            let mut changed: Vec<(&String, &UpperEntrySig)> = cur_baseline.iter()
                .filter(|(k, v)| state.baseline.get(*k) != Some(*v))
                .collect();
            changed.sort_by(|(a, _), (b, _)| a.matches('/').count().cmp(&b.matches('/').count()).then_with(|| a.cmp(b)));
            for (rel, sig) in changed {
                ensure_merge_parents(merge_stage.path(), rel)?;
                let dst = merge_stage.path().join(rel);
                match sig {
                    UpperEntrySig::Dir { mode, opaque } => {
                        match std::fs::symlink_metadata(&dst) {
                            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {}
                            Ok(_) => { remove_merge_path(&dst, false); std::fs::create_dir(&dst)?; }
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => std::fs::create_dir(&dst)?,
                            Err(e) => return Err(e.into()),
                        }
                        if *opaque && !crate::image::import::try_set_overlay_opaque_dir(&dst)? {
                            return Err(SandboxError::io_err(format!("failed to preserve opaque xattr during upper merge on '{rel}'")));
                        }
                        let _ = std::fs::set_permissions(&dst, std::fs::Permissions::from_mode((*mode | 0o700) & 0o0777));
                    }
                    UpperEntrySig::File { mode, .. } => {
                        remove_merge_path(&dst, false);
                        match crate::storage::fs_ops::open_confined_regular_file(&up_sub, Path::new(rel)) {
                            Ok(mut src_f) => {
                                let mut dst_f = std::fs::File::create(&dst)?;
                                std::io::copy(&mut src_f, &mut dst_f)?;
                                std::fs::set_permissions(&dst, std::fs::Permissions::from_mode((*mode | 0o600) & 0o0777))?;
                            }
                            Err(e) if e.code == ErrorCode::FileNotFound => {}
                            Err(e) => return Err(e),
                        }
                    }
                    UpperEntrySig::Symlink { target } => {
                        remove_merge_path(&dst, false);
                        std::os::unix::fs::symlink(target, &dst)?;
                    }
                    UpperEntrySig::Whiteout => {
                        remove_merge_path(&dst, false);
                        if !crate::image::import::try_create_overlay_whiteout(&dst)? {
                            return Err(SandboxError::io_err(format!("failed to preserve overlay whiteout during upper merge on '{rel}'")));
                        }
                    }
                }
            }
            write_encrypted_upper_archive(layout, dek, merge_stage.path())?
        };
        state.baseline = cur_baseline;
        state.last_disk_sha256 = new_disk_sha;
        Ok(())
    }

    fn signal_stage2_and_children(stage2_pid: Pid, sig: Signal) {
        let root_raw = stage2_pid.as_raw();
        let (mut visited, mut queue, mut descendants) = (HashSet::from([root_raw]), VecDeque::from([root_raw]), Vec::new());
        while let Some(pid_raw) = queue.pop_front() {
            if descendants.len() >= 1024 { break; }
            let Ok(entries) = std::fs::read_dir(format!("/proc/{pid_raw}/task")) else { continue };
            for entry in entries.flatten() {
                if let Ok(raw) = std::fs::read_to_string(entry.path().join("children")) {
                    for cpid in raw.split_whitespace().filter_map(|t| t.parse::<i32>().ok()).filter(|&c| c > 1) {
                        if visited.insert(cpid) { descendants.push(cpid); queue.push_back(cpid); }
                    }
                }
            }
        }
        for cpid in descendants.into_iter().rev() { let _ = kill(Pid::from_raw(cpid), sig); }
        let _ = kill(stage2_pid, sig);
    }

    fn spawn_stage1_net_helper_thread(
        helper_fd: OwnedFd,
    ) -> std::result::Result<(OwnedFd, std::thread::JoinHandle<()>), OwnedFd> {
        let Ok((stop_r, stop_w)) = pipe2(OFlag::O_CLOEXEC) else { return Err(helper_fd); };
        let shared_fd = Arc::new(std::sync::Mutex::new(Some(helper_fd)));
        let worker_fd = Arc::clone(&shared_fd);
        match std::thread::Builder::new().name("stage1-net-bind".into()).spawn(move || {
            let Some(helper_fd) = worker_fd.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
            loop {
                let mut pfds = [
                    PollFd::new(helper_fd.as_fd(), PollFlags::POLLIN),
                    PollFd::new(stop_r.as_fd(), PollFlags::POLLIN),
                ];
                match poll(&mut pfds, PollTimeout::NONE) {
                    Ok(n) if n > 0 => {
                        if pfds[1].revents().is_some_and(|r| !r.is_empty()) { break; }
                        if let Some(rev) = pfds[0].revents().filter(|r| !r.is_empty()) {
                            if rev.contains(PollFlags::POLLIN) {
                                if !net::handle_stage1_dynamic_bind(helper_fd.as_raw_fd()) { break; }
                            } else if rev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) {
                                break;
                            }
                        }
                    }
                    Err(nix::errno::Errno::EINTR) => continue,
                    _ => break,
                }
            }
        }) {
            Ok(handle) => Ok((stop_w, handle)),
            Err(_) => {
                let returned = shared_fd.lock().unwrap_or_else(|e| e.into_inner()).take().expect("helper_fd not taken on spawn error");
                Err(returned)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn wait_stage2_with_controls(
        stage2_pid: Pid,
        mut helper_fd: Option<OwnedFd>,
        sync_ctrl_fd: Option<&OwnedFd>,
        layout: &SandboxLayout,
        dek: Option<&Dek>,
        prev_enc_index: &mut Option<EncryptedWorkspaceIndex>,
        mounted_upper_tmpfs: bool,
        upper_flush_state: &mut UpperFlushState,
        stage1_enc_vols: &mut [Stage1EncryptedVolume],
        storage_quota_bytes: u64,
    ) -> Option<WaitStatus> {
        // When both `helper_fd` (cli_bound dynamic binds) and `sync_ctrl_fd` (encrypted flush/sync)
        // are active, service `helper_fd` on a dedicated thread so blocking disk/lock flushes never
        // stall DNS/TCP dynamic bind RPCs past their 2s timeout.
        let helper_thread = if sync_ctrl_fd.is_some() {
            match helper_fd.take() {
                Some(fd) => match spawn_stage1_net_helper_thread(fd) {
                    Ok(pair) => Some(pair),
                    Err(returned_fd) => {
                        helper_fd = Some(returned_fd);
                        None
                    }
                },
                None => None,
            }
        } else {
            None
        };
        let pidfd_opt = open_pidfd(stage2_pid);
        let (mut helper_active, mut ctrl_active) = (helper_fd.is_some(), sync_ctrl_fd.is_some());
        let status = loop {
            match waitpid(stage2_pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) => {}
                Ok(ws) => break Some(ws),
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break None,
            }
            if !helper_active && !ctrl_active { break waitpid_retry(stage2_pid); }
            let (mut pfds, mut roles) = (Vec::with_capacity(3), Vec::with_capacity(3));
            if helper_active && let Some(ref hfd) = helper_fd { pfds.push(PollFd::new(hfd.as_fd(), PollFlags::POLLIN)); roles.push(1); }
            if ctrl_active && let Some(cfd) = sync_ctrl_fd { pfds.push(PollFd::new(cfd.as_fd(), PollFlags::POLLIN)); roles.push(2); }
            let timeout = match pidfd_opt.as_ref() {
                Some(pidfd) => { pfds.push(PollFd::new(pidfd.as_fd(), PollFlags::POLLIN)); roles.push(3); PollTimeout::NONE }
                None => PollTimeout::from(5u16),
            };
            if !matches!(poll(&mut pfds, timeout), Ok(n) if n > 0) { continue; }
            for (pfd, &role) in pfds.iter().zip(roles.iter()) {
                let Some(rev) = pfd.revents().filter(|r| !r.is_empty()) else { continue };
                match role {
                    1 => if let Some(ref hfd) = helper_fd {
                        if rev.contains(PollFlags::POLLIN) { if !net::handle_stage1_dynamic_bind(hfd.as_raw_fd()) { helper_active = false; } }
                        else if rev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) { helper_active = false; }
                    },
                    2 => if let Some(cfd) = sync_ctrl_fd {
                        if rev.contains(PollFlags::POLLIN) {
                            let mut cmd = [0u8; 1];
                            let read_res = loop {
                                match read(cfd.as_raw_fd(), &mut cmd) {
                                    Err(nix::errno::Errno::EINTR) => continue,
                                    other => break other,
                                }
                            };
                            match read_res {
                                Ok(1) => {
                                    let reply = handle_ctrl_cmd(
                                        cmd[0], stage2_pid, layout, dek, prev_enc_index,
                                        mounted_upper_tmpfs, upper_flush_state, stage1_enc_vols, storage_quota_bytes,
                                    );
                                    if !write_all_fd(cfd, &[reply]) { ctrl_active = false; }
                                }
                                _ => ctrl_active = false,
                            }
                        } else if rev.intersects(PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL) { ctrl_active = false; }
                    },
                    _ => {}
                }
            }
        };
        if let Some((stop_w, handle)) = helper_thread {
            drop(stop_w);
            let _ = handle.join();
        }
        status
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ctrl_cmd(
        cmd: u8,
        stage2_pid: Pid,
        layout: &SandboxLayout,
        dek: Option<&Dek>,
        prev_enc_index: &mut Option<EncryptedWorkspaceIndex>,
        mounted_upper_tmpfs: bool,
        upper_flush_state: &mut UpperFlushState,
        stage1_enc_vols: &mut [Stage1EncryptedVolume],
        storage_quota_bytes: u64,
    ) -> u8 {
        match cmd {
            b'F' => if let Some(d) = dek && prev_enc_index.is_some() {
                let res = (|| -> Result<()> {
                    let _lk = SandboxLock::exclusive_blocking(&layout.lock_path())?;
                    let next_idx = flush_tmpfs_to_encrypted_cache_returning_index(
                        layout, d, &layout.plain_tmpfs_dir(), prev_enc_index.as_ref().unwrap(),
                    )?;
                    // Update `prev_enc_index` immediately after workspace flush commits before upper/vol flush.
                    *prev_enc_index = Some(next_idx);
                    if mounted_upper_tmpfs { persist_stage1_upper_tmpfs(layout, d, &layout.upper_tmpfs_dir(), upper_flush_state, storage_quota_bytes)?; }
                    for ev in stage1_enc_vols.iter_mut().filter(|e| e.mode == MountAccessMode::Rw) {
                        ev.prev_index = flush_tmpfs_to_encrypted_dir_returning_index(
                            &ev.scope_id, &ev.ct_root, &ev.index_path, &ev.vol_dek, &ev.tmpfs_dir, &ev.prev_index,
                        )?;
                    }
                    Ok(())
                })();
                if res.is_ok() { b'O' } else { b'E' }
            } else { b'O' },
            b'S' => if let (Some(d), Some(prev)) = (dek, prev_enc_index.as_ref()) {
                match SandboxLock::exclusive_blocking(&layout.lock_path())
                    .and_then(|_lk| sync_encrypted_cache_into_tmpfs(layout, d, &layout.plain_tmpfs_dir(), prev))
                {
                    Ok(next_idx) => { *prev_enc_index = Some(next_idx); b'O' }
                    Err(_) => b'E',
                }
            } else { b'O' },
            b'I' => { signal_stage2_and_children(stage2_pid, Signal::SIGINT); b'O' }
            b'T' => { signal_stage2_and_children(stage2_pid, Signal::SIGTERM); b'O' }
            b'K' => { signal_stage2_and_children(stage2_pid, Signal::SIGKILL); b'O' }
            _ => b'E',
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn stage2_pid1_main(
        layout: &SandboxLayout,
        cfg: &SandboxConfig,
        effective_base_rootfs: &Path,
        workdir: &str,
        extra_env: &BTreeMap<String, String>,
        command: &[String],
        is_rootless: bool,
        tty: bool,
        interactive: bool,
        stdin_r: OwnedFd,
        stdout_w: OwnedFd,
        stderr_w: OwnedFd,
        ready_r: OwnedFd,
        workspace_src_override: Option<&Path>,
        upper_work_override: Option<(&Path, &Path)>,
        data_mounts: &[ResolvedDataMount],
        keychain_url: Option<&str>,
        keychain_token: &str,
    ) -> Result<()> {
        if tty {
            drop((stdin_r, stdout_w, stderr_w));
            unsafe { let _ = libc::setsid(); let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 0); }
        } else if interactive {
            drop((stdin_r, stdout_w, stderr_w));
        } else {
            // Relocate any pipe FD allocated in 0..=2 (when invoked with closed stdio) to >= 3
            // so dup2 never collides and OwnedFd::drop never closes 0/1/2.
            let relocate_above_stdio = |fd: OwnedFd, name: &str| -> Result<OwnedFd> {
                if fd.as_raw_fd() <= 2 {
                    let moved = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
                    if moved < 0 {
                        return Err(SandboxError::isolation(format!("fcntl F_DUPFD_CLOEXEC {name} failed: {}", std::io::Error::last_os_error())));
                    }
                    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
                } else {
                    Ok(fd)
                }
            };
            let stdin_r = relocate_above_stdio(stdin_r, "stdin")?;
            let stdout_w = relocate_above_stdio(stdout_w, "stdout")?;
            let stderr_w = relocate_above_stdio(stderr_w, "stderr")?;
            for (src, dst, name) in [(stdin_r.as_raw_fd(), 0, "stdin"), (stdout_w.as_raw_fd(), 1, "stdout"), (stderr_w.as_raw_fd(), 2, "stderr")] {
                dup2(src, dst).map_err(|e| SandboxError::isolation(format!("dup2 {name} failed: {e}")))?;
            }
            drop((stdin_r, stdout_w, stderr_w));
        }

        let extra_path_env = extra_env.get("PATH").map(String::as_str);
        mount::setup_mounts_and_pivot_root(layout, cfg, effective_base_rootfs, is_rootless, workspace_src_override, upper_work_override, data_mounts)?;
        let _ = std::fs::create_dir_all(workdir);
        chdir(workdir).map_err(|e| SandboxError::isolation(format!("chdir('{workdir}') inside sandbox failed: {e}")))?;

        let mut rbuf = [0u8; 1];
        if !read_exact_fd(&ready_r, &mut rbuf) || !matches!(rbuf[0], b'C' | b'F') {
            return Err(SandboxError::isolation("host supervisor aborted before signaling sandbox readiness"));
        }
        let cgroup_memory_enforced = rbuf[0] == b'C';
        drop(ready_r);

        let _ = unshare(CloneFlags::CLONE_NEWCGROUP);
        let effective_path = extra_path_env.or_else(|| cfg.env.get("PATH").map(String::as_str));
        let trusted_allow_dirs = super::allow_cmds_trusted_bin_dirs(cfg);
        let resolved_prog = resolve_command_in_sandbox(&command[0], cfg.allow_cmds.as_deref(), effective_path, &trusted_allow_dirs)?;

        rlimit::apply_rlimits_caps_and_no_new_privs(&cfg.limits)?;
        let raw_specs: Vec<DataMountSpec> = data_mounts.iter().map(|m| m.spec.clone()).collect();
        let lock_system_trees = cfg.writable_rootfs
            && (matches!(cfg.network_policy, NetworkPolicy::CliBound) || cfg.allow_cmds.is_some());
        let extra_locked_paths = if lock_system_trees {
            mount::extra_locked_system_paths(cfg)
        } else {
            Vec::new()
        };
        let landlock_enforced = landlock::apply_landlock(cfg.writable_rootfs, lock_system_trees, &extra_locked_paths, &raw_specs)?;
        if lock_system_trees && !landlock_enforced {
            return Err(SandboxError::isolation(
                "Landlock LSM enforcement is required when combining --writable-rootfs with cli_bound or --allow-cmds",
            ));
        }
        seccomp::install_seccomp_filter()?;

        let env_cstrings = build_sandbox_env(cfg, workdir, extra_env, keychain_url, keychain_token, tty)?;
        let env_ptrs: Vec<*const libc::c_char> = env_cstrings.iter().map(|s| s.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();
        let prog_c = CString::new(resolved_prog.as_str()).map_err(|_| SandboxError::invalid_arg("command contains NUL"))?;
        let arg_cstrings: Vec<CString> = command.iter().map(|a| CString::new(a.as_str()).map_err(|_| SandboxError::invalid_arg("argument contains NUL"))).collect::<Result<_>>()?;
        let arg_ptrs: Vec<*const libc::c_char> = arg_cstrings.iter().map(|s| s.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();

        unsafe {
            const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
            if libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, u32::MAX as libc::c_uint, CLOSE_RANGE_CLOEXEC) != 0 {
                mark_open_fds_cloexec_fallback();
            }
        }
        rlimit::apply_memory_limit(&cfg.limits, cgroup_memory_enforced)?;
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::execve(prog_c.as_ptr(), arg_ptrs.as_ptr(), env_ptrs.as_ptr());
        }
        Err(SandboxError::isolation(format!("execve('{resolved_prog}') failed: {}", std::io::Error::last_os_error())))
    }

    fn is_regular_executable(p: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
    }

    fn canonical_trusted_bin_dirs(trusted_bin_dirs: &[String]) -> Vec<PathBuf> {
        let mut out = Vec::with_capacity(trusted_bin_dirs.len() * 2);
        for d in trusted_bin_dirs {
            let p = PathBuf::from(d);
            if !out.contains(&p) { out.push(p.clone()); }
            if let Ok(c) = std::fs::canonicalize(&p) && !out.contains(&c) { out.push(c); }
        }
        out
    }

    fn is_under_trusted_bin_dir(path: &Path, canon_trusted_dirs: &[PathBuf]) -> bool {
        path.parent().is_some_and(|dir| canon_trusted_dirs.iter().any(|td| td == dir))
    }

    fn resolve_command_in_sandbox(
        cmd0: &str,
        allow_cmds: Option<&[String]>,
        path_env: Option<&str>,
        trusted_bin_dirs: &[String],
    ) -> Result<String> {
        if let Some(allowed) = allow_cmds {
            let base = Path::new(cmd0).file_name().and_then(|s| s.to_str()).unwrap_or(cmd0);
            if !allowed.iter().any(|a| a.trim() == base) {
                return Err(SandboxError::cmd_denied(format!("command '{cmd0}' is not permitted by --allow-cmds policy")));
            }
        }
        let canon_trusted = allow_cmds.map(|_| canonical_trusted_bin_dirs(trusted_bin_dirs));
        if cmd0.contains('/') {
            let p = Path::new(cmd0);
            if !is_regular_executable(p) { return Err(SandboxError::cmd_denied(format!("executable '{cmd0}' not found inside sandbox"))); }
            if let Some(ref ctd) = canon_trusted {
                let parent = p.parent().ok_or_else(|| SandboxError::cmd_denied(format!("command path '{cmd0}' is not in a trusted system bin directory")))?;
                let canon_parent = std::fs::canonicalize(parent).map_err(|_| SandboxError::cmd_denied(format!("command path '{cmd0}' parent cannot be resolved")))?;
                let canon_target = std::fs::canonicalize(p).map_err(|_| SandboxError::cmd_denied(format!("command path '{cmd0}' target cannot be resolved")))?;
                if !ctd.iter().any(|td| td == &canon_parent) || !is_under_trusted_bin_dir(&canon_target, ctd) {
                    return Err(SandboxError::cmd_denied(format!("command '{cmd0}' is outside trusted system bin directories under --allow-cmds")));
                }
            }
            return Ok(cmd0.to_string());
        }
        if allow_cmds.is_none() && let Some(path_str) = path_env {
            for dir in crate::image::oci::safe_readonly_path_dirs(path_str) {
                let candidate = format!("{dir}/{cmd0}");
                if is_regular_executable(Path::new(&candidate)) { return Ok(candidate); }
            }
        }
        let search_dirs: Vec<&str> = if allow_cmds.is_some() {
            trusted_bin_dirs.iter().map(String::as_str).collect()
        } else {
            crate::util::STANDARD_SYSTEM_BIN_DIRS.to_vec()
        };
        for dir in search_dirs {
            let candidate = format!("{dir}/{cmd0}");
            let cand_path = Path::new(&candidate);
            if is_regular_executable(cand_path) {
                if let Some(ref ctd) = canon_trusted {
                    let canon_target = std::fs::canonicalize(cand_path).map_err(|_| SandboxError::cmd_denied(format!("command '{candidate}' target cannot be resolved")))?;
                    if !is_under_trusted_bin_dir(&canon_target, ctd) {
                        return Err(SandboxError::cmd_denied(format!("command '{cmd0}' resolves outside trusted system bin directories under --allow-cmds")));
                    }
                }
                return Ok(candidate);
            }
        }
        Err(SandboxError::cmd_denied(format!("command '{cmd0}' is not available in sandbox independent command layer (/usr/local/bin:/usr/bin:/bin)")))
    }

    fn build_sandbox_env(
        cfg: &SandboxConfig,
        workdir: &str,
        extra_env: &BTreeMap<String, String>,
        keychain_url: Option<&str>,
        keychain_token: &str,
        tty: bool,
    ) -> Result<Vec<CString>> {
        let mut env_map = BTreeMap::from([
            ("PATH".to_string(), crate::util::STANDARD_SYSTEM_BIN_DIRS.join(":")),
            ("HOME".to_string(), "/root".to_string()),
            ("USER".to_string(), "root".to_string()),
            ("LOGNAME".to_string(), "root".to_string()),
            ("PWD".to_string(), workdir.to_string()),
            ("TERM".to_string(), if tty { "xterm-256color" } else { "xterm" }.to_string()),
            ("LANG".to_string(), "C.UTF-8".to_string()),
        ]);
        for (k, v) in cfg.env.iter().chain(extra_env.iter()) { env_map.insert(k.clone(), v.clone()); }
        if cfg.allow_cmds.is_some() {
            let trusted = super::allow_cmds_trusted_bin_dirs(cfg);
            let safe_dirs: Vec<String> = env_map
                .get("PATH")
                .map(|raw_path| {
                    crate::image::oci::safe_readonly_path_dirs(raw_path)
                        .into_iter()
                        .filter(|d| trusted.iter().any(|td| td == d))
                        .collect()
                })
                .unwrap_or_default();
            let safe_path = if safe_dirs.is_empty() { trusted.join(":") } else { safe_dirs.join(":") };
            env_map.insert("PATH".to_string(), safe_path);
        }
        env_map.insert("SANDBOX_ID".to_string(), cfg.id.clone());

        if matches!(cfg.network_policy, NetworkPolicy::CliBound) {
            let any_private = cfg.cli_net_bindings.values().any(|b| b.limits.allow_private_ips);
            for (k, v) in [
                ("HTTP_PROXY", "http://127.0.0.1:3128"), ("HTTPS_PROXY", "http://127.0.0.1:3128"),
                ("ALL_PROXY", "socks5h://127.0.0.1:1080"), ("http_proxy", "http://127.0.0.1:3128"),
                ("https_proxy", "http://127.0.0.1:3128"), ("all_proxy", "socks5h://127.0.0.1:1080"),
            ] { env_map.insert(k.to_string(), v.to_string()); }
            let mut no_proxy_entries: Vec<String> = if !any_private {
                vec!["localhost".into(), "127.0.0.1".into(), "127.0.0.2".into()]
            } else { vec!["127.0.0.2".into()] };
            if let Some(url) = keychain_url
                && let Some(hp) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))
                && let Some(host) = hp.split('/').next().and_then(|s| s.split(':').next())
                && !host.is_empty() && !no_proxy_entries.iter().any(|h| h == host)
            {
                no_proxy_entries.push(host.to_string());
            }
            let no_proxy = no_proxy_entries.join(",");
            env_map.insert("NO_PROXY".to_string(), no_proxy.clone());
            env_map.insert("no_proxy".to_string(), no_proxy);
        }
        if let Some(url) = keychain_url {
            env_map.insert("RSANDBOX_KEYCHAIN_URL".to_string(), url.to_string());
            env_map.insert("RSANDBOX_KEYCHAIN_TOKEN".to_string(), keychain_token.to_string());
        }
        env_map.into_iter().map(|(k, v)| CString::new(format!("{k}={v}")).map_err(|_| SandboxError::invalid_arg("environment variable contains NUL"))).collect()
    }

    fn mark_open_fds_cloexec_fallback() {
        if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
            for fd in rd.flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok()).filter(|&f| f >= 3) {
                unsafe {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 { let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC); }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use imp::{LinuxExecParams, run_linux_sandbox_exec};
