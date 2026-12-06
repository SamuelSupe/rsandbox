pub mod cgroup;
#[cfg(target_os = "linux")]
pub mod landlock;
#[cfg(target_os = "linux")]
pub mod mount;
#[cfg(target_os = "linux")]
pub mod net;
#[cfg(target_os = "linux")]
pub mod rlimit;
#[cfg(target_os = "linux")]
pub mod seccomp;
#[cfg(target_os = "linux")]
pub mod userns;

#[cfg(target_os = "linux")]
use crate::config::{
    CgroupMode, DataMountSpec, ExecResourceUsage, MountAccessMode, NetworkPolicy, SandboxConfig,
    normalize_sandbox_abs_path,
};
#[cfg(target_os = "linux")]
use crate::crypto::{DecryptReader, Dek, EncryptWriter, upper_domain_aad};
#[cfg(target_os = "linux")]
use crate::error::{ErrorCode, Result, SandboxError};
#[cfg(target_os = "linux")]
use crate::image::{pack_dir_targz_to_writer, unpack_targz_from_reader};
#[cfg(target_os = "linux")]
use crate::runtime::ExecResultData;
#[cfg(target_os = "linux")]
use crate::runtime::keychain_srv::{KeychainServerContext, start_keychain_http_server};
#[cfg(target_os = "linux")]
use crate::runtime::linux::mount::ResolvedDataMount;
#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::{NetExecSummary, PerCliNetFirewall, ShutdownSignal};
#[cfg(target_os = "linux")]
use crate::runtime::supervisor::{kill_stage2, open_pidfd, supervise_execution};
#[cfg(target_os = "linux")]
use crate::storage::{SandboxLayout, SandboxLock};
#[cfg(target_os = "linux")]
use crate::storage::encrypted_ws::{
    EncryptedWorkspaceIndex, flush_tmpfs_to_encrypted_cache,
    flush_tmpfs_to_encrypted_cache_returning_index, flush_tmpfs_to_encrypted_dir,
    populate_tmpfs_from_encrypted_cache, populate_tmpfs_from_encrypted_dir,
    sync_encrypted_cache_into_tmpfs,
};
#[cfg(target_os = "linux")]
use crate::storage::sqlite::KeychainEntry;
#[cfg(target_os = "linux")]
use zeroize::Zeroize;
#[cfg(target_os = "linux")]
use nix::fcntl::OFlag;
#[cfg(target_os = "linux")]
use nix::mount::{MntFlags, MsFlags, mount as nix_mount, umount2};
#[cfg(target_os = "linux")]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
#[cfg(target_os = "linux")]
use nix::sched::{CloneFlags, unshare};
#[cfg(target_os = "linux")]
use nix::sys::signal::{Signal, kill};
#[cfg(target_os = "linux")]
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
#[cfg(target_os = "linux")]
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
#[cfg(target_os = "linux")]
use nix::unistd::{ForkResult, Pid, chdir, dup2, fork, geteuid, getpid, getppid, pipe2, read, write};
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Instant;

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
struct SupervisorCleanupGuard {
    stage1_pid: Pid,
    stage2_pid: Option<Pid>,
    stage2_pidfd: Option<OwnedFd>,
    cgroup_lease: Option<cgroup::ExecCgroupLease>,
    reaped: bool,
    shutdown: Option<Arc<ShutdownSignal>>,
    firewall: Option<Arc<PerCliNetFirewall>>,
    kc_handle: Option<std::thread::JoinHandle<()>>,
    net_handles: Vec<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl SupervisorCleanupGuard {
    fn new(stage1_pid: Pid, cgroup_lease: Option<cgroup::ExecCgroupLease>) -> Self {
        Self {
            stage1_pid,
            stage2_pid: None,
            stage2_pidfd: None,
            cgroup_lease,
            reaped: false,
            shutdown: None,
            firewall: None,
            kc_handle: None,
            net_handles: Vec::new(),
        }
    }

    fn finish_and_join(&mut self) {
        if let Some(ref sd) = self.shutdown {
            sd.trigger();
        }
        if let Some(ref fw) = self.firewall {
            fw.close_helper_sock();
        }
        if let Some(h) = self.kc_handle.take() {
            let _ = h.join();
        }
        for h in self.net_handles.drain(..) {
            let _ = h.join();
        }
        if !self.reaped {
            let _ = waitpid_retry(self.stage1_pid);
            self.reaped = true;
        }
    }

    fn cleanup_cgroup(&mut self) {
        if let Some(mut lease) = self.cgroup_lease.take() {
            lease.cleanup();
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for SupervisorCleanupGuard {
    fn drop(&mut self) {
        if !self.reaped {
            if let Some(ref cg) = self.cgroup_lease
                && cg.is_attached()
            {
                cg.kill_all();
            }
            if let Some(s2) = self.stage2_pid {
                kill_stage2(s2, self.stage2_pidfd.as_ref());
            }
            let _ = kill(self.stage1_pid, Signal::SIGKILL);
        }
        self.finish_and_join();
        self.cleanup_cgroup();
    }
}

#[cfg(target_os = "linux")]
fn parse_stage_error(raw: &str, fallback: &str) -> SandboxError {
    if let Some(msg) = raw.strip_prefix("CRYPTO_AUTH_FAILED:") {
        return SandboxError::new(ErrorCode::CryptoAuthFailed, msg.trim());
    }
    if let Some(msg) = raw.strip_prefix("CRYPTO_KEY_REQUIRED:") {
        return SandboxError::new(ErrorCode::CryptoKeyRequired, msg.trim());
    }
    if let Some(msg) = raw.strip_prefix("CMD_NOT_ALLOWED:") {
        return SandboxError::new(ErrorCode::CommandNotAllowed, msg.trim());
    }
    SandboxError::new(
        ErrorCode::IsolationFailed,
        if raw.is_empty() { fallback } else { raw },
    )
}

#[cfg(target_os = "linux")]
fn waitpid_retry(pid: Pid) -> Option<WaitStatus> {
    loop {
        match waitpid(pid, None) {
            Ok(ws) => return Some(ws),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return None,
        }
    }
}

#[cfg(target_os = "linux")]
fn write_all_fd(fd: &OwnedFd, bytes: &[u8]) -> bool {
    let mut off = 0usize;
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

#[cfg(target_os = "linux")]
fn mount_private_tmpfs(target: &Path, opts: &str, label: &str) -> Result<()> {
    std::fs::create_dir_all(target)?;
    nix_mount(
        Some("tmpfs"),
        target,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(opts),
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("mount {label} failed: {e}"),
        )
    })
}

#[cfg(target_os = "linux")]
fn pidfd_has_exited(pidfd: Option<&OwnedFd>) -> bool {
    let Some(fd) = pidfd else {
        return false;
    };
    let mut pfd = [nix::poll::PollFd::new(
        std::os::fd::AsFd::as_fd(fd),
        nix::poll::PollFlags::POLLIN,
    )];
    matches!(nix::poll::poll(&mut pfd, nix::poll::PollTimeout::ZERO), Ok(n) if n > 0)
}

#[cfg(target_os = "linux")]
pub fn run_linux_sandbox_exec(params: LinuxExecParams<'_>) -> Result<ExecResultData> {
    let span = tracing::info_span!(
        "rsandbox.linux_exec",
        sandbox_id = %params.cfg.id,
        encrypted = params.cfg.encryption.is_some(),
        writable_rootfs = params.cfg.writable_rootfs
    );
    let _enter = span.enter();
    let started = Instant::now();
    let sandbox_id = params.cfg.id.clone();
    let res = run_linux_sandbox_exec_inner(params, started);
    let elapsed_secs = started.elapsed().as_secs_f64();
    let outcome_label = match &res {
        Ok(data) if data.oom_killed => "oom",
        Ok(data) if data.timed_out => "timeout",
        Ok(data) if data.exit_code == Some(0) => "ok",
        Ok(_) => "nonzero",
        Err(_) => "error",
    };
    metrics::counter!("rsandbox_linux_exec_total", "outcome" => outcome_label).increment(1);
    metrics::histogram!("rsandbox_linux_exec_duration_seconds").record(elapsed_secs);
    match &res {
        Ok(data) => {
            tracing::debug!(
                sandbox_id = %sandbox_id,
                exit_code = ?data.exit_code,
                signal = ?data.signal,
                timed_out = data.timed_out,
                oom_killed = data.oom_killed,
                cgroup_enforced = data.resource_usage.as_ref().is_some_and(|u| u.cgroup_enforced),
                duration_ms = data.duration_ms,
                "linux sandbox execution finished"
            );
        }
        Err(e) => {
            tracing::warn!(
                sandbox_id = %sandbox_id,
                error_code = %e.code.as_str(),
                error = %e.message,
                "linux sandbox execution failed"
            );
        }
    }
    res
}

#[cfg(target_os = "linux")]
fn run_linux_sandbox_exec_inner(
    params: LinuxExecParams<'_>,
    started: Instant,
) -> Result<ExecResultData> {
    if params.command.is_empty() {
        return Err(SandboxError::invalid_arg("command cannot be empty"));
    }
    let norm_workdir = normalize_sandbox_abs_path(params.workdir)?;
    let is_rootless = geteuid().as_raw() != 0;
    let isolate_net = !matches!(params.cfg.network_policy, NetworkPolicy::Host);
    let enable_cli_net_fw = matches!(params.cfg.network_policy, NetworkPolicy::CliBound);

    mount::prepare_resolv_conf_on_host(params.layout, params.cfg.network_policy)?;

    let effective_cgroup_mode = params
        .cgroup_mode_override
        .unwrap_or(params.cfg.limits.cgroup_mode);
    let cgroup_lease = cgroup::ExecCgroupLease::prepare(
        &params.cfg.id,
        &params.cfg.limits,
        params.cgroup_root,
        params.cgroup_leaf,
        params.cgroup_mode_override,
    )?;

    let (stdin_r, stdin_w) = create_cloexec_pipe()?;
    let (stdout_r, stdout_w) = create_cloexec_pipe()?;
    let (stderr_r, stderr_w) = create_cloexec_pipe()?;
    let (err_r, err_w) = create_cloexec_pipe()?;
    let (status_r, status_w) = create_cloexec_pipe()?;
    let (ready_r, ready_w) = create_cloexec_pipe()?;

    let net_pair: Option<(OwnedFd, OwnedFd)> = if enable_cli_net_fw {
        let (sup_fd, s1_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("socketpair(AF_UNIX, SOCK_SEQPACKET) failed: {e}"),
            )
        })?;
        Some((sup_fd, s1_fd))
    } else {
        None
    };

    let kc_pair: Option<(OwnedFd, OwnedFd)> = if params.keychain_enabled {
        let (sup_fd, s1_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("socketpair(AF_UNIX, SOCK_SEQPACKET) for keychain failed: {e}"),
            )
        })?;
        Some((sup_fd, s1_fd))
    } else {
        None
    };

    let mut dek_handoff = params.encryption_dek;
    let mut kc_entries_host = params.keychain_entries;
    let kc_token = zeroize::Zeroizing::new(params.keychain_token);
    let parent_pid = getpid();

    // Must be strictly single-threaded here so Stage 1 can safely call `unshare(CLONE_NEWUSER)`!
    let fork_res = unsafe { fork() }.map_err(|e| {
        SandboxError::new(ErrorCode::IsolationFailed, format!("fork Stage 1 failed: {e}"))
    })?;

    match fork_res {
        ForkResult::Child => {
            // ---------------- STAGE 1 CHILD ----------------
            // Never let Stage 1 run `ExecCgroupLease::drop()` (Host Supervisor owns cgroup lifecycle).
            std::mem::forget(cgroup_lease);
            // Disable core dumps immediately so Stage 1 key material (DEK / volume keys / token)
            // can never be dumped on crash. (Defer PR_SET_DUMPABLE=0 until after writing
            // /proc/self/{setgroups,uid_map,gid_map} inside userns::enter_sandbox_namespaces.)
            unsafe {
                let zero_core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero_core);
            }
            // CRITICAL: Immediately wipe host decrypted keychain map from Stage 1's address space!
            for entry in kc_entries_host.values_mut() {
                entry.value.zeroize();
            }
            kc_entries_host.clear();
            drop(kc_entries_host);
            let kc_s1_fd = kc_pair.map(|(sup_fd, s1_fd)| {
                drop(sup_fd);
                s1_fd
            });
            drop(stdout_r);
            drop(stderr_r);
            drop(err_r);
            drop(status_r);
            drop(ready_w);
            drop(stdin_w);

            let net_s1_fd = net_pair.map(|(sup_fd, s1_fd)| {
                drop(sup_fd);
                s1_fd
            });

            unsafe {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            }
            if getppid() != parent_pid {
                unsafe { libc::_exit(125) };
            }

            if let Err(e) = stage1_main(
                params.layout,
                params.cfg,
                params.effective_base_rootfs,
                &norm_workdir,
                params.extra_env,
                params.command,
                params.data_mounts,
                is_rootless,
                isolate_net,
                params.tty,
                params.interactive,
                params.sync_ctrl_fd,
                stdin_r,
                stdout_w,
                stderr_w,
                &err_w,
                status_w,
                ready_r,
                net_s1_fd,
                kc_s1_fd,
                kc_token,
                dek_handoff,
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
            // ---------------- HOST SUPERVISOR ----------------
            if let Some(ctrl_fd) = params.sync_ctrl_fd
                && ctrl_fd > 2
            {
                unsafe {
                    let _ = libc::close(ctrl_fd);
                }
            }
            let encrypted_persistence =
                dek_handoff.is_some() || params.data_mounts.iter().any(|m| m.encrypted);
            if let Some(ref mut d) = dek_handoff {
                d.zeroize_now();
            }
            drop(dek_handoff);
            let kc_sup_fd = kc_pair.map(|(sup_fd, s1_fd)| {
                drop(s1_fd);
                sup_fd
            });
            drop(stdin_r);
            drop(stdout_w);
            drop(stderr_w);
            drop(err_w);
            drop(status_w);
            drop(ready_r);

            let net_sup_fd = net_pair.map(|(sup_fd, s1_fd)| {
                drop(s1_fd);
                sup_fd
            });

            let mut guard = SupervisorCleanupGuard::new(stage1_pid, cgroup_lease);

            // Read `stage2_host_pid` (4 bytes) from Stage 1
            let mut pid_buf = [0u8; 4];
            let got_pid = read_exact_fd(&status_r, &mut pid_buf);
            if !got_pid {
                let err_msg = drain_fd_string(&err_r);
                guard.finish_and_join();
                return Err(parse_stage_error(
                    &err_msg,
                    "Stage 1 failed before spawning sandbox PID 1",
                ));
            }
            let stage2_host_pid = i32::from_le_bytes(pid_buf);
            let s2_pid = Pid::from_raw(stage2_host_pid);
            guard.stage2_pid = Some(s2_pid);
            guard.stage2_pidfd = open_pidfd(s2_pid);

            // Start Per-CLI Network Firewall + optional In-Sandbox Read-Only Keychain HTTP Server
            if kc_sup_fd.is_some() || net_sup_fd.is_some() {
                let shutdown = Arc::new(ShutdownSignal::new()?);
                guard.shutdown = Some(Arc::clone(&shutdown));

                if let Some(kc_fd) = kc_sup_fd {
                    let kc_listener = net::recv_keychain_listener(kc_fd.as_raw_fd())?;
                    drop(kc_fd);
                    guard.kc_handle = Some(start_keychain_http_server(
                        kc_listener,
                        KeychainServerContext {
                            entries: kc_entries_host,
                            token: (*kc_token).clone(),
                        },
                        Arc::clone(&shutdown),
                    ));
                }

                if let Some(sup_fd) = net_sup_fd {
                    let (dns_udp, dns_tcp, http_proxy, socks_proxy) =
                        net::recv_initial_gateway_sockets(sup_fd.as_raw_fd())?;
                    let fw = Arc::new(PerCliNetFirewall::new(
                        stage2_host_pid,
                        params.layout.sealed_bins_dir(),
                        params.cfg.cli_net_bindings.clone(),
                        sup_fd,
                        Arc::clone(&shutdown),
                    )?);
                    guard.net_handles =
                        fw.start_gateway_workers(dns_udp, dns_tcp, http_proxy, socks_proxy)?;
                    guard.firewall = Some(fw);
                }
            }

            // Attach Stage 2 to its per-exec cgroups v2 leaf BEFORE releasing it to run `execve`.
            // Stage 1 remains outside the workload cgroup so encrypted tmpfs flush survives Stage 2 OOM!
            let mut cgroup_mem_active = false;
            if let Some(ref mut lease) = guard.cgroup_lease
                && !pidfd_has_exited(guard.stage2_pidfd.as_ref())
            {
                match lease.attach_pid(s2_pid) {
                    Ok(()) => {
                        cgroup_mem_active = lease.memory_enforced();
                    }
                    Err(e) if effective_cgroup_mode == CgroupMode::Required => {
                        drop(ready_w);
                        // If Stage 2 exited before attach (ESRCH), wait for Stage 1 and drain
                        // `err_r` first so real mount/chdir/crypto errors aren't masked by ESRCH!
                        if pidfd_has_exited(guard.stage2_pidfd.as_ref())
                            || e.message.contains("No such process")
                        {
                            guard.finish_and_join();
                            let setup_err = drain_fd_string(&err_r);
                            if !setup_err.is_empty() {
                                return Err(parse_stage_error(
                                    &setup_err,
                                    "sandbox execution failed",
                                ));
                            }
                        }
                        return Err(e);
                    }
                    Err(_) => {}
                }
            }

            // Release Stage 2 to run `execve`:
            //   'C' = cgroups v2 memory controller attached & active (decouple RLIMIT_AS)
            //   'F' = fallback mode (apply RLIMIT_AS if memory_limit_bytes is set)
            let ready_byte = if cgroup_mem_active { b"C" } else { b"F" };
            let _ = write_all_fd(&ready_w, ready_byte);
            drop(ready_w);

            let cg_kill = guard.cgroup_lease.as_ref().and_then(|lease| {
                lease.is_attached().then(|| {
                    let leaf = lease.leaf_dir().to_path_buf();
                    move || cgroup::kill_cgroup_dir(&leaf)
                })
            });
            let cg_kill_ref: Option<&dyn Fn()> = cg_kill.as_ref().map(|f| f as &dyn Fn());

            let (sup_stdin_w, sup_stdin_data, sup_stream_stdio) =
                if params.tty || params.interactive {
                    drop(stdin_w);
                    (None, None, false)
                } else {
                    (Some(stdin_w), params.stdin_data, params.stream_stdio)
                };

            let sup_outcome = supervise_execution(
                stage1_pid,
                s2_pid,
                guard.stage2_pidfd.as_ref(),
                cg_kill_ref,
                sup_stdin_w,
                sup_stdin_data,
                stdout_r,
                stderr_r,
                status_r,
                params.timeout_ms,
                params.max_output_bytes,
                sup_stream_stdio,
                encrypted_persistence,
            )?;

            // Shut down eventfd servers, join all initial + dynamic gateway workers, and reap Stage 1.
            guard.finish_and_join();

            // Collect per-exec cgroups v2 resource telemetry BEFORE removing the leaf directory.
            let resource_usage = match guard.cgroup_lease.as_ref() {
                Some(lease) if lease.is_attached() => Some(lease.collect_usage()),
                _ => Some(ExecResourceUsage {
                    cgroup_enforced: false,
                    ..Default::default()
                }),
            };
            let oom_killed = resource_usage.as_ref().is_some_and(|u| u.oom_killed);
            guard.cleanup_cgroup();

            let setup_err = drain_fd_string(&err_r);
            if !setup_err.is_empty() {
                return Err(parse_stage_error(&setup_err, "sandbox execution failed"));
            }

            if sup_outcome.missing_status {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    "supervisor lost final persistence and process status",
                ));
            }

            let net_summary = match (&guard.firewall, params.cfg.network_policy) {
                (Some(fw), _) => Some(fw.build_summary()),
                (None, NetworkPolicy::Isolated) => Some(NetExecSummary::empty("isolated")),
                (None, NetworkPolicy::Host) => Some(NetExecSummary::empty("host")),
                _ => None,
            };

            let duration_ms = started.elapsed().as_millis() as u64;

            Ok(ExecResultData {
                exit_code: sup_outcome.exit_code,
                signal: sup_outcome.signal,
                timed_out: sup_outcome.timed_out,
                oom_killed,
                duration_ms,
                stdout: String::from_utf8_lossy(&sup_outcome.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&sup_outcome.stderr).into_owned(),
                stdout_truncated: sup_outcome.stdout_truncated,
                stderr_truncated: sup_outcome.stderr_truncated,
                net: net_summary,
                resource_usage,
            })
        }
    }
}

#[cfg(target_os = "linux")]
struct Stage1EncryptedVolume {
    scope_id: String,
    ct_root: std::path::PathBuf,
    index_path: std::path::PathBuf,
    tmpfs_dir: std::path::PathBuf,
    vol_dek: Dek,
    prev_index: EncryptedWorkspaceIndex,
    mode: MountAccessMode,
}

#[cfg(target_os = "linux")]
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
    net_s1_fd: Option<OwnedFd>,
    kc_s1_fd: Option<OwnedFd>,
    mut keychain_token: zeroize::Zeroizing<String>,
    mut encryption_dek: Option<Dek>,
) -> Result<()> {
    userns::enter_sandbox_namespaces(isolate_net)?;
    // Now that `/proc/self/{setgroups,uid_map,gid_map}` have been written, lock Stage 1
    // non-dumpable so no unprivileged peer can ptrace Stage 1 while it handles DEKs.
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    if isolate_net {
        net::bring_up_loopback()?;
    }

    // Bind ephemeral in-sandbox read-only Keychain HTTP listener and initial per-CLI gateway
    // sockets inside the sandbox netns and pass their FDs to Host Supervisor via SCM_RIGHTS
    // BEFORE fork2 (so Stage 2 never inherits any listener FD).
    let keychain_url = if let Some(kc_fd) = kc_s1_fd {
        let url = net::bind_and_pass_keychain_listener(kc_fd.as_raw_fd())?;
        drop(kc_fd);
        Some(url)
    } else {
        None
    };
    if let Some(ref helper_fd) = net_s1_fd {
        net::bind_and_pass_initial_gateway_sockets(helper_fd.as_raw_fd())?;
    }

    // Isolate Stage 1's mount namespace (`mnt_ns_1`) from the host before mounting any private tmpfs!
    nix_mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("Stage 1 mount('/', MS_REC|MS_PRIVATE) failed: {e}"),
        )
    })?;

    let sync_ctrl_owned = sync_ctrl_fd
        .filter(|&fd| fd > 2)
        .map(|fd| unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) });

    // If `--encrypted` is enabled, mount a quota-bounded private RAM `tmpfs` inside `mnt_ns_1`
    // (completely invisible on the host!) and decrypt the host ciphertext cache into RAM.
    // For worker-managed long-lived sessions (`sync_ctrl_owned.is_some()`), hold the exclusive
    // `SandboxLock` during initial hydration so concurrent sessions or host FS operations never
    // race on `.staging`/`.previous` flush recovery.
    let mut prev_enc_index: Option<EncryptedWorkspaceIndex> = None;
    let mut mounted_upper_tmpfs = false;
    if let Some(ref dek) = encryption_dek {
        let _hydrate_lock = if sync_ctrl_owned.is_some() {
            Some(SandboxLock::exclusive_blocking(&layout.lock_path())?)
        } else {
            None
        };
        let plain_mnt = layout.plain_tmpfs_dir();
        let quota_bytes = cfg.limits.storage_quota_bytes.max(1024 * 1024);
        let opts = format!("size={quota_bytes},mode=0700");
        mount_private_tmpfs(&plain_mnt, &opts, "private encrypted workspace tmpfs")?;

        let idx = populate_tmpfs_from_encrypted_cache(layout, dek, &plain_mnt)?;
        prev_enc_index = Some(idx);

        if cfg.writable_rootfs {
            // CRITICAL: OverlayFS requires `upperdir` and `workdir` to reside on the SAME
            // mounted filesystem superblock. Mount a SINGLE tmpfs and place `upper/` and `work/`
            // subdirectories inside it!
            let up_base = layout.upper_tmpfs_dir();
            mount_private_tmpfs(&up_base, &opts, "private encrypted upper/work tmpfs")?;
            let up_sub = up_base.join("upper");
            let wk_sub = up_base.join("work");
            std::fs::create_dir_all(&up_sub)?;
            std::fs::create_dir_all(&wk_sub)?;
            mounted_upper_tmpfs = true;

            if layout.upper_enc_path().is_file() {
                // Stream-decrypt & gunzip-untar directly into tmpfs without staging a temporary
                // `.tar.gz` copy inside tmpfs (eliminates 2x tmpfs space / ENOSPC at >50% quota).
                let reader = std::fs::File::open(layout.upper_enc_path())?;
                let mut dec = DecryptReader::new(dek, &upper_domain_aad(&layout.id), reader)?;
                unpack_targz_from_reader(&mut dec, &up_sub)?;
                dec.finish_auth()?;
            }
        }
    }

    // Resolve data mounts: for any encrypted mount (`enc=<vol_id>`), mount a private Stage 1 RAM tmpfs
    // and stream-decrypt its host ciphertext directory (`<host_source>/blobs` + `.encrypted_index.json`).
    let mut stage1_enc_vols: Vec<Stage1EncryptedVolume> = Vec::new();
    let mut resolved_data_mounts: Vec<ResolvedDataMount> = Vec::with_capacity(data_mounts.len());
    for (idx, dm) in data_mounts.iter().enumerate() {
        if dm.encrypted {
            let sandbox_dek = encryption_dek.as_ref().ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::CryptoKeyRequired,
                    format!(
                        "encrypted data mount '{}' requires an --encrypted sandbox with master KEK",
                        dm.target
                    ),
                )
            })?;
            let vol_id = dm
                .volume_id
                .clone()
                .unwrap_or_else(|| dm.target.trim_start_matches("/data/").replace('/', "_"));
            let vol_dek = sandbox_dek.derive_volume_key(&vol_id)?;
            let scope_id = format!("{}:vol:{vol_id}", layout.id);
            let ct_root = dm.host_source.join("blobs");
            let index_path = dm.host_source.join(".encrypted_index.json");
            if dm.mode == MountAccessMode::Rw {
                std::fs::create_dir_all(&ct_root)?;
            }
            let tmpfs_dir = layout.vol_tmpfs_dir(idx);
            std::fs::create_dir_all(&tmpfs_dir)?;

            let quota_bytes = cfg.limits.storage_quota_bytes.max(1024 * 1024);
            let opts = format!("size={quota_bytes},mode=0700");
            mount_private_tmpfs(
                &tmpfs_dir,
                &opts,
                &format!("private encrypted volume tmpfs '{}'", dm.target),
            )?;

            let prev_idx = populate_tmpfs_from_encrypted_dir(
                &scope_id,
                &ct_root,
                &index_path,
                &vol_dek,
                &tmpfs_dir,
            )?;

            resolved_data_mounts.push(ResolvedDataMount {
                spec: dm.clone(),
                effective_host_source: tmpfs_dir.clone(),
            });
            stage1_enc_vols.push(Stage1EncryptedVolume {
                scope_id,
                ct_root,
                index_path,
                tmpfs_dir,
                vol_dek,
                prev_index: prev_idx,
                mode: dm.mode,
            });
        } else {
            resolved_data_mounts.push(ResolvedDataMount {
                spec: dm.clone(),
                effective_host_source: dm.host_source.clone(),
            });
        }
    }

    let fork2 = unsafe { fork() }.map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("fork Stage 2 (PID 1) failed: {e}"),
        )
    })?;

    match fork2 {
        ForkResult::Child => {
            // ---------------- STAGE 2 CHILD (PID 1 INSIDE SANDBOX) ----------------
            // CRITICAL: Wipe DEK and all derived volume DEKs from Stage 2's address space BEFORE mounting or execve!
            let is_encrypted = encryption_dek.is_some();
            let has_stage1_tmpfs = is_encrypted || !stage1_enc_vols.is_empty();
            if let Some(ref mut d) = encryption_dek {
                d.zeroize_now();
            }
            drop(encryption_dek);
            for mut ev in stage1_enc_vols {
                ev.vol_dek.zeroize_now();
            }
            drop(prev_enc_index);
            drop(net_s1_fd);
            if let Some(ctrl_fd) = sync_ctrl_fd
                && ctrl_fd > 2
            {
                unsafe {
                    let _ = libc::close(ctrl_fd);
                }
            }
            // Close Stage 1's status_w pipe fd cleanly by ownership drop (no unsafe raw close).
            drop(status_w);

            // Stage 2 is PID 1 of a fresh CLONE_NEWPID namespace (so getppid() is always 0);
            // PR_SET_PDEATHSIG plus the `ready_r` EOF check ensures no orphan survives.
            unsafe {
                let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            }

            if has_stage1_tmpfs {
                // Enter child mount namespace `mnt_ns_2` inheriting Stage 1's mounted tmpfs so
                // Stage 2's `pivot_root` + `umount2(MNT_DETACH)` does NOT detach host `/` in Stage 1!
                if let Err(e) = unshare(CloneFlags::CLONE_NEWNS) {
                    let msg = format!("Stage 2 unshare(CLONE_NEWNS) failed: {e}");
                    let _ = write_all_fd(err_w, msg.as_bytes());
                    unsafe { libc::_exit(126) };
                }
            }

            let plain_mnt = layout.plain_tmpfs_dir();
            let up_base = layout.upper_tmpfs_dir();
            let up_sub = up_base.join("upper");
            let wk_sub = up_base.join("work");
            let ws_override = if is_encrypted {
                Some(plain_mnt.as_path())
            } else {
                None
            };
            let upper_override = if mounted_upper_tmpfs {
                Some((up_sub.as_path(), wk_sub.as_path()))
            } else {
                None
            };

            if let Err(e) = stage2_pid1_main(
                layout,
                cfg,
                effective_base_rootfs,
                workdir,
                extra_env,
                command,
                is_rootless,
                tty,
                interactive,
                stdin_r,
                stdout_w,
                stderr_w,
                ready_r,
                ws_override,
                upper_override,
                &resolved_data_mounts,
                keychain_url.as_deref(),
                &keychain_token,
            ) {
                let payload = if e.code == ErrorCode::CommandNotAllowed {
                    format!("CMD_NOT_ALLOWED:{}", e.message)
                } else {
                    e.message
                };
                let _ = write_all_fd(err_w, payload.as_bytes());
                unsafe { libc::_exit(126) };
            }
            unsafe { libc::_exit(0) };
        }
        ForkResult::Parent { child: stage2_pid } => {
            keychain_token.zeroize();
            drop(stdin_r);
            drop(stdout_w);
            drop(stderr_w);
            drop(ready_r);

            // 1) Report Stage 2's host PID to Host Supervisor
            let pid_bytes = stage2_pid.as_raw().to_le_bytes();
            let _ = write_all_fd(&status_w, &pid_bytes);

            // 2) Zero-polling wait for Stage 2 PID 1 (handling dynamic DNS->synthetic-IP binds
            //    and optional Worker live flush/sync/signal control commands).
            let final_status = if net_s1_fd.is_some() || sync_ctrl_owned.is_some() {
                wait_stage2_with_controls(
                    stage2_pid,
                    net_s1_fd.as_ref(),
                    sync_ctrl_owned.as_ref(),
                    layout,
                    encryption_dek.as_ref(),
                    &mut prev_enc_index,
                    mounted_upper_tmpfs,
                    &mut stage1_enc_vols,
                )
            } else {
                waitpid_retry(stage2_pid)
            };

            let mut persistence_error = None;
            // 3) Flush modified RAM tmpfs back to host encrypted cache & immediately zeroize DEK!
            if let (Some(dek), Some(prev_idx)) = (encryption_dek.as_mut(), prev_enc_index.as_ref()) {
                let _final_lock = if sync_ctrl_owned.is_some() {
                    Some(SandboxLock::exclusive_blocking(&layout.lock_path())?)
                } else {
                    None
                };
                let plain_mnt = layout.plain_tmpfs_dir();
                let flush_res = flush_tmpfs_to_encrypted_cache(layout, dek, &plain_mnt, prev_idx);
                let _ = umount2(&plain_mnt, MntFlags::MNT_DETACH);

                if mounted_upper_tmpfs {
                    let up_base = layout.upper_tmpfs_dir();
                    if let Err(e) = persist_stage1_upper_tmpfs(layout, dek, &up_base) {
                        persistence_error = Some(e);
                    }
                    let _ = umount2(&up_base, MntFlags::MNT_DETACH);
                }

                dek.zeroize_now();
                if let Err(e) = flush_res {
                    persistence_error = Some(e);
                }
            }

            // 3b) Flush modified encrypted RW data volumes back to host ciphertext cache & zeroize volume DEKs!
            for mut ev in stage1_enc_vols {
                if ev.mode == MountAccessMode::Rw
                    && let Err(e) = flush_tmpfs_to_encrypted_dir(
                        &ev.scope_id,
                        &ev.ct_root,
                        &ev.index_path,
                        &ev.vol_dek,
                        &ev.tmpfs_dir,
                        &ev.prev_index,
                    )
                {
                    persistence_error.get_or_insert(e);
                }
                let _ = umount2(&ev.tmpfs_dir, MntFlags::MNT_DETACH);
                let _ = std::fs::remove_dir(&ev.tmpfs_dir);
                ev.vol_dek.zeroize_now();
            }

            if let Some(err) = persistence_error {
                return Err(err);
            }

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

#[cfg(target_os = "linux")]
fn persist_stage1_upper_tmpfs(layout: &SandboxLayout, dek: &Dek, up_base: &Path) -> Result<()> {
    let up_sub = up_base.join("upper");
    if std::fs::read_dir(&up_sub)?.next().transpose()?.is_some() {
        use std::io::Write as _;
        // Stream tar -> gzip -> RSBXENC1 directly to host ciphertext tempfile
        // (zero plaintext on host disk, zero double-space tmpfs staging!).
        let tmp = tempfile::Builder::new()
            .prefix(".upper_enc_")
            .tempfile_in(&layout.root)?;
        let bw = std::io::BufWriter::with_capacity(64 * 1024, tmp.as_file());
        let enc = EncryptWriter::new(dek, &upper_domain_aad(&layout.id), bw)?;
        let enc = pack_dir_targz_to_writer(&up_sub, enc)?;
        let mut bw = enc.finish()?;
        bw.flush()?;
        drop(bw);
        tmp.as_file().sync_data()?;
        tmp.persist(layout.upper_enc_path()).map_err(|e| e.error)?;
    } else if layout.upper_enc_path().exists() {
        std::fs::remove_file(layout.upper_enc_path())?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn signal_stage2_and_children(stage2_pid: Pid, sig: Signal) {
    // Recursively walk the Stage 2 descendant tree (BFS with cycle/cap guard) so grandchildren
    // (e.g. `sh -> make -> gcc`) receive SIGINT/SIGTERM/SIGKILL before Stage 2 PID 1.
    let mut visited = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut descendants = Vec::new();
    let root_raw = stage2_pid.as_raw();
    visited.insert(root_raw);
    queue.push_back(root_raw);

    while let Some(pid_raw) = queue.pop_front() {
        if descendants.len() >= 1024 {
            break;
        }
        let task_dir = format!("/proc/{pid_raw}/task");
        let Ok(entries) = std::fs::read_dir(&task_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(raw) = std::fs::read_to_string(&children_path) {
                for tok in raw.split_whitespace() {
                    if let Ok(cpid) = tok.parse::<i32>()
                        && cpid > 1
                        && visited.insert(cpid)
                    {
                        descendants.push(cpid);
                        queue.push_back(cpid);
                    }
                }
            }
        }
    }
    // Signal deepest descendants first, then Stage 2 PID 1 itself.
    for cpid in descendants.into_iter().rev() {
        let _ = kill(Pid::from_raw(cpid), sig);
    }
    let _ = kill(stage2_pid, sig);
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn wait_stage2_with_controls(
    stage2_pid: Pid,
    helper_fd: Option<&OwnedFd>,
    sync_ctrl_fd: Option<&OwnedFd>,
    layout: &SandboxLayout,
    dek: Option<&Dek>,
    prev_enc_index: &mut Option<EncryptedWorkspaceIndex>,
    mounted_upper_tmpfs: bool,
    stage1_enc_vols: &mut [Stage1EncryptedVolume],
) -> Option<WaitStatus> {
    let pidfd_opt: Option<OwnedFd> = open_pidfd(stage2_pid);

    let mut helper_active = helper_fd.is_some();
    let mut ctrl_active = sync_ctrl_fd.is_some();
    loop {
        match waitpid(stage2_pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(ws) => return Some(ws),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return None,
        }

        if !helper_active && !ctrl_active {
            return waitpid_retry(stage2_pid);
        }

        let mut pfds: Vec<PollFd<'_>> = Vec::with_capacity(3);
        let mut roles: Vec<u8> = Vec::with_capacity(3); // 1=helper, 2=ctrl, 3=pidfd
        if helper_active
            && let Some(hfd) = helper_fd
        {
            pfds.push(PollFd::new(hfd.as_fd(), PollFlags::POLLIN));
            roles.push(1);
        }
        if ctrl_active
            && let Some(cfd) = sync_ctrl_fd
        {
            pfds.push(PollFd::new(cfd.as_fd(), PollFlags::POLLIN));
            roles.push(2);
        }
        let timeout = if let Some(ref pidfd) = pidfd_opt {
            pfds.push(PollFd::new(pidfd.as_fd(), PollFlags::POLLIN));
            roles.push(3);
            PollTimeout::NONE
        } else {
            PollTimeout::from(5u16)
        };

        let ready = match poll(&mut pfds, timeout) {
            Ok(n) => n,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => continue,
        };
        if ready == 0 {
            continue;
        }

        for (pfd, role) in pfds.iter().zip(roles.iter()) {
            let Some(rev) = pfd.revents() else {
                continue;
            };
            if rev.is_empty() {
                continue;
            }
            match role {
                1 => {
                    if let Some(hfd) = helper_fd {
                        if rev.contains(PollFlags::POLLIN) {
                            if !net::handle_stage1_dynamic_bind(hfd.as_raw_fd()) {
                                helper_active = false;
                            }
                        } else if rev.intersects(
                            PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL,
                        ) {
                            helper_active = false;
                        }
                    }
                }
                2 => {
                    if let Some(cfd) = sync_ctrl_fd {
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
                                    let reply = match cmd[0] {
                                        b'F' => {
                                            if let (Some(d), Some(prev)) =
                                                (dek, prev_enc_index.as_ref())
                                            {
                                                let plain_mnt = layout.plain_tmpfs_dir();
                                                let res = (|| -> Result<EncryptedWorkspaceIndex> {
                                                    let _lk = SandboxLock::exclusive_blocking(
                                                        &layout.lock_path(),
                                                    )?;
                                                    let next_idx =
                                                        flush_tmpfs_to_encrypted_cache_returning_index(
                                                            layout, d, &plain_mnt, prev,
                                                        )?;
                                                    if mounted_upper_tmpfs {
                                                        persist_stage1_upper_tmpfs(
                                                            layout,
                                                            d,
                                                            &layout.upper_tmpfs_dir(),
                                                        )?;
                                                    }
                                                    for ev in stage1_enc_vols.iter_mut() {
                                                        if ev.mode == MountAccessMode::Rw {
                                                            let v_next =
                                                                crate::storage::encrypted_ws::flush_tmpfs_to_encrypted_dir_returning_index(
                                                                    &ev.scope_id,
                                                                    &ev.ct_root,
                                                                    &ev.index_path,
                                                                    &ev.vol_dek,
                                                                    &ev.tmpfs_dir,
                                                                    &ev.prev_index,
                                                                )?;
                                                            ev.prev_index = v_next;
                                                        }
                                                    }
                                                    Ok(next_idx)
                                                })();
                                                match res {
                                                    Ok(next_idx) => {
                                                        *prev_enc_index = Some(next_idx);
                                                        b'O'
                                                    }
                                                    Err(_) => b'E',
                                                }
                                            } else {
                                                b'O'
                                            }
                                        }
                                        b'S' => {
                                            if let (Some(d), Some(prev)) =
                                                (dek, prev_enc_index.as_ref())
                                            {
                                                let plain_mnt = layout.plain_tmpfs_dir();
                                                let res = (|| -> Result<EncryptedWorkspaceIndex> {
                                                    let _lk = SandboxLock::exclusive_blocking(
                                                        &layout.lock_path(),
                                                    )?;
                                                    sync_encrypted_cache_into_tmpfs(
                                                        layout, d, &plain_mnt, prev,
                                                    )
                                                })();
                                                match res {
                                                    Ok(next_idx) => {
                                                        *prev_enc_index = Some(next_idx);
                                                        b'O'
                                                    }
                                                    Err(_) => b'E',
                                                }
                                            } else {
                                                b'O'
                                            }
                                        }
                                        b'I' => {
                                            signal_stage2_and_children(stage2_pid, Signal::SIGINT);
                                            b'O'
                                        }
                                        b'T' => {
                                            signal_stage2_and_children(stage2_pid, Signal::SIGTERM);
                                            b'O'
                                        }
                                        b'K' => {
                                            // Force-kill Stage 2 & descendants WITHOUT killing Stage 1,
                                            // so Stage 1 still completes its final encrypted flush!
                                            signal_stage2_and_children(stage2_pid, Signal::SIGKILL);
                                            b'O'
                                        }
                                        _ => b'E',
                                    };
                                    if !write_all_fd(cfd, &[reply]) {
                                        ctrl_active = false;
                                    }
                                }
                                _ => {
                                    ctrl_active = false;
                                }
                            }
                        } else if rev.intersects(
                            PollFlags::POLLHUP | PollFlags::POLLERR | PollFlags::POLLNVAL,
                        ) {
                            ctrl_active = false;
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(target_os = "linux")]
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
        // Keep inherited PTY slave FDs (0, 1, 2) and attach FD 0 as Stage 2's controlling terminal.
        drop(stdin_r);
        drop(stdout_w);
        drop(stderr_w);
        unsafe {
            let _ = libc::setsid();
            let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 0);
        }
    } else if interactive {
        // Keep inherited streaming pipe FDs (0, 1, 2) directly without PTY/controlling terminal.
        drop(stdin_r);
        drop(stdout_w);
        drop(stderr_w);
    } else {
        dup2(stdin_r.as_raw_fd(), 0).map_err(|e| {
            SandboxError::new(ErrorCode::IsolationFailed, format!("dup2 stdin failed: {e}"))
        })?;
        dup2(stdout_w.as_raw_fd(), 1).map_err(|e| {
            SandboxError::new(ErrorCode::IsolationFailed, format!("dup2 stdout failed: {e}"))
        })?;
        dup2(stderr_w.as_raw_fd(), 2).map_err(|e| {
            SandboxError::new(ErrorCode::IsolationFailed, format!("dup2 stderr failed: {e}"))
        })?;
        drop(stdin_r);
        drop(stdout_w);
        drop(stderr_w);
    }

    mount::setup_mounts_and_pivot_root(
        layout,
        cfg,
        effective_base_rootfs,
        is_rootless,
        workspace_src_override,
        upper_work_override,
        data_mounts,
    )?;

    std::fs::create_dir_all(workdir).ok();
    chdir(workdir).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("chdir('{workdir}') inside sandbox failed: {e}"),
        )
    })?;

    // Wait for Host Supervisor signal confirming network firewall, keychain server, and cgroup attachment are ready.
    let mut rbuf = [0u8; 1];
    if !read_exact_fd(&ready_r, &mut rbuf) || !matches!(rbuf[0], b'C' | b'F') {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            "host supervisor aborted before signaling sandbox readiness",
        ));
    }
    let cgroup_memory_enforced = rbuf[0] == b'C';
    drop(ready_r);

    // Isolate `/proc/self/cgroup` view (captures the attached exec leaf as `/`, hiding host hierarchy).
    let _ = unshare(CloneFlags::CLONE_NEWCGROUP);

    let effective_path = extra_env
        .get("PATH")
        .or_else(|| cfg.env.get("PATH"))
        .map(String::as_str);
    let resolved_prog =
        resolve_command_in_sandbox(&command[0], cfg.allow_cmds.as_deref(), effective_path)?;

    // Apply resource limits, drop all userns capabilities, lock `PR_SET_NO_NEW_PRIVS`, Landlock, and Seccomp
    rlimit::apply_rlimits_caps_and_no_new_privs(&cfg.limits)?;
    let raw_specs: Vec<DataMountSpec> = data_mounts.iter().map(|m| m.spec.clone()).collect();
    let _ = landlock::apply_landlock(cfg.writable_rootfs, &raw_specs)?;
    seccomp::install_seccomp_filter()?;

    let env_cstrings =
        build_sandbox_env(cfg, workdir, extra_env, keychain_url, keychain_token, tty)?;
    let env_ptrs: Vec<*const libc::c_char> = env_cstrings
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    let prog_c = CString::new(resolved_prog.as_str())
        .map_err(|_| SandboxError::invalid_arg("command contains NUL"))?;
    let mut arg_cstrings = Vec::with_capacity(command.len());
    for arg in command {
        arg_cstrings.push(
            CString::new(arg.as_str())
                .map_err(|_| SandboxError::invalid_arg("argument contains NUL"))?,
        );
    }
    let arg_ptrs: Vec<*const libc::c_char> = arg_cstrings
        .iter()
        .map(|s| s.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();

    // Mark all host FDs >= 3 CLOEXEC BEFORE `apply_memory_limit` because the `/proc/self/fd`
    // fallback allocates heap memory (which could fail under tight `RLIMIT_AS`).
    unsafe {
        const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;
        let rc = libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            u32::MAX as libc::c_uint,
            CLOSE_RANGE_CLOEXEC,
        );
        if rc != 0 {
            mark_open_fds_cloexec_fallback();
        }
    }

    // Apply `RLIMIT_AS` AFTER all Rust env/argv/seccomp/landlock/FD allocations finish.
    // When `cgroup_memory_enforced` is true, `memory_limit_bytes` is enforced via cgroups v2
    // `memory.max` instead of `RLIMIT_AS`.
    rlimit::apply_memory_limit(&cfg.limits, cgroup_memory_enforced)?;

    // Restore default POSIX signal dispositions (Rust sets SIGPIPE=SIG_IGN, breaking pipelines).
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        libc::execve(prog_c.as_ptr(), arg_ptrs.as_ptr(), env_ptrs.as_ptr());
    }
    let err = std::io::Error::last_os_error();
    Err(SandboxError::new(
        ErrorCode::IsolationFailed,
        format!("execve('{resolved_prog}') failed: {err}"),
    ))
}

#[cfg(target_os = "linux")]
fn is_regular_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
const TRUSTED_BIN_DIRS: &[&str] = crate::util::STANDARD_SYSTEM_BIN_DIRS;

#[cfg(target_os = "linux")]
fn is_under_trusted_bin_dir(path: &Path) -> bool {
    path.parent()
        .and_then(|p| p.to_str())
        .is_some_and(|dir| TRUSTED_BIN_DIRS.contains(&dir))
}

#[cfg(target_os = "linux")]
fn resolve_command_in_sandbox(
    cmd0: &str,
    allow_cmds: Option<&[String]>,
    path_env: Option<&str>,
) -> Result<String> {
    if let Some(allowed) = allow_cmds {
        let base = Path::new(cmd0)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(cmd0);
        if !allowed.iter().any(|a| a.trim() == base) {
            return Err(SandboxError::new(
                ErrorCode::CommandNotAllowed,
                format!("command '{cmd0}' is not permitted by --allow-cmds policy"),
            ));
        }
    }

    if cmd0.contains('/') {
        let p = Path::new(cmd0);
        if !is_regular_executable(p) {
            return Err(SandboxError::new(
                ErrorCode::CommandNotAllowed,
                format!("executable '{cmd0}' not found inside sandbox"),
            ));
        }
        if allow_cmds.is_some() {
            // Prevent arbitrary-path basename bypass (e.g. `/workspace/echo` or `./echo` when
            // `--allow-cmds echo` is active): BOTH the parent directory of `cmd0` (resolving
            // usrmerge symlinks like `/bin -> /usr/bin`) AND the canonical executable target
            // MUST reside in a trusted read-only system bin directory (never `/workspace`/`/tmp`).
            let Some(parent) = p.parent() else {
                return Err(SandboxError::new(
                    ErrorCode::CommandNotAllowed,
                    format!("command path '{cmd0}' is not in a trusted system bin directory"),
                ));
            };
            let canon_parent = std::fs::canonicalize(parent).map_err(|_| {
                SandboxError::new(
                    ErrorCode::CommandNotAllowed,
                    format!("command path '{cmd0}' parent cannot be resolved"),
                )
            })?;
            let parent_ok = canon_parent
                .to_str()
                .is_some_and(|d| TRUSTED_BIN_DIRS.contains(&d));
            let canon_target = std::fs::canonicalize(p).map_err(|_| {
                SandboxError::new(
                    ErrorCode::CommandNotAllowed,
                    format!("command path '{cmd0}' target cannot be resolved"),
                )
            })?;
            if !parent_ok || !is_under_trusted_bin_dir(&canon_target) {
                return Err(SandboxError::new(
                    ErrorCode::CommandNotAllowed,
                    format!(
                        "command '{cmd0}' is outside trusted system bin directories under --allow-cmds"
                    ),
                ));
            }
        }
        return Ok(cmd0.to_string());
    }

    if allow_cmds.is_none()
        && let Some(path_str) = path_env
    {
        for dir in crate::image::oci::safe_readonly_path_dirs(path_str) {
            let candidate = format!("{dir}/{cmd0}");
            if is_regular_executable(Path::new(&candidate)) {
                return Ok(candidate);
            }
        }
    }

    for dir in TRUSTED_BIN_DIRS {
        let candidate = format!("{dir}/{cmd0}");
        let cand_path = Path::new(&candidate);
        if is_regular_executable(cand_path) {
            if allow_cmds.is_some() {
                // Canonicalize bare command target as well so a symlink in `/usr/local/bin/<cmd>`
                // pointing into `/workspace` or `/tmp` cannot bypass `--allow-cmds`.
                let canon_target = std::fs::canonicalize(cand_path).map_err(|_| {
                    SandboxError::new(
                        ErrorCode::CommandNotAllowed,
                        format!("command '{candidate}' target cannot be resolved"),
                    )
                })?;
                if !is_under_trusted_bin_dir(&canon_target) {
                    return Err(SandboxError::new(
                        ErrorCode::CommandNotAllowed,
                        format!(
                            "command '{cmd0}' resolves outside trusted system bin directories under --allow-cmds"
                        ),
                    ));
                }
            }
            return Ok(candidate);
        }
    }

    Err(SandboxError::new(
        ErrorCode::CommandNotAllowed,
        format!(
            "command '{cmd0}' is not available in sandbox independent command layer (/usr/local/bin:/usr/bin:/bin)"
        ),
    ))
}

#[cfg(target_os = "linux")]
fn build_sandbox_env(
    cfg: &SandboxConfig,
    workdir: &str,
    extra_env: &BTreeMap<String, String>,
    keychain_url: Option<&str>,
    keychain_token: &str,
    tty: bool,
) -> Result<Vec<CString>> {
    let mut env_map = BTreeMap::new();
    env_map.insert(
        "PATH".to_string(),
        crate::util::STANDARD_SYSTEM_BIN_DIRS.join(":"),
    );
    env_map.insert("HOME".to_string(), "/root".to_string());
    env_map.insert("USER".to_string(), "root".to_string());
    env_map.insert("LOGNAME".to_string(), "root".to_string());
    env_map.insert("PWD".to_string(), workdir.to_string());
    env_map.insert(
        "TERM".to_string(),
        if tty { "xterm-256color" } else { "xterm" }.to_string(),
    );
    env_map.insert("LANG".to_string(), "C.UTF-8".to_string());

    for (k, v) in &cfg.env {
        env_map.insert(k.clone(), v.clone());
    }
    for (k, v) in extra_env {
        env_map.insert(k.clone(), v.clone());
    }

    // Enforce authoritative sandbox identity and CliBound NetGateway proxy env vars AFTER
    // `cfg.env` / `extra_env` so image defaults or caller overrides can never hijack routing.
    env_map.insert("SANDBOX_ID".to_string(), cfg.id.clone());

    if matches!(cfg.network_policy, NetworkPolicy::CliBound) {
        let any_private = cfg
            .cli_net_bindings
            .values()
            .any(|b| b.limits.allow_private_ips);
        env_map.insert("HTTP_PROXY".to_string(), "http://127.0.0.1:3128".to_string());
        env_map.insert("HTTPS_PROXY".to_string(), "http://127.0.0.1:3128".to_string());
        env_map.insert("ALL_PROXY".to_string(), "socks5h://127.0.0.1:1080".to_string());
        env_map.insert("http_proxy".to_string(), "http://127.0.0.1:3128".to_string());
        env_map.insert("https_proxy".to_string(), "http://127.0.0.1:3128".to_string());
        env_map.insert("all_proxy".to_string(), "socks5h://127.0.0.1:1080".to_string());
        let mut no_proxy_entries: Vec<String> = if !any_private {
            vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "127.0.0.2".to_string(),
            ]
        } else {
            vec!["127.0.0.2".to_string()]
        };
        if let Some(url) = keychain_url
            && let Some(host_port) = url
                .strip_prefix("http://")
                .or_else(|| url.strip_prefix("https://"))
            && let Some(host) = host_port.split('/').next().and_then(|hp| hp.split(':').next())
            && !host.is_empty()
            && !no_proxy_entries.iter().any(|h| h == host)
        {
            no_proxy_entries.push(host.to_string());
        }
        let no_proxy = no_proxy_entries.join(",");
        env_map.insert("NO_PROXY".to_string(), no_proxy.clone());
        env_map.insert("no_proxy".to_string(), no_proxy);
    }

    // Inject ephemeral in-sandbox read-only Keychain HTTP API coordinates when enabled
    if let Some(url) = keychain_url {
        env_map.insert("RSANDBOX_KEYCHAIN_URL".to_string(), url.to_string());
        env_map.insert(
            "RSANDBOX_KEYCHAIN_TOKEN".to_string(),
            keychain_token.to_string(),
        );
    }

    let mut out = Vec::with_capacity(env_map.len());
    for (k, v) in env_map {
        out.push(
            CString::new(format!("{k}={v}"))
                .map_err(|_| SandboxError::invalid_arg("environment variable contains NUL"))?,
        );
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn mark_open_fds_cloexec_fallback() {
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        for entry in rd.flatten() {
            if let Some(fd) = entry.file_name().to_str().and_then(|s| s.parse::<i32>().ok())
                && fd >= 3
            {
                unsafe {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags >= 0 {
                        let _ = libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn create_cloexec_pipe() -> Result<(OwnedFd, OwnedFd)> {
    pipe2(OFlag::O_CLOEXEC).map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("pipe2(O_CLOEXEC) failed: {e}"),
        )
    })
}

#[cfg(target_os = "linux")]
fn read_exact_fd(fd: &OwnedFd, buf: &mut [u8]) -> bool {
    let mut off = 0usize;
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

#[cfg(target_os = "linux")]
fn drain_fd_string(fd: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut tmp = [0u8; 512];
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
