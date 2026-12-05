#[cfg(target_os = "linux")]
use crate::error::{ErrorCode, Result, SandboxError};
#[cfg(target_os = "linux")]
use nix::fcntl::{FcntlArg, OFlag, fcntl};
#[cfg(target_os = "linux")]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
#[cfg(target_os = "linux")]
use nix::sys::signal::{Signal, kill};
#[cfg(target_os = "linux")]
use nix::unistd::{Pid, read, write};
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const MAX_TIMEOUT_MS: u64 = 365 * 86_400 * 1000;
#[cfg(target_os = "linux")]
const STREAM_DRAIN_BUDGET_BYTES: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const STAGE1_FLUSH_GRACE_MS: u64 = 2_000;
#[cfg(target_os = "linux")]
const STAGE1_ENCRYPTED_FLUSH_GRACE_MS: u64 = 30_000;

#[cfg(target_os = "linux")]
pub struct SupervisorOutcome {
    pub missing_status: bool,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[cfg(target_os = "linux")]
pub fn open_pidfd(pid: Pid) -> Option<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), 0 as libc::c_uint) };
    if fd >= 0 {
        Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn kill_stage2(stage2_pid: Pid, stage2_pidfd: Option<&OwnedFd>) {
    if let Some(pfd) = stage2_pidfd {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        // Only fall back to raw `kill()` when the kernel lacks `pidfd_send_signal` (ENOSYS).
        // On ESRCH, Stage 2 already exited and its numeric PID may already have been recycled.
        if rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return;
        }
    }
    let _ = kill(stage2_pid, Signal::SIGKILL);
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
pub fn supervise_execution(
    stage1_pid: Pid,
    stage2_pid: Pid,
    stage2_pidfd: Option<&OwnedFd>,
    cgroup_kill_fn: Option<&dyn Fn()>,
    mut stdin_w: Option<OwnedFd>,
    stdin_data: Option<&[u8]>,
    stdout_r: OwnedFd,
    stderr_r: OwnedFd,
    status_r: OwnedFd,
    timeout_ms: u64,
    max_output_bytes: usize,
    stream_stdio: bool,
    encrypted_persistence: bool,
) -> Result<SupervisorOutcome> {
    set_nonblocking(&stdout_r)?;
    set_nonblocking(&stderr_r)?;
    set_nonblocking(&status_r)?;

    // Reuse caller's pidfd if already opened right after receiving `stage2_host_pid`.
    let fallback_pidfd = if stage2_pidfd.is_none() {
        open_pidfd(stage2_pid)
    } else {
        None
    };
    let effective_pidfd = stage2_pidfd.or(fallback_pidfd.as_ref());
    let flush_grace_ms = if encrypted_persistence {
        STAGE1_ENCRYPTED_FLUSH_GRACE_MS
    } else {
        STAGE1_FLUSH_GRACE_MS
    };

    let stdin_slice = stdin_data.unwrap_or(&[]);
    let mut stdin_offset = 0usize;
    if stdin_slice.is_empty() {
        drop(stdin_w.take());
    } else if let Some(ref wfd) = stdin_w {
        set_nonblocking(wfd)?;
    }

    let clamped_timeout = Duration::from_millis(timeout_ms.min(MAX_TIMEOUT_MS));
    let deadline = Instant::now()
        .checked_add(clamped_timeout)
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let mut status_buf = Vec::with_capacity(8);
    let mut scratch = vec![0u8; 64 * 1024];

    let mut out_open = true;
    let mut err_open = true;
    let mut status_open = true;
    let mut timed_out = false;
    let mut flush_deadline: Option<Instant> = None;
    let mut stdout_mirror_fd: Option<i32> = if stream_stdio { Some(1) } else { None };
    let mut stderr_mirror_fd: Option<i32> = if stream_stdio { Some(2) } else { None };

    while out_open || err_open || status_open {
        let now = Instant::now();
        if let Some(fdead) = flush_deadline {
            if now >= fdead {
                // Stage 1 failed to complete its flush within the grace window; hard-kill it now.
                let _ = kill(stage1_pid, Signal::SIGKILL);
                break;
            }
        } else if now >= deadline {
            // Check if Stage 1 already wrote final status OR Stage 2 already exited cleanly
            // (and Stage 1 is currently flushing encrypted tmpfs) before declaring timeout!
            if status_open {
                drain_status_fd(status_r.as_raw_fd(), &mut status_buf, &mut status_open);
            }
            let stage2_already_exited = effective_pidfd.is_some_and(|pfd| {
                let mut check = [PollFd::new(pfd.as_fd(), PollFlags::POLLIN)];
                matches!(poll(&mut check, PollTimeout::ZERO), Ok(n) if n > 0)
            });
            if status_buf.len() >= 8 {
                drop(stdin_w.take());
                status_open = false;
                flush_deadline = Some(now + Duration::from_millis(200));
            } else if stage2_already_exited {
                drop(stdin_w.take());
                flush_deadline = Some(now + Duration::from_millis(flush_grace_ms));
            } else {
                timed_out = true;
                drop(stdin_w.take());
                // Kill the workload cgroup atomically (if active) + Stage 2 PID 1 so every descendant
                // dies immediately while Stage 1 stays alive to reap Stage 2 & flush encrypted tmpfs cleanly.
                if let Some(kill_cg) = cgroup_kill_fn {
                    kill_cg();
                }
                kill_stage2(stage2_pid, effective_pidfd);
                flush_deadline = Some(now + Duration::from_millis(flush_grace_ms));
            }
        }

        let active_deadline = flush_deadline.unwrap_or(deadline);
        let remaining_ms = active_deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(u16::MAX as u128) as u16;
        let wait_ms = remaining_ms.max(1);

        // Stack-allocated poll array (zero per-iteration heap allocation) + revents-driven dispatch.
        // Slot 5 watches `effective_pidfd` while Stage 2 is running so a clean Stage 2 exit
        // immediately transitions to `flush_deadline` instead of charging encrypted tmpfs flush
        // against the user's `timeout_ms`.
        let mut slots = [0u8; 5]; // 1=stdin, 2=stdout, 3=stderr, 4=status, 5=stage2_pidfd
        let mut pfd_count = 0usize;
        let mut revents = [PollFlags::empty(); 5];
        {
            let mut pfds = [
                PollFd::new(status_r.as_fd(), PollFlags::empty()),
                PollFd::new(status_r.as_fd(), PollFlags::empty()),
                PollFd::new(status_r.as_fd(), PollFlags::empty()),
                PollFd::new(status_r.as_fd(), PollFlags::empty()),
                PollFd::new(status_r.as_fd(), PollFlags::empty()),
            ];
            if let Some(ref wfd) = stdin_w {
                pfds[pfd_count] = PollFd::new(wfd.as_fd(), PollFlags::POLLOUT);
                slots[pfd_count] = 1;
                pfd_count += 1;
            }
            if out_open {
                pfds[pfd_count] = PollFd::new(stdout_r.as_fd(), PollFlags::POLLIN);
                slots[pfd_count] = 2;
                pfd_count += 1;
            }
            if err_open {
                pfds[pfd_count] = PollFd::new(stderr_r.as_fd(), PollFlags::POLLIN);
                slots[pfd_count] = 3;
                pfd_count += 1;
            }
            if status_open {
                pfds[pfd_count] = PollFd::new(status_r.as_fd(), PollFlags::POLLIN);
                slots[pfd_count] = 4;
                pfd_count += 1;
            }
            if flush_deadline.is_none()
                && let Some(pfd) = effective_pidfd
            {
                pfds[pfd_count] = PollFd::new(pfd.as_fd(), PollFlags::POLLIN);
                slots[pfd_count] = 5;
                pfd_count += 1;
            }
            if pfd_count == 0 {
                break;
            }
            let ready = match poll(&mut pfds[..pfd_count], PollTimeout::from(wait_ms)) {
                Ok(n) => n,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            };
            if ready == 0 {
                continue;
            }
            for i in 0..pfd_count {
                revents[i] = pfds[i].revents().unwrap_or(PollFlags::empty());
            }
        }

        for i in 0..pfd_count {
            let rev = revents[i];
            if rev.is_empty() {
                continue;
            }
            match slots[i] {
                1 => {
                    if let Some(ref wfd) = stdin_w {
                        let mut close_stdin = false;
                        let mut written_pass = 0usize;
                        while stdin_offset < stdin_slice.len()
                            && written_pass < STREAM_DRAIN_BUDGET_BYTES
                        {
                            match write(wfd, &stdin_slice[stdin_offset..]) {
                                Ok(0) => {
                                    close_stdin = true;
                                    break;
                                }
                                Ok(n) => {
                                    stdin_offset += n;
                                    written_pass += n;
                                    if stdin_offset >= stdin_slice.len() {
                                        close_stdin = true;
                                        break;
                                    }
                                }
                                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => break,
                                Err(_) => {
                                    close_stdin = true;
                                    break;
                                }
                            }
                        }
                        if close_stdin {
                            drop(stdin_w.take());
                        }
                    }
                }
                2 => {
                    out_open = drain_stream_capped(
                        stdout_r.as_raw_fd(),
                        &mut scratch,
                        &mut stdout_buf,
                        max_output_bytes,
                        &mut stdout_truncated,
                        &mut stdout_mirror_fd,
                        active_deadline,
                    );
                }
                3 => {
                    err_open = drain_stream_capped(
                        stderr_r.as_raw_fd(),
                        &mut scratch,
                        &mut stderr_buf,
                        max_output_bytes,
                        &mut stderr_truncated,
                        &mut stderr_mirror_fd,
                        active_deadline,
                    );
                }
                4 => {
                    drain_status_fd(status_r.as_raw_fd(), &mut status_buf, &mut status_open);
                }
                5 => {
                    // Stage 2 exited cleanly! Grant Stage 1 the full persistence flush grace window
                    // without counting encrypted tmpfs flush time against the user's timeout_ms.
                    if flush_deadline.is_none() {
                        drop(stdin_w.take());
                        flush_deadline = Some(Instant::now() + Duration::from_millis(flush_grace_ms));
                    }
                }
                _ => {}
            }
        }
    }

    drop(stdin_w.take());

    if timed_out {
        let missing_status = status_buf.len() < 8;
        if missing_status {
            if let Some(kill_cg) = cgroup_kill_fn {
                kill_cg();
            }
            kill_stage2(stage2_pid, effective_pidfd);
            let _ = kill(stage1_pid, Signal::SIGKILL);
        }
        return Ok(SupervisorOutcome {
            missing_status,
            exit_code: None,
            signal: Some(libc::SIGKILL),
            timed_out: true,
            stdout: stdout_buf,
            stderr: stderr_buf,
            stdout_truncated,
            stderr_truncated,
        });
    }

    let (exit_code, signal) = if status_buf.len() >= 8 {
        let code = i32::from_le_bytes([status_buf[0], status_buf[1], status_buf[2], status_buf[3]]);
        let sig = i32::from_le_bytes([status_buf[4], status_buf[5], status_buf[6], status_buf[7]]);
        if sig != 0 {
            (None, Some(sig))
        } else {
            (Some(code), None)
        }
    } else {
        (Some(126), None)
    };

    Ok(SupervisorOutcome {
        missing_status: status_buf.len() < 8,
        exit_code,
        signal,
        timed_out: false,
        stdout: stdout_buf,
        stderr: stderr_buf,
        stdout_truncated,
        stderr_truncated,
    })
}

#[cfg(target_os = "linux")]
fn drain_status_fd(fd: i32, status_buf: &mut Vec<u8>, status_open: &mut bool) {
    let mut tmp = [0u8; 8];
    match read(fd, &mut tmp) {
        Ok(0) => *status_open = false,
        Ok(n) => {
            status_buf.extend_from_slice(&tmp[..n]);
            if status_buf.len() >= 8 {
                *status_open = false;
            }
        }
        Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {}
        Err(_) => *status_open = false,
    }
}

#[cfg(target_os = "linux")]
fn set_nonblocking(fd: &OwnedFd) -> Result<()> {
    let flags = fcntl(fd.as_raw_fd(), FcntlArg::F_GETFL).map_err(|e| {
        SandboxError::new(ErrorCode::IsolationFailed, format!("fcntl(F_GETFL): {e}"))
    })?;
    let mut oflags = OFlag::from_bits_truncate(flags);
    oflags.insert(OFlag::O_NONBLOCK);
    fcntl(fd.as_raw_fd(), FcntlArg::F_SETFL(oflags)).map_err(|e| {
        SandboxError::new(ErrorCode::IsolationFailed, format!("fcntl(F_SETFL): {e}"))
    })?;
    Ok(())
}

/// Reads up to `STREAM_DRAIN_BUDGET_BYTES` from `fd` per `poll()` pass so a continuous writer
/// (`yes` / `cat /dev/zero`) can never starve `--timeout-ms` checks or other FDs, while still
/// discarding excess bytes cleanly once `cap` is reached.
#[cfg(target_os = "linux")]
fn drain_stream_capped(
    fd: i32,
    scratch: &mut [u8],
    buf: &mut Vec<u8>,
    cap: usize,
    truncated: &mut bool,
    mirror_fd: &mut Option<i32>,
    outer_deadline: Instant,
) -> bool {
    let mut drained_pass = 0usize;
    // Share ONE mirror write budget across the entire drain pass (capped by `outer_deadline`)
    // so small guest writes against a stalled host pipe can NEVER starve `--timeout-ms`!
    let pass_mirror_deadline = (Instant::now() + Duration::from_millis(50)).min(outer_deadline);
    while drained_pass < STREAM_DRAIN_BUDGET_BYTES {
        match read(fd, scratch) {
            Ok(0) => return false,
            Ok(n) => {
                drained_pass += n;
                if let Some(mfd) = *mirror_fd {
                    let mut off = 0;
                    while off < n {
                        let now = Instant::now();
                        if now >= pass_mirror_deadline {
                            break;
                        }
                        let rem_ms = pass_mirror_deadline
                            .duration_since(now)
                            .as_millis()
                            .min(50) as i32;
                        let mut pfd = libc::pollfd {
                            fd: mfd,
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms.max(1)) };
                        if prc < 0 {
                            if std::io::Error::last_os_error().kind()
                                == std::io::ErrorKind::Interrupted
                            {
                                continue;
                            }
                            break;
                        }
                        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                            *mirror_fd = None;
                            break;
                        }
                        if prc == 0 || (pfd.revents & libc::POLLOUT) == 0 {
                            break;
                        }
                        let chunk_len = (n - off).min(4096);
                        let w = unsafe {
                            libc::write(
                                mfd,
                                scratch[off..off + chunk_len].as_ptr() as *const libc::c_void,
                                chunk_len,
                            )
                        };
                        if w > 0 {
                            off += w as usize;
                        } else if w < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted
                                || err.kind() == std::io::ErrorKind::WouldBlock
                            {
                                continue;
                            }
                            if matches!(
                                err.raw_os_error(),
                                Some(libc::EPIPE) | Some(libc::EBADF)
                            ) {
                                *mirror_fd = None;
                            }
                            break;
                        } else {
                            break;
                        }
                    }
                }
                let remaining = cap.saturating_sub(buf.len());
                if remaining > 0 {
                    let take = remaining.min(n);
                    buf.extend_from_slice(&scratch[..take]);
                    if n > take {
                        *truncated = true;
                    }
                } else {
                    *truncated = true;
                }
            }
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => return true,
            Err(_) => return false,
        }
    }
    true
}
