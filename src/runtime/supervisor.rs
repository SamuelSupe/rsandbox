#[cfg(target_os = "linux")]
mod imp {
    use crate::error::{Result, SandboxError};
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::{Pid, read, write};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant};

    const MAX_TIMEOUT_MS: u64 = 365 * 86_400 * 1000;
    const STREAM_DRAIN_BUDGET_BYTES: usize = 64 * 1024;
    const STAGE1_FLUSH_GRACE_MS: u64 = 2_000;
    const STAGE1_ENCRYPTED_FLUSH_GRACE_MS: u64 = 30_000;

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

    pub fn open_pidfd(pid: Pid) -> Option<OwnedFd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), 0 as libc::c_uint) };
        (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as i32) })
    }

    pub fn kill_stage2(stage2_pid: Pid, stage2_pidfd: Option<&OwnedFd>) {
        if let Some(pfd) = stage2_pidfd {
            let rc = unsafe {
                libc::syscall(libc::SYS_pidfd_send_signal, pfd.as_raw_fd(), libc::SIGKILL, std::ptr::null::<libc::siginfo_t>(), 0 as libc::c_uint)
            };
            // Only fall back to raw `kill()` when the kernel lacks `pidfd_send_signal` (ENOSYS).
            if rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) { return; }
        }
        let _ = kill(stage2_pid, Signal::SIGKILL);
    }

    struct StreamSink { fd: OwnedFd, open: bool, buf: Vec<u8>, truncated: bool, mirror_fd: Option<i32> }
    impl StreamSink {
        fn new(fd: OwnedFd, mirror: Option<i32>) -> Self {
            Self { fd, open: true, buf: Vec::new(), truncated: false, mirror_fd: mirror }
        }
    }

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
        for fd in [&stdout_r, &stderr_r, &status_r] { set_nonblocking(fd)?; }

        let fallback_pidfd = stage2_pidfd.is_none().then(|| open_pidfd(stage2_pid)).flatten();
        let effective_pidfd = stage2_pidfd.or(fallback_pidfd.as_ref());
        let flush_grace = Duration::from_millis(if encrypted_persistence { STAGE1_ENCRYPTED_FLUSH_GRACE_MS } else { STAGE1_FLUSH_GRACE_MS });

        let (stdin_slice, mut stdin_offset) = (stdin_data.unwrap_or(&[]), 0usize);
        if stdin_slice.is_empty() { drop(stdin_w.take()); }
        else if let Some(ref wfd) = stdin_w { set_nonblocking(wfd)?; }

        let deadline = Instant::now()
            .checked_add(Duration::from_millis(timeout_ms.min(MAX_TIMEOUT_MS)))
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
        let mut streams = [StreamSink::new(stdout_r, stream_stdio.then_some(1)), StreamSink::new(stderr_r, stream_stdio.then_some(2))];
        let (mut status_buf, mut scratch, mut status_open, mut timed_out, mut flush_deadline) =
            (Vec::with_capacity(8), vec![0u8; 64 * 1024], true, false, None::<Instant>);

        while streams[0].open || streams[1].open || status_open {
            let now = Instant::now();
            if let Some(fdead) = flush_deadline {
                if now >= fdead { let _ = kill(stage1_pid, Signal::SIGKILL); break; }
            } else if now >= deadline {
                if status_open { drain_status_fd(status_r.as_raw_fd(), &mut status_buf, &mut status_open); }
                let stage2_exited = effective_pidfd.is_some_and(|pfd| {
                    let mut check = [PollFd::new(pfd.as_fd(), PollFlags::POLLIN)];
                    matches!(poll(&mut check, PollTimeout::ZERO), Ok(n) if n > 0)
                });
                drop(stdin_w.take());
                if status_buf.len() >= 8 {
                    status_open = false;
                    flush_deadline = Some(now + Duration::from_millis(200));
                } else if stage2_exited {
                    flush_deadline = Some(now + flush_grace);
                } else {
                    timed_out = true;
                    if let Some(kill_cg) = cgroup_kill_fn { kill_cg(); }
                    kill_stage2(stage2_pid, effective_pidfd);
                    flush_deadline = Some(now + flush_grace);
                }
            }

            let active_deadline = flush_deadline.unwrap_or(deadline);
            let wait_ms = (active_deadline.saturating_duration_since(now).as_millis().min(u16::MAX as u128) as u16).max(1);
            let (mut slots, mut pfd_count, mut revents) = ([0u8; 5], 0usize, [PollFlags::empty(); 5]);
            {
                let mut pfds = [PollFd::new(status_r.as_fd(), PollFlags::empty()); 5];
                let mut push = |fd, flags, tag| {
                    pfds[pfd_count] = PollFd::new(fd, flags);
                    slots[pfd_count] = tag;
                    pfd_count += 1;
                };
                if let Some(ref wfd) = stdin_w { push(wfd.as_fd(), PollFlags::POLLOUT, 1); }
                if streams[0].open { push(streams[0].fd.as_fd(), PollFlags::POLLIN, 2); }
                if streams[1].open { push(streams[1].fd.as_fd(), PollFlags::POLLIN, 3); }
                if status_open { push(status_r.as_fd(), PollFlags::POLLIN, 4); }
                if flush_deadline.is_none() && let Some(pfd) = effective_pidfd { push(pfd.as_fd(), PollFlags::POLLIN, 5); }
                if pfd_count == 0 { break; }
                match poll(&mut pfds[..pfd_count], PollTimeout::from(wait_ms)) {
                    Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                    Ok(_) => for i in 0..pfd_count { revents[i] = pfds[i].revents().unwrap_or(PollFlags::empty()); },
                    Err(_) => break,
                }
            }

            for i in 0..pfd_count {
                if revents[i].is_empty() { continue; }
                match slots[i] {
                    1 => if let Some(ref wfd) = stdin_w {
                        let (mut close_stdin, mut written_pass) = (false, 0usize);
                        while stdin_offset < stdin_slice.len() && written_pass < STREAM_DRAIN_BUDGET_BYTES {
                            match write(wfd, &stdin_slice[stdin_offset..]) {
                                Ok(n) if n > 0 => {
                                    stdin_offset += n;
                                    written_pass += n;
                                    if stdin_offset >= stdin_slice.len() { close_stdin = true; break; }
                                }
                                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => break,
                                Ok(_) | Err(_) => { close_stdin = true; break; }
                            }
                        }
                        if close_stdin { drop(stdin_w.take()); }
                    },
                    2 | 3 => {
                        let s = &mut streams[usize::from(slots[i] - 2)];
                        s.open = drain_stream_capped(s.fd.as_raw_fd(), &mut scratch, &mut s.buf, max_output_bytes, &mut s.truncated, &mut s.mirror_fd, active_deadline);
                    }
                    4 => drain_status_fd(status_r.as_raw_fd(), &mut status_buf, &mut status_open),
                    5 if flush_deadline.is_none() => {
                        drop(stdin_w.take());
                        flush_deadline = Some(Instant::now() + flush_grace);
                    }
                    _ => {}
                }
            }
        }
        drop(stdin_w.take());

        let [out, err] = streams;
        let missing_status = status_buf.len() < 8;
        let (exit_code, signal) = if timed_out {
            if missing_status {
                if let Some(kill_cg) = cgroup_kill_fn { kill_cg(); }
                kill_stage2(stage2_pid, effective_pidfd);
                let _ = kill(stage1_pid, Signal::SIGKILL);
            }
            (None, Some(libc::SIGKILL))
        } else if !missing_status {
            let code = i32::from_le_bytes(status_buf[0..4].try_into().unwrap());
            let sig = i32::from_le_bytes(status_buf[4..8].try_into().unwrap());
            if sig != 0 { (None, Some(sig)) } else { (Some(code), None) }
        } else {
            (Some(126), None)
        };
        Ok(SupervisorOutcome {
            missing_status, exit_code, signal, timed_out,
            stdout: out.buf, stderr: err.buf, stdout_truncated: out.truncated, stderr_truncated: err.truncated,
        })
    }

    fn drain_status_fd(fd: i32, status_buf: &mut Vec<u8>, status_open: &mut bool) {
        let mut tmp = [0u8; 8];
        match read(fd, &mut tmp) {
            Ok(n) if n > 0 => {
                status_buf.extend_from_slice(&tmp[..n]);
                if status_buf.len() >= 8 { *status_open = false; }
            }
            Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {}
            Ok(_) | Err(_) => *status_open = false,
        }
    }

    fn set_nonblocking(fd: &OwnedFd) -> Result<()> {
        let flags = fcntl(fd.as_raw_fd(), FcntlArg::F_GETFL).map_err(|e| SandboxError::isolation(format!("fcntl(F_GETFL): {e}")))?;
        let oflags = OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK;
        fcntl(fd.as_raw_fd(), FcntlArg::F_SETFL(oflags)).map_err(|e| SandboxError::isolation(format!("fcntl(F_SETFL): {e}")))?;
        Ok(())
    }

    fn mirror_chunk_bounded(mirror_fd: &mut Option<i32>, data: &[u8], deadline: Instant) {
        let Some(mfd) = *mirror_fd else { return };
        let mut off = 0;
        while off < data.len() {
            let now = Instant::now();
            if now >= deadline { break; }
            let rem_ms = (deadline.duration_since(now).as_millis().min(50) as i32).max(1);
            let mut pfd = libc::pollfd { fd: mfd, events: libc::POLLOUT, revents: 0 };
            let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if prc < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                break;
            }
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 { *mirror_fd = None; break; }
            if prc == 0 || (pfd.revents & libc::POLLOUT) == 0 { break; }
            let chunk = &data[off..(off + 4096).min(data.len())];
            let w = unsafe { libc::write(mfd, chunk.as_ptr() as *const libc::c_void, chunk.len()) };
            if w > 0 { off += w as usize; }
            else if w < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.kind(), std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) { continue; }
                if matches!(err.raw_os_error(), Some(libc::EPIPE | libc::EBADF)) { *mirror_fd = None; }
                break;
            } else { break; }
        }
    }

    fn drain_stream_capped(
        fd: i32,
        scratch: &mut [u8],
        buf: &mut Vec<u8>,
        cap: usize,
        truncated: &mut bool,
        mirror_fd: &mut Option<i32>,
        outer_deadline: Instant,
    ) -> bool {
        let (mut drained_pass, pass_mirror_deadline) = (0usize, (Instant::now() + Duration::from_millis(50)).min(outer_deadline));
        while drained_pass < STREAM_DRAIN_BUDGET_BYTES {
            match read(fd, scratch) {
                Ok(n) if n > 0 => {
                    drained_pass += n;
                    mirror_chunk_bounded(mirror_fd, &scratch[..n], pass_mirror_deadline);
                    let take = cap.saturating_sub(buf.len()).min(n);
                    if take > 0 { buf.extend_from_slice(&scratch[..take]); }
                    if n > take { *truncated = true; }
                }
                Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => return true,
                Ok(_) | Err(_) => return false,
            }
        }
        true
    }
}

#[cfg(target_os = "linux")]
pub use imp::*;
