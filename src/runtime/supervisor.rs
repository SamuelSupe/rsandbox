#[cfg(target_os = "linux")]
mod imp {
    use crate::error::{Result, SandboxError};
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::{Pid, read, write};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Arc, Condvar, Mutex};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{self, SyncSender, TrySendError};
    use std::time::{Duration, Instant};

    const MAX_TIMEOUT_MS: u64 = 365 * 86_400 * 1000;
    const STREAM_DRAIN_BUDGET_BYTES: usize = 64 * 1024;
    const MIRROR_QUEUE_CHUNKS: usize = 4;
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

    /// Dedicated non-blocking mirror pump for `--stream-stdio` so blocking inherited FDs
    /// (such as a PTY under XOFF flow control) never block the supervisor `poll()` loop
    /// or defeat `timeout_ms` / `flush_deadline`.
    struct AsyncMirror {
        tx: Option<SyncSender<Vec<u8>>>,
        wake_r: OwnedFd,
        cancel_w: Option<OwnedFd>,
        handle: Option<std::thread::JoinHandle<()>>,
        done: Arc<(Mutex<bool>, Condvar)>,
        closed: Arc<AtomicBool>,
        cancelled: Arc<AtomicBool>,
        in_flight: Arc<AtomicUsize>,
        pending: Option<Vec<u8>>,
    }

    impl AsyncMirror {
        fn spawn(mfd: i32) -> Option<Self> {
            let mut wake_fds = [0i32; 2];
            if unsafe { libc::pipe2(wake_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
                return None;
            }
            let wake_r = unsafe { OwnedFd::from_raw_fd(wake_fds[0]) };
            let wake_w = unsafe { OwnedFd::from_raw_fd(wake_fds[1]) };
            let mut cancel_fds = [0i32; 2];
            if unsafe { libc::pipe2(cancel_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
                return None;
            }
            let cancel_r = unsafe { OwnedFd::from_raw_fd(cancel_fds[0]) };
            let cancel_w = unsafe { OwnedFd::from_raw_fd(cancel_fds[1]) };
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(MIRROR_QUEUE_CHUNKS);
            let done = Arc::new((Mutex::new(false), Condvar::new()));
            let closed = Arc::new(AtomicBool::new(false));
            let cancelled = Arc::new(AtomicBool::new(false));
            let in_flight = Arc::new(AtomicUsize::new(0));
            let done_bg = Arc::clone(&done);
            let closed_bg = Arc::clone(&closed);
            let cancelled_bg = Arc::clone(&cancelled);
            let in_flight_bg = Arc::clone(&in_flight);
            let handle = std::thread::Builder::new().name("rsbx-stdio-mirror".into()).spawn(move || {
                let notify = |fd: i32| {
                    let b = [1u8];
                    unsafe { let _ = libc::write(fd, b.as_ptr() as *const libc::c_void, 1); }
                };
                while let Ok(chunk) = rx.recv() {
                    let mut off = 0usize;
                    let mut failed = false;
                    while off < chunk.len() && !cancelled_bg.load(Ordering::Acquire) {
                        // Wait until `mfd` is writable OR cancellation is signaled so a blocked
                        // pipe/TTY never traps the mirror thread inside `libc::write(mfd)` past `cancel()`.
                        let mut pfds = [
                            libc::pollfd { fd: mfd, events: libc::POLLOUT, revents: 0 },
                            libc::pollfd { fd: cancel_r.as_raw_fd(), events: libc::POLLIN, revents: 0 },
                        ];
                        let prc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, -1) };
                        if prc < 0 {
                            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
                            failed = true;
                            break;
                        }
                        if cancelled_bg.load(Ordering::Acquire) || (pfds[1].revents & libc::POLLIN) != 0 {
                            failed = true;
                            break;
                        }
                        if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                            failed = true;
                            break;
                        }
                        if (pfds[0].revents & libc::POLLOUT) == 0 {
                            continue;
                        }
                        let end = (off + 4096).min(chunk.len());
                        let w = unsafe { libc::write(mfd, chunk[off..end].as_ptr() as *const libc::c_void, end - off) };
                        if w > 0 {
                            off += w as usize;
                        } else if w < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::Interrupted { continue; }
                            failed = true;
                            break;
                        } else {
                            failed = true;
                            break;
                        }
                    }
                    in_flight_bg.fetch_sub(1, Ordering::AcqRel);
                    if failed || cancelled_bg.load(Ordering::Acquire) {
                        closed_bg.store(true, Ordering::Release);
                        notify(wake_w.as_raw_fd());
                        break;
                    }
                    notify(wake_w.as_raw_fd());
                }
                closed_bg.store(true, Ordering::Release);
                notify(wake_w.as_raw_fd());
                drop(wake_w);
                drop(cancel_r);
                let (mtx, cv) = &*done_bg;
                *mtx.lock().unwrap_or_else(|e| e.into_inner()) = true;
                cv.notify_all();
            }).ok()?;
            Some(Self {
                tx: Some(tx), wake_r, cancel_w: Some(cancel_w), handle: Some(handle), done,
                closed, cancelled, in_flight, pending: None,
            })
        }

        fn is_backpressured(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
                && (self.pending.is_some() || self.in_flight.load(Ordering::Acquire) >= MIRROR_QUEUE_CHUNKS)
        }

        fn has_pending(&self) -> bool {
            !self.closed.load(Ordering::Acquire)
                && (self.pending.is_some() || self.in_flight.load(Ordering::Acquire) > 0)
        }

        fn drain_wake(&self) {
            let mut buf = [0u8; 64];
            loop {
                let r = unsafe { libc::read(self.wake_r.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if r <= 0 { break; }
            }
        }

        fn push_chunk(&mut self, data: &[u8]) {
            if data.is_empty() || self.closed.load(Ordering::Acquire) { return; }
            self.flush_pending();
            if self.pending.is_some() {
                if let Some(ref mut p) = self.pending { p.extend_from_slice(data); }
                return;
            }
            let Some(ref tx) = self.tx else { return };
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            match tx.try_send(data.to_vec()) {
                Ok(()) => {}
                Err(TrySendError::Full(v)) => {
                    self.in_flight.fetch_sub(1, Ordering::AcqRel);
                    self.pending = Some(v);
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.in_flight.fetch_sub(1, Ordering::AcqRel);
                    self.closed.store(true, Ordering::Release);
                    self.tx = None;
                }
            }
        }

        fn flush_pending(&mut self) {
            self.drain_wake();
            if self.closed.load(Ordering::Acquire) {
                self.pending = None;
                self.tx = None;
                return;
            }
            let Some(chunk) = self.pending.take() else { return };
            let Some(ref tx) = self.tx else { return };
            self.in_flight.fetch_add(1, Ordering::AcqRel);
            match tx.try_send(chunk) {
                Ok(()) => {}
                Err(TrySendError::Full(v)) => {
                    self.in_flight.fetch_sub(1, Ordering::AcqRel);
                    self.pending = Some(v);
                }
                Err(TrySendError::Disconnected(_)) => {
                    self.in_flight.fetch_sub(1, Ordering::AcqRel);
                    self.closed.store(true, Ordering::Release);
                    self.tx = None;
                }
            }
        }

        fn cancel(&mut self) {
            self.cancelled.store(true, Ordering::Release);
            self.closed.store(true, Ordering::Release);
            self.pending = None;
            self.tx = None;
            if let Some(cw) = self.cancel_w.take() {
                let b = [1u8];
                unsafe { let _ = libc::write(cw.as_raw_fd(), b.as_ptr() as *const libc::c_void, 1); }
            }
            if let Some(h) = self.handle.take() {
                let (mtx, cv) = &*self.done;
                let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
                let deadline = Instant::now() + Duration::from_millis(50);
                while !*g {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() { break; }
                    let (next, res) = cv.wait_timeout(g, rem).unwrap_or_else(|e| e.into_inner());
                    g = next;
                    if res.timed_out() { break; }
                }
                if *g {
                    drop(g);
                    let _ = h.join();
                }
            }
        }
    }

    impl Drop for AsyncMirror {
        fn drop(&mut self) {
            self.cancel();
        }
    }

    struct StreamSink {
        fd: OwnedFd,
        open: bool,
        buf: Vec<u8>,
        truncated: bool,
        mirror: Option<AsyncMirror>,
    }
    impl StreamSink {
        fn new(fd: OwnedFd, mirror_fd: Option<i32>) -> Self {
            Self { fd, open: true, buf: Vec::new(), truncated: false, mirror: mirror_fd.and_then(AsyncMirror::spawn) }
        }
        fn is_mirror_backpressured(&self) -> bool {
            self.mirror.as_ref().is_some_and(AsyncMirror::is_backpressured)
        }
        fn has_pending_mirror(&self) -> bool {
            self.mirror.as_ref().is_some_and(AsyncMirror::has_pending)
        }
        fn clear_mirror(&mut self) {
            if let Some(ref mut m) = self.mirror { m.cancel(); }
            self.mirror = None;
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

        while streams[0].open || streams[1].open || streams[0].has_pending_mirror() || streams[1].has_pending_mirror() || status_open {
            let now = Instant::now();
            if !streams[0].open && !streams[1].open && !status_open && flush_deadline.is_none() {
                // Child already exited cleanly; always grant a dedicated post-exit drain grace so
                // commands completing right near `deadline` never drop trailing `--stream-stdio` bytes.
                flush_deadline = Some(now + Duration::from_millis(STAGE1_FLUSH_GRACE_MS));
            }
            if let Some(fdead) = flush_deadline {
                if now >= fdead {
                    if streams[0].open || streams[1].open || status_open {
                        let _ = kill(stage1_pid, Signal::SIGKILL);
                    }
                    streams[0].clear_mirror();
                    streams[1].clear_mirror();
                    break;
                }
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
            let (mut slots, mut pfd_count, mut revents) = ([0u8; 7], 0usize, [PollFlags::empty(); 7]);
            {
                let mut pfds = [PollFd::new(status_r.as_fd(), PollFlags::empty()); 7];
                let mut push = |fd, flags, tag| {
                    pfds[pfd_count] = PollFd::new(fd, flags);
                    slots[pfd_count] = tag;
                    pfd_count += 1;
                };
                if let Some(ref wfd) = stdin_w { push(wfd.as_fd(), PollFlags::POLLOUT, 1); }
                // Snapshot backpressure once per iteration so if the mirror thread drains `in_flight`
                // to 0 or sets `closed` between checks, `wake_r` is still polled (no lost wakeup).
                let bp = [streams[0].is_mirror_backpressured(), streams[1].is_mirror_backpressured()];
                if streams[0].open && !bp[0] {
                    push(streams[0].fd.as_fd(), PollFlags::POLLIN, 2);
                }
                if streams[1].open && !bp[1] {
                    push(streams[1].fd.as_fd(), PollFlags::POLLIN, 3);
                }
                if status_open { push(status_r.as_fd(), PollFlags::POLLIN, 4); }
                if flush_deadline.is_none() && let Some(pfd) = effective_pidfd { push(pfd.as_fd(), PollFlags::POLLIN, 5); }
                if (bp[0] || streams[0].has_pending_mirror()) && let Some(ref m) = streams[0].mirror {
                    push(m.wake_r.as_fd(), PollFlags::POLLIN, 6);
                }
                if (bp[1] || streams[1].has_pending_mirror()) && let Some(ref m) = streams[1].mirror {
                    push(m.wake_r.as_fd(), PollFlags::POLLIN, 7);
                }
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
                        s.open = drain_stream_capped(s, &mut scratch, max_output_bytes);
                    }
                    4 => drain_status_fd(status_r.as_raw_fd(), &mut status_buf, &mut status_open),
                    5 if flush_deadline.is_none() => {
                        drop(stdin_w.take());
                        flush_deadline = Some(Instant::now() + flush_grace);
                    }
                    6 | 7 => {
                        let s = &mut streams[usize::from(slots[i] - 6)];
                        if let Some(ref mut m) = s.mirror { m.flush_pending(); }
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

    fn drain_stream_capped(s: &mut StreamSink, scratch: &mut [u8], cap: usize) -> bool {
        let mut drained_pass = 0usize;
        while drained_pass < STREAM_DRAIN_BUDGET_BYTES && !s.is_mirror_backpressured() {
            match read(s.fd.as_raw_fd(), scratch) {
                Ok(n) if n > 0 => {
                    drained_pass += n;
                    if let Some(ref mut m) = s.mirror {
                        m.push_chunk(&scratch[..n]);
                    }
                    let take = cap.saturating_sub(s.buf.len()).min(n);
                    if take > 0 { s.buf.extend_from_slice(&scratch[..take]); }
                    if n > take { s.truncated = true; }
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
