//! Interactive PTY WebSocket bridge backed by `rsandbox exec --tty` on Linux workers.

use crate::error::{OrchError, Result};
use crate::worker::WorkerEngine;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use serde::Deserialize;
use std::sync::Arc;
use tokio::sync::watch;

const DEFAULT_PTY_COLS: u16 = 100;
const DEFAULT_PTY_ROWS: u16 = 30;
const MIN_PTY_COLS: u16 = 10;
const MAX_PTY_COLS: u16 = 500;
const MIN_PTY_ROWS: u16 = 5;
const MAX_PTY_ROWS: u16 = 200;

#[derive(Debug, Deserialize)]
struct PtyControlMessage {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
}

pub fn clamp_pty_size(cols: Option<u16>, rows: Option<u16>) -> (u16, u16) {
    (
        cols.unwrap_or(DEFAULT_PTY_COLS)
            .clamp(MIN_PTY_COLS, MAX_PTY_COLS),
        rows.unwrap_or(DEFAULT_PTY_ROWS)
            .clamp(MIN_PTY_ROWS, MAX_PTY_ROWS),
    )
}

pub fn parse_pty_resize_frame(text: &str) -> Option<(u16, u16)> {
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let msg: PtyControlMessage = serde_json::from_str(trimmed).ok()?;
    if msg.kind != "resize" {
        return None;
    }
    Some(clamp_pty_size(msg.cols, msg.rows))
}

pub fn validate_pty_shell(shell: Option<&str>) -> Result<String> {
    let s = shell.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("/bin/sh");
    if s.len() > 256 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OrchError::bad_request(
            "invalid PTY shell path (must be a single non-whitespace executable path)",
        ));
    }
    Ok(s.to_string())
}

pub fn validate_pty_workdir(workdir: Option<&str>) -> Result<String> {
    let w = workdir
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("/workspace");
    if !w.starts_with('/') || w.len() > 512 || w.chars().any(|c| c.is_control()) {
        return Err(OrchError::bad_request(
            "invalid PTY workdir (must be an absolute path inside the sandbox)",
        ));
    }
    Ok(w.to_string())
}

#[cfg(target_os = "linux")]
fn open_pty_pair(cols: u16, rows: u16) -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let master_raw = unsafe {
        libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC)
    };
    if master_raw < 0 {
        return Err(OrchError::internal(format!(
            "posix_openpt failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(OrchError::internal(format!(
            "grantpt failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(OrchError::internal(format!(
            "unlockpt failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut name_buf = [0 as libc::c_char; 256];
    if unsafe { libc::ptsname_r(master.as_raw_fd(), name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
        return Err(OrchError::internal(format!(
            "ptsname_r failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Open slave with O_NOCTTY so the daemon never acquires the PTY as its controlling terminal.
    let slave_raw =
        unsafe { libc::open(name_buf.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if slave_raw < 0 {
        return Err(OrchError::internal(format!(
            "open PTY slave failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    set_pty_winsize(master.as_raw_fd(), cols, rows);

    // Put master FD into O_NONBLOCK for tokio::io::unix::AsyncFd.
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(OrchError::internal(format!(
            "failed to set O_NONBLOCK on PTY master: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok((master, slave))
}

#[cfg(target_os = "linux")]
fn set_pty_winsize(master_fd: i32, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws);
    }
}

#[cfg(target_os = "linux")]
const PTY_MAX_PENDING_INPUT_BYTES: usize = 256 * 1024;
#[cfg(target_os = "linux")]
const PTY_MAX_READS_PER_TURN: usize = 4;

#[allow(clippy::too_many_arguments)]
pub async fn handle_pty_socket(
    mut socket: WebSocket,
    worker: Arc<WorkerEngine>,
    sandbox_id: String,
    rsandbox_id: String,
    lease_epoch: u64,
    cols: u16,
    rows: u16,
    shell: String,
    workdir: String,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (worker, sandbox_id, rsandbox_id, lease_epoch, cols, rows, shell, workdir, &mut shutdown_rx);
        let _ = socket
            .send(Message::Text(
                "\r\n[rsandbox] Interactive PTY terminal requires a Linux worker node.\r\n".into(),
            ))
            .await;
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: 1011,
                reason: "linux_required".into(),
            })))
            .await;
    }

    #[cfg(target_os = "linux")]
    {
        use bytes::Bytes;
        use std::collections::VecDeque;
        use std::os::fd::AsRawFd;
        use tokio::io::unix::AsyncFd;

        let _stream_guard = crate::telemetry::track_active_stream("pty_ws");
        let (master_fd, slave_fd) = match open_pty_pair(cols, rows) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = socket
                    .send(Message::Text(format!("\r\n[rsandbox PTY error] {}\r\n", e.message).into()))
                    .await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 1011,
                        reason: "pty_open_failed".into(),
                    })))
                    .await;
                return;
            }
        };

        let session = match worker
            .spawn_pty_session(&sandbox_id, &rsandbox_id, lease_epoch, &shell, &workdir, slave_fd)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let _ = socket
                    .send(Message::Text(format!("\r\n[rsandbox PTY error] {}\r\n", e.message).into()))
                    .await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 1011,
                        reason: "pty_spawn_failed".into(),
                    })))
                    .await;
                return;
            }
        };

        // SAFETY: `master_fd` is an exclusively owned `OwnedFd` valid for the lifetime of `AsyncFd`.
        let async_master = match unsafe { AsyncFd::register(master_fd) } {
            Ok(fd) => fd,
            Err(e) => {
                let _ = session.terminate_and_finish(&worker).await;
                let _ = socket
                    .send(Message::Text(format!("\r\n[rsandbox PTY error] AsyncFd: {e}\r\n").into()))
                    .await;
                return;
            }
        };

        // Full-duplex bounded write queue: eliminates >4 KiB paste deadlocks (where PTY echo
        // fills the kernel buffer while blocking on `write`) AND fair-turn reads prevent output
        // floods from starving Ctrl+C or graceful daemon shutdown.
        let mut read_buf = [0u8; 8192];
        let mut pending_writes: VecDeque<Bytes> = VecDeque::new();
        let mut pending_write_bytes: usize = 0;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let has_pending_write = !pending_writes.is_empty();
            let can_accept_ws_input = pending_write_bytes < PTY_MAX_PENDING_INPUT_BYTES;

            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                ready = async_master.writable(), if has_pending_write => {
                    let mut guard = match ready {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    let raw_fd = async_master.get_ref().as_raw_fd();
                    let mut fatal = false;
                    while let Some(mut chunk) = pending_writes.pop_front() {
                        let rc = unsafe {
                            libc::write(
                                raw_fd,
                                chunk.as_ptr().cast::<libc::c_void>(),
                                chunk.len(),
                            )
                        };
                        if rc > 0 {
                            let written = rc as usize;
                            pending_write_bytes = pending_write_bytes.saturating_sub(written);
                            if written < chunk.len() {
                                chunk = chunk.slice(written..);
                                pending_writes.push_front(chunk);
                                break;
                            }
                        } else {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::WouldBlock {
                                pending_writes.push_front(chunk);
                                guard.clear_ready();
                                break;
                            }
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                pending_writes.push_front(chunk);
                                continue;
                            }
                            fatal = true;
                            break;
                        }
                    }
                    if fatal {
                        break;
                    }
                }
                ready = async_master.readable() => {
                    let mut guard = match ready {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    let raw_fd = async_master.get_ref().as_raw_fd();
                    let mut closed = false;
                    let mut reads_this_turn = 0usize;
                    while reads_this_turn < PTY_MAX_READS_PER_TURN {
                        let rc = unsafe {
                            libc::read(
                                raw_fd,
                                read_buf.as_mut_ptr().cast::<libc::c_void>(),
                                read_buf.len(),
                            )
                        };
                        if rc > 0 {
                            reads_this_turn += 1;
                            let chunk = Bytes::copy_from_slice(&read_buf[..rc as usize]);
                            if socket.send(Message::Binary(chunk)).await.is_err() {
                                closed = true;
                                break;
                            }
                        } else if rc == 0 {
                            closed = true;
                            break;
                        } else {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::WouldBlock {
                                guard.clear_ready();
                                break;
                            }
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            // EIO on Linux PTY master indicates the slave side closed cleanly.
                            closed = true;
                            break;
                        }
                    }
                    if reads_this_turn >= PTY_MAX_READS_PER_TURN {
                        guard.retain_ready();
                    }
                    if closed {
                        break;
                    }
                }
                maybe_msg = socket.recv(), if can_accept_ws_input => {
                    match maybe_msg {
                        Some(Ok(Message::Binary(data))) => {
                            if !data.is_empty() {
                                pending_write_bytes = pending_write_bytes.saturating_add(data.len());
                                pending_writes.push_back(data);
                            }
                        }
                        Some(Ok(Message::Text(text))) => {
                            if let Some((c, r)) = parse_pty_resize_frame(&text) {
                                set_pty_winsize(async_master.get_ref().as_raw_fd(), c, r);
                            } else if !text.is_empty() {
                                let b: Bytes = text.into();
                                pending_write_bytes = pending_write_bytes.saturating_add(b.len());
                                pending_writes.push_back(b);
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => {
                            if socket.send(Message::Pong(payload)).await.is_err() {
                                break;
                            }
                        }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Ok(Message::Close(_))) | None | Some(Err(_)) => {
                            break;
                        }
                    }
                }
            }
        }

        // Drop master FD first so the slave receives EOF/SIGHUP and exits cleanly (flushing tmpfs).
        drop(async_master);
        let exit_code = session.terminate_and_finish(&worker).await;
        let reason = match exit_code {
            Some(code) => format!("exit:{code}"),
            None => "closed".to_string(),
        };
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: 1000,
                reason: reason.into(),
            })))
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_resize_and_validation() {
        assert_eq!(
            parse_pty_resize_frame(r#"{"type":"resize","cols":120,"rows":40}"#),
            Some((120, 40))
        );
        assert_eq!(
            parse_pty_resize_frame(r#"{"type":"resize","cols":999,"rows":1}"#),
            Some((MAX_PTY_COLS, MIN_PTY_ROWS))
        );
        assert_eq!(parse_pty_resize_frame("ls -la\n"), None);
        assert_eq!(parse_pty_resize_frame(r#"{"type":"other"}"#), None);
        assert_eq!(validate_pty_shell(None).unwrap(), "/bin/sh");
        assert!(validate_pty_shell(Some("/bin/sh -c bad")).is_err());
        assert_eq!(validate_pty_workdir(None).unwrap(), "/workspace");
        assert!(validate_pty_workdir(Some("relative/path")).is_err());
    }
}
