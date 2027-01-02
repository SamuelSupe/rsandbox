//! Interactive PTY WebSocket bridge backed by `rsandbox exec --tty` on Linux workers.

use crate::error::{OrchError, Result};
use crate::ticket::{PtyTicketClaims, TicketSigner};
use crate::worker::WorkerEngine;
use axum::extract::ws::{CloseFrame, Message, WebSocket};
use axum::http::HeaderMap;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

const DEFAULT_PTY_COLS: u16 = 100;
const DEFAULT_PTY_ROWS: u16 = 30;
const MIN_PTY_COLS: u16 = 10;
const MAX_PTY_COLS: u16 = 500;
const MIN_PTY_ROWS: u16 = 5;
const MAX_PTY_ROWS: u16 = 200;

pub const PTY_AUTH_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_PTY_AUTH_FRAME_BYTES: usize = 8192;

#[derive(Debug, Deserialize)]
struct PtyControlMessage {
    #[serde(rename = "type")] kind: String,
    #[serde(default)] cols: Option<u16>,
    #[serde(default)] rows: Option<u16>,
}

#[derive(Debug, Deserialize)]
struct PtyAuthMessage {
    #[serde(rename = "type")] kind: String,
    ticket: String,
}

pub struct PtyAuthContext {
    pub headers: HeaderMap,
    pub expected_origin: Option<String>,
    pub ticket_signer: TicketSigner,
    pub path_sandbox_id: String,
}

pub fn parse_pty_auth_frame(text: &str) -> Result<String> {
    if text.len() > MAX_PTY_AUTH_FRAME_BYTES {
        return Err(OrchError::bad_request(format!(
            "PTY auth message exceeds maximum allowed size ({MAX_PTY_AUTH_FRAME_BYTES} bytes)"
        )));
    }
    let msg: PtyAuthMessage = serde_json::from_str(text.trim())
        .map_err(|_| OrchError::unauthorized("first PTY WebSocket frame must be JSON {\"type\":\"auth\",\"ticket\":\"...\"}"))?;
    if msg.kind != "auth" || msg.ticket.trim().is_empty() {
        return Err(OrchError::unauthorized("first PTY WebSocket frame must be {\"type\":\"auth\",\"ticket\":\"...\"} with a non-empty ticket"));
    }
    Ok(msg.ticket)
}

pub fn clamp_pty_size(cols: Option<u16>, rows: Option<u16>) -> (u16, u16) {
    (
        cols.unwrap_or(DEFAULT_PTY_COLS).clamp(MIN_PTY_COLS, MAX_PTY_COLS),
        rows.unwrap_or(DEFAULT_PTY_ROWS).clamp(MIN_PTY_ROWS, MAX_PTY_ROWS),
    )
}

pub fn parse_pty_resize_frame(text: &str) -> Option<(u16, u16)> {
    let trimmed = text.trim();
    let msg: PtyControlMessage = trimmed.starts_with('{').then(|| serde_json::from_str(trimmed).ok()).flatten()?;
    (msg.kind == "resize").then(|| clamp_pty_size(msg.cols, msg.rows))
}

pub fn validate_pty_shell(shell: Option<&str>) -> Result<String> {
    let s = shell.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("/bin/sh");
    if s.len() > 256 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OrchError::bad_request("invalid PTY shell path (must be a single non-whitespace executable path)"));
    }
    Ok(s.to_string())
}

pub fn validate_pty_workdir(workdir: Option<&str>) -> Result<String> {
    let w = workdir.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("/workspace");
    if !w.starts_with('/') || w.len() > 512 || w.chars().any(char::is_control) {
        return Err(OrchError::bad_request("invalid PTY workdir (must be an absolute path inside the sandbox)"));
    }
    Ok(w.to_string())
}

async fn send_ws_err_and_close_code(socket: &mut WebSocket, msg: String, code: u16, reason: &'static str) {
    let _ = tokio::time::timeout(Duration::from_secs(3), socket.send(Message::Text(msg.into()))).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        socket.send(Message::Close(Some(CloseFrame { code, reason: reason.into() }))),
    ).await;
}

async fn send_ws_err_and_close(socket: &mut WebSocket, msg: String, reason: &'static str) {
    send_ws_err_and_close_code(socket, msg, 1011, reason).await;
}

async fn authenticate_pty_socket(
    socket: &mut WebSocket,
    worker: &WorkerEngine,
    auth: &PtyAuthContext,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<PtyTicketClaims> {
    let deadline = tokio::time::Instant::now() + PTY_AUTH_TIMEOUT;
    let ticket = loop {
        if *shutdown_rx.borrow() {
            return Err(OrchError::worker_unavailable("server shutting down during PTY authentication"));
        }
        let next_msg = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Err(OrchError::worker_unavailable("server shutting down during PTY authentication"));
                }
                continue;
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(OrchError::unauthorized("timed out waiting for initial PTY WebSocket auth message"));
            }
            msg = socket.recv() => msg,
        };
        match next_msg {
            Some(Ok(Message::Text(text))) => break parse_pty_auth_frame(&text)?,
            Some(Ok(Message::Ping(payload))) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), socket.send(Message::Pong(payload))).await;
            }
            Some(Ok(Message::Pong(_))) => {}
            Some(Ok(Message::Binary(_))) => {
                return Err(OrchError::unauthorized("first PTY WebSocket frame must be a text JSON auth message, not binary"));
            }
            Some(Ok(Message::Close(_))) | None => {
                return Err(OrchError::unauthorized("WebSocket closed before PTY authentication completed"));
            }
            Some(Err(e)) => {
                return Err(OrchError::unauthorized(format!("WebSocket error before PTY authentication: {e}")));
            }
        }
    };

    let claims = auth.ticket_signer.verify_pty(&ticket)?;
    let effective_origin = auth.expected_origin.as_deref().or(claims.allowed_origin.as_deref());
    crate::oidc::validate_same_origin_headers(&auth.headers, effective_origin, effective_origin.is_none())?;
    if claims.node_id != worker.cfg.node_id {
        return Err(OrchError::forbidden(format!(
            "PTY ticket is scoped to node '{}', not '{}'",
            claims.node_id, worker.cfg.node_id
        )));
    }
    if claims.sandbox_id != auth.path_sandbox_id {
        return Err(OrchError::forbidden(format!(
            "PTY ticket is scoped to sandbox '{}', not '{}'",
            claims.sandbox_id, auth.path_sandbox_id
        )));
    }
    auth.ticket_signer.consume_pty_ticket(&ticket, &claims)?;
    crate::telemetry::record_span_context(Some(&claims.sandbox_id), Some(&claims.node_id), Some(claims.lease_epoch));
    Ok(claims)
}

#[cfg(target_os = "linux")]
mod linux_pty {
    use super::*;
    use bytes::Bytes;
    use std::collections::VecDeque;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::Duration;
    use tokio::io::unix::AsyncFd;

    const MAX_PENDING_INPUT: usize = 256 * 1024;
    const MAX_READS_PER_TURN: usize = 4;

    fn os_err(op: &str) -> OrchError {
        OrchError::internal(format!("{op} failed: {}", std::io::Error::last_os_error()))
    }

    fn set_winsize(master_fd: i32, cols: u16, rows: u16) {
        let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
        unsafe { let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ, &ws); }
    }

    fn open_pty_pair(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd)> {
        let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if master_raw < 0 { return Err(os_err("posix_openpt")); }
        let master = unsafe { OwnedFd::from_raw_fd(master_raw) };
        let mfd = master.as_raw_fd();

        if unsafe { libc::grantpt(mfd) } != 0 { return Err(os_err("grantpt")); }
        if unsafe { libc::unlockpt(mfd) } != 0 { return Err(os_err("unlockpt")); }
        let mut name_buf = [0 as libc::c_char; 256];
        if unsafe { libc::ptsname_r(mfd, name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
            return Err(os_err("ptsname_r"));
        }
        let slave_raw = unsafe { libc::open(name_buf.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
        if slave_raw < 0 { return Err(os_err("open PTY slave")); }
        let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

        set_winsize(mfd, cols, rows);
        let flags = unsafe { libc::fcntl(mfd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(mfd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(os_err("set O_NONBLOCK on PTY master"));
        }
        Ok((master, slave))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn run(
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
        let _stream_guard = crate::telemetry::track_active_stream("pty_ws");
        let (master_fd, slave_fd) = match open_pty_pair(cols, rows) {
            Ok(pair) => pair,
            Err(e) => {
                send_ws_err_and_close(&mut socket, format!("\r\n[rsandbox PTY error] {}\r\n", e.message), "pty_open_failed").await;
                return;
            }
        };
        let session = match worker.spawn_pty_session(&sandbox_id, &rsandbox_id, lease_epoch, &shell, &workdir, slave_fd).await {
            Ok(s) => s,
            Err(e) => {
                send_ws_err_and_close(&mut socket, format!("\r\n[rsandbox PTY error] {}\r\n", e.message), "pty_spawn_failed").await;
                return;
            }
        };
        let async_master = match unsafe { AsyncFd::register(master_fd) } {
            Ok(fd) => fd,
            Err(e) => {
                let _ = session.terminate_and_finish(&worker).await;
                let _ = tokio::time::timeout(
                    Duration::from_secs(3),
                    socket.send(Message::Text(format!("\r\n[rsandbox PTY error] AsyncFd: {e}\r\n").into())),
                ).await;
                return;
            }
        };

        let mut read_buf = [0u8; 8192];
        let mut pending_writes: VecDeque<Bytes> = VecDeque::new();
        let mut pending_bytes: usize = 0;
        let mut stashed_input: Option<Bytes> = None;
        let mut ping_ticker = tokio::time::interval(Duration::from_secs(30));
        ping_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_ticker.tick().await;
        let mut last_ws_rx = tokio::time::Instant::now();
        let mut ws_broken = false;

        loop {
            if *shutdown_rx.borrow() { break; }
            let has_pending = !pending_writes.is_empty();
            // Keep polling `socket.recv()` even when `pending_bytes >= MAX_PENDING_INPUT` so
            // WebSocket Ping/Pong/Close and JSON `resize` frames are still handled; only pause
            // reading once one stdin frame is already stashed awaiting PTY drain.
            let can_read_ws = stashed_input.is_none();

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() { break; }
                }
                _ = ping_ticker.tick() => {
                    // While `socket.recv()` is intentionally paused for stdin backpressure,
                    // avoid falsely evicting a live client via the 90s idle-rx timeout; the
                    // periodic Ping send below still detects dead TCP peers.
                    if stashed_input.is_none() && last_ws_rx.elapsed() >= Duration::from_secs(90) {
                        ws_broken = true;
                        break;
                    }
                    if !matches!(tokio::time::timeout(Duration::from_secs(10), socket.send(Message::Ping(Bytes::new()))).await, Ok(Ok(()))) {
                        ws_broken = true;
                        break;
                    }
                }
                ready = async_master.writable(), if has_pending => {
                    let Ok(mut guard) = ready else { break };
                    let raw_fd = async_master.get_ref().as_raw_fd();
                    let mut fatal = false;
                    while let Some(mut chunk) = pending_writes.pop_front() {
                        let rc = unsafe { libc::write(raw_fd, chunk.as_ptr().cast(), chunk.len()) };
                        if rc > 0 {
                            let written = rc as usize;
                            pending_bytes = pending_bytes.saturating_sub(written);
                            if written < chunk.len() {
                                chunk = chunk.slice(written..);
                                pending_writes.push_front(chunk);
                                break;
                            }
                        } else {
                            match std::io::Error::last_os_error().kind() {
                                std::io::ErrorKind::WouldBlock => { pending_writes.push_front(chunk); guard.clear_ready(); break; }
                                std::io::ErrorKind::Interrupted => { pending_writes.push_front(chunk); continue; }
                                _ => { fatal = true; break; }
                            }
                        }
                    }
                    if stashed_input.as_ref().is_some_and(|s| {
                        pending_writes.is_empty() || pending_bytes.saturating_add(s.len()) <= MAX_PENDING_INPUT
                    }) && let Some(stashed) = stashed_input.take() {
                        pending_bytes = pending_bytes.saturating_add(stashed.len());
                        pending_writes.push_back(stashed);
                        last_ws_rx = tokio::time::Instant::now();
                    }
                    if fatal { break; }
                }
                ready = async_master.readable() => {
                    let Ok(mut guard) = ready else { break };
                    let raw_fd = async_master.get_ref().as_raw_fd();
                    let (mut closed, mut reads) = (false, 0usize);
                    while reads < MAX_READS_PER_TURN {
                        let rc = unsafe { libc::read(raw_fd, read_buf.as_mut_ptr().cast(), read_buf.len()) };
                        if rc > 0 {
                            reads += 1;
                            let chunk = Bytes::copy_from_slice(&read_buf[..rc as usize]);
                            if !matches!(tokio::time::timeout(Duration::from_secs(15), socket.send(Message::Binary(chunk))).await, Ok(Ok(()))) {
                                ws_broken = true;
                                closed = true;
                                break;
                            }
                        } else if rc == 0 {
                            closed = true;
                            break;
                        } else {
                            match std::io::Error::last_os_error().kind() {
                                std::io::ErrorKind::WouldBlock => { guard.clear_ready(); break; }
                                std::io::ErrorKind::Interrupted => continue,
                                _ => { closed = true; break; }
                            }
                        }
                    }
                    if reads >= MAX_READS_PER_TURN { guard.retain_ready(); }
                    if closed { break; }
                }
                maybe_msg = socket.recv(), if can_read_ws => match maybe_msg {
                    Some(Ok(Message::Binary(data))) => {
                        last_ws_rx = tokio::time::Instant::now();
                        if data.len() > MAX_PENDING_INPUT { break; }
                        if !data.is_empty() {
                            if !pending_writes.is_empty() && pending_bytes.saturating_add(data.len()) > MAX_PENDING_INPUT {
                                stashed_input = Some(data);
                            } else {
                                pending_bytes = pending_bytes.saturating_add(data.len());
                                pending_writes.push_back(data);
                            }
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        last_ws_rx = tokio::time::Instant::now();
                        if text.len() > MAX_PENDING_INPUT { break; }
                        if let Some((c, r)) = parse_pty_resize_frame(&text) {
                            set_winsize(async_master.get_ref().as_raw_fd(), c, r);
                        } else if !text.is_empty() {
                            let b: Bytes = text.into();
                            if !pending_writes.is_empty() && pending_bytes.saturating_add(b.len()) > MAX_PENDING_INPUT {
                                stashed_input = Some(b);
                            } else {
                                pending_bytes = pending_bytes.saturating_add(b.len());
                                pending_writes.push_back(b);
                            }
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        last_ws_rx = tokio::time::Instant::now();
                        if !matches!(tokio::time::timeout(Duration::from_secs(10), socket.send(Message::Pong(payload))).await, Ok(Ok(()))) {
                            ws_broken = true;
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {
                        last_ws_rx = tokio::time::Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => { ws_broken = true; break; }
                }
            }
        }

        // Drop master FD first so the slave receives EOF/SIGHUP and exits cleanly.
        drop(async_master);
        let reason = match session.terminate_and_finish(&worker).await {
            Some(code) => format!("exit:{code}"),
            None => "closed".to_string(),
        };
        if !ws_broken {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                socket.send(Message::Close(Some(CloseFrame { code: 1000, reason: reason.into() }))),
            ).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_pty_socket(
    mut socket: WebSocket,
    worker: Arc<WorkerEngine>,
    auth: PtyAuthContext,
    cols: u16,
    rows: u16,
    shell: String,
    workdir: String,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let claims = match authenticate_pty_socket(&mut socket, &worker, &auth, &mut shutdown_rx).await {
        Ok(c) => c,
        Err(e) => {
            send_ws_err_and_close_code(
                &mut socket,
                format!("\r\n[rsandbox PTY auth error] {}\r\n", e.message),
                1008,
                "pty_auth_failed",
            )
            .await;
            return;
        }
    };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (worker, claims, cols, rows, shell, workdir, &mut shutdown_rx);
        send_ws_err_and_close(
            &mut socket,
            "\r\n[rsandbox] Interactive PTY terminal requires a Linux worker node.\r\n".into(),
            "linux_required",
        )
        .await;
    }
    #[cfg(target_os = "linux")]
    linux_pty::run(socket, worker, claims.sandbox_id, claims.rsandbox_id, claims.lease_epoch, cols, rows, shell, workdir, shutdown_rx).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_resize_and_validation() {
        assert_eq!(parse_pty_resize_frame(r#"{"type":"resize","cols":120,"rows":40}"#), Some((120, 40)));
        assert_eq!(parse_pty_resize_frame(r#"{"type":"resize","cols":999,"rows":1}"#), Some((MAX_PTY_COLS, MIN_PTY_ROWS)));
        assert_eq!(parse_pty_resize_frame("ls -la\n"), None);
        assert_eq!(parse_pty_resize_frame(r#"{"type":"other"}"#), None);
        assert_eq!(validate_pty_shell(None).unwrap(), "/bin/sh");
        assert!(validate_pty_shell(Some("/bin/sh -c bad")).is_err());
        assert_eq!(validate_pty_workdir(None).unwrap(), "/workspace");
        assert!(validate_pty_workdir(Some("relative/path")).is_err());
    }

    #[test]
    fn parse_auth_frame_validates_shape_and_size() {
        assert_eq!(
            parse_pty_auth_frame(r#"{"type":"auth","ticket":"tok-123"}"#).unwrap(),
            "tok-123"
        );
        assert!(parse_pty_auth_frame(r#"{"type":"auth","ticket":"   "}"#).is_err());
        assert!(parse_pty_auth_frame(r#"{"type":"resize","cols":80,"rows":24}"#).is_err());
        assert!(parse_pty_auth_frame("not json").is_err());
        let huge = format!(r#"{{"type":"auth","ticket":"{}"}}"#, "a".repeat(MAX_PTY_AUTH_FRAME_BYTES));
        assert!(parse_pty_auth_frame(&huge).is_err());
    }
}
