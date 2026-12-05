#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::l7::{
    AllowedL7, HttpRequestBodyGate, L7InspectResult, find_header_end_from,
    has_mixed_header_newline, inspect_stream_l7, parse_host_header_value,
    validate_http_proxy_headers,
};
#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::{
    AuthorizedTarget, PerCliNetFirewall, ShutdownSignal, WaitOutcome, extract_v4,
};
#[cfg(target_os = "linux")]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
#[cfg(target_os = "linux")]
use std::io::{Cursor, ErrorKind, Read, Write};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const MAX_HTTP_PROXY_HEADER_BYTES: usize = 16 * 1024;
#[cfg(target_os = "linux")]
const PUMP_BUF_CAP: usize = 64 * 1024;
#[cfg(target_os = "linux")]
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
struct ShutdownDeadlineReader<'a> {
    stream: &'a mut TcpStream,
    shutdown: &'a ShutdownSignal,
    deadline: Instant,
}

#[cfg(target_os = "linux")]
impl Read for ShutdownDeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let now = Instant::now();
            if self.shutdown.is_stopped() {
                // MUST return ConnectionAborted (never Interrupted), because std::io::Read::read_exact
                // and l7::read_chunk_retry retry infinitely on ErrorKind::Interrupted!
                return Err(std::io::Error::new(
                    ErrorKind::ConnectionAborted,
                    "gateway shutting down",
                ));
            }
            if now >= self.deadline {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "L7 inspection deadline elapsed",
                ));
            }
            let rem_ms = self
                .deadline
                .duration_since(now)
                .as_millis()
                .min(u16::MAX as u128) as u16;
            match self.shutdown.wait_readable_timeout(self.stream, rem_ms.max(1)) {
                WaitOutcome::Ready => {}
                WaitOutcome::Timeout => {
                    return Err(std::io::Error::new(
                        ErrorKind::TimedOut,
                        "L7 inspection read timed out",
                    ));
                }
                WaitOutcome::Shutdown => {
                    return Err(std::io::Error::new(
                        ErrorKind::ConnectionAborted,
                        "gateway shutting down",
                    ));
                }
            }
            match self.stream.read(buf) {
                Err(ref e)
                    if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted =>
                {
                    continue;
                }
                other => return other,
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn read_exact_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    shutdown: &ShutdownSignal,
) -> bool {
    let mut reader = ShutdownDeadlineReader {
        stream,
        shutdown,
        deadline,
    };
    reader.read_exact(buf).is_ok()
}

#[cfg(target_os = "linux")]
fn connect_nonblocking_with_shutdown(
    addr: SocketAddr,
    timeout: Duration,
    shutdown: &ShutdownSignal,
) -> std::io::Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let raw_fd = unsafe {
        libc::socket(
            domain,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    (&sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                libc::connect(
                    owned.as_raw_fd(),
                    (&sin6 as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if !matches!(err.raw_os_error(), Some(libc::EINPROGRESS) | Some(libc::EINTR)) {
            return Err(err);
        }
        let deadline = Instant::now() + timeout;
        loop {
            if shutdown.is_stopped() {
                return Err(std::io::Error::new(
                    ErrorKind::Interrupted,
                    "gateway shutting down",
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    ErrorKind::TimedOut,
                    "upstream connect timed out",
                ));
            }
            let rem_ms = deadline.duration_since(now).as_millis().min(u16::MAX as u128) as u16;
            let mut pfds = [
                PollFd::new(owned.as_fd(), PollFlags::POLLOUT),
                PollFd::new(shutdown.efd_fd(), PollFlags::POLLIN),
            ];
            match poll(&mut pfds, PollTimeout::from(rem_ms.max(1))) {
                Ok(0) => continue,
                Ok(_) => {
                    if shutdown.is_stopped()
                        || pfds[1]
                            .revents()
                            .is_some_and(|r| r.contains(PollFlags::POLLIN))
                    {
                        return Err(std::io::Error::new(
                            ErrorKind::Interrupted,
                            "gateway shutting down",
                        ));
                    }
                    if pfds[0].revents().is_some_and(|r| !r.is_empty()) {
                        let mut so_err: libc::c_int = 0;
                        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                        let grc = unsafe {
                            libc::getsockopt(
                                owned.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_ERROR,
                                (&mut so_err as *mut libc::c_int).cast(),
                                &mut len,
                            )
                        };
                        if grc != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if so_err != 0 {
                            return Err(std::io::Error::from_raw_os_error(so_err));
                        }
                        break;
                    }
                }
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(std::io::Error::from_raw_os_error(e as i32)),
            }
        }
    }
    Ok(TcpStream::from(owned))
}

#[cfg(target_os = "linux")]
fn run_tcp_accept_loop<F>(
    listener: TcpListener,
    firewall: Arc<PerCliNetFirewall>,
    shutdown: Arc<ShutdownSignal>,
    handler: F,
) where
    F: Fn(TcpStream, SocketAddr, SocketAddr, Arc<PerCliNetFirewall>, Arc<ShutdownSignal>)
        + Send
        + Sync
        + 'static,
{
    let _ = listener.set_nonblocking(true);
    let listener_local = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let handler = Arc::new(handler);
    let mut conn_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    while shutdown.wait_readable(&listener) {
        conn_handles.retain(|h| !h.is_finished());
        loop {
            if shutdown.is_stopped() {
                for h in conn_handles {
                    let _ = h.join();
                }
                return;
            }
            match listener.accept() {
                Ok((client, peer_addr)) => {
                    let Some(slot_guard) = firewall.try_acquire_gateway_slot() else {
                        let _ = client.shutdown(Shutdown::Both);
                        continue;
                    };
                    let local_addr = client.local_addr().unwrap_or(listener_local);
                    let _ = client.set_nonblocking(true);
                    let fw = Arc::clone(&firewall);
                    let sd = Arc::clone(&shutdown);
                    let h = Arc::clone(&handler);
                    if let Ok(handle) = std::thread::Builder::new()
                        .name("rsbx-gw-conn".to_string())
                        .spawn(move || {
                            let _slot = slot_guard;
                            h(client, peer_addr, local_addr, fw, sd);
                        })
                    {
                        conn_handles.push(handle);
                        if conn_handles.len() >= 64 {
                            conn_handles.retain(|h| !h.is_finished());
                        }
                    }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    // Back off briefly on transient accept errors (e.g. EMFILE/ECONNABORTED)
                    // rather than permanently killing the gateway listener.
                    std::thread::sleep(Duration::from_millis(20));
                    break;
                }
            }
        }
    }
    for h in conn_handles {
        let _ = h.join();
    }
}

#[cfg(target_os = "linux")]
fn handle_transparent_client(
    client: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    domain: &str,
    port: u16,
    fw: &Arc<PerCliNetFirewall>,
    sd: &Arc<ShutdownSignal>,
) {
    let peer_v4 = extract_v4(peer_addr);
    let local_v4 = extract_v4(local_addr);
    if let Some(auth) = fw.authorize_tcp_connection(
        peer_v4,
        peer_addr.port(),
        local_v4,
        local_addr.port(),
        domain,
        port,
    ) {
        let _ = inspect_and_relay_stream(client, Vec::new(), auth, fw, sd);
    } else {
        let _ = client.shutdown(Shutdown::Both);
    }
}

#[cfg(target_os = "linux")]
pub fn run_http_proxy_listener(
    listener: TcpListener,
    firewall: Arc<PerCliNetFirewall>,
    shutdown: Arc<ShutdownSignal>,
) {
    run_tcp_accept_loop(
        listener,
        firewall,
        shutdown,
        |client, peer_addr, local_addr, fw, sd| {
            handle_http_proxy_client(client, peer_addr, local_addr, &fw, &sd);
        },
    );
}

/// Reads an HTTP proxy request head up to `MAX_HTTP_PROXY_HEADER_BYTES` with a strict wall-clock
/// deadline, returning `(header_text, already_read_body_bytes)`. Rejects truncated/incomplete heads.
#[cfg(target_os = "linux")]
fn read_http_proxy_head(
    client: &mut TcpStream,
    shutdown: &ShutdownSignal,
) -> Option<(String, Vec<u8>)> {
    let _ = client.set_nonblocking(true);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let mut header_end = None;
    let mut reader = ShutdownDeadlineReader {
        stream: client,
        shutdown,
        deadline,
    };

    let mut scan_from = 0usize;
    while buf.len() < MAX_HTTP_PROXY_HEADER_BYTES {
        let max_read = (MAX_HTTP_PROXY_HEADER_BYTES - buf.len()).min(chunk.len());
        match reader.read(&mut chunk[..max_read]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = find_header_end_from(&buf, scan_from) {
                    header_end = Some(end);
                    break;
                }
                scan_from = buf.len().saturating_sub(3);
            }
            Err(_) => break,
        }
    }

    let end = header_end?;
    if has_mixed_header_newline(&buf[..end]) {
        return None;
    }
    let leftover = buf[end..].to_vec();
    let head = String::from_utf8(buf[..end].to_vec()).ok()?;
    Some((head, leftover))
}

#[cfg(target_os = "linux")]
fn write_reply_brief(client: &mut TcpStream, bytes: &[u8], shutdown: &ShutdownSignal) -> bool {
    shutdown.write_all_deadline(client, bytes, Instant::now() + Duration::from_secs(5))
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn dial_reply_and_pump_any_tcp(
    mut client: TcpStream,
    auth: &AuthorizedTarget,
    ok_reply: &[u8],
    err_reply: &[u8],
    initial_tx: Option<&[u8]>,
    firewall: &Arc<PerCliNetFirewall>,
    shutdown: &ShutdownSignal,
) {
    match connect_nonblocking_with_shutdown(auth.remote_addr, auth.connect_timeout, shutdown) {
        Ok(upstream) => {
            firewall.record_connection_allowed(auth);
            if write_reply_brief(&mut client, ok_reply, shutdown) {
                let _ = pump_bidirectional(
                    client,
                    upstream,
                    auth,
                    firewall,
                    shutdown,
                    initial_tx,
                    None,
                );
            }
        }
        Err(_) => {
            let _ = write_reply_brief(&mut client, err_reply, shutdown);
        }
    }
}

#[cfg(target_os = "linux")]
pub fn run_multiplexed_transparent_listeners(
    shared_listeners: Arc<std::sync::Mutex<Vec<(TcpListener, String, u16)>>>,
    wakeup_efd: Arc<std::os::fd::OwnedFd>,
    firewall: Arc<PerCliNetFirewall>,
    shutdown: Arc<ShutdownSignal>,
) {
    use std::os::fd::AsRawFd;
    let mut active: Vec<(TcpListener, String, u16)> = Vec::new();
    let mut conn_handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(16);

    loop {
        if shutdown.is_stopped() {
            break;
        }
        {
            let mut pending = shared_listeners.lock().unwrap_or_else(|e| e.into_inner());
            if !pending.is_empty() {
                active.append(&mut *pending);
            }
        }
        conn_handles.retain(|h| !h.is_finished());

        pfds.clear();
        pfds.push(libc::pollfd {
            fd: shutdown.efd_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        pfds.push(libc::pollfd {
            fd: wakeup_efd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for (l, _, _) in &active {
            pfds.push(libc::pollfd {
                fd: l.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }

        if shutdown.is_stopped() || (pfds[0].revents & libc::POLLIN) != 0 {
            break;
        }
        if (pfds[1].revents & libc::POLLIN) != 0 {
            let mut val: u64 = 0;
            unsafe {
                let _ = libc::read(
                    wakeup_efd.as_raw_fd(),
                    &mut val as *mut u64 as *mut libc::c_void,
                    std::mem::size_of::<u64>(),
                );
            }
        }

        for (idx, (listener, domain, target_port)) in active.iter().enumerate() {
            if (pfds[idx + 2].revents & (libc::POLLIN | libc::POLLERR)) == 0 {
                continue;
            }
            loop {
                if shutdown.is_stopped() {
                    break;
                }
                match listener.accept() {
                    Ok((client, peer_addr)) => {
                        let local_addr = client.local_addr().unwrap_or_else(|_| {
                            SocketAddr::from((Ipv4Addr::LOCALHOST, *target_port))
                        });
                        let Some(slot_guard) = firewall.try_acquire_gateway_slot() else {
                            let _ = client.shutdown(Shutdown::Both);
                            continue;
                        };
                        let fw = Arc::clone(&firewall);
                        let sd = Arc::clone(&shutdown);
                        let dom = domain.clone();
                        let tport = *target_port;
                        if let Ok(h) = std::thread::Builder::new()
                            .name(format!("rsbx-tconn-{tport}"))
                            .spawn(move || {
                                let _slot = slot_guard;
                                handle_transparent_client(client, peer_addr, local_addr, &dom, tport, &fw, &sd);
                            })
                        {
                            conn_handles.push(h);
                            if conn_handles.len() >= 64 {
                                conn_handles.retain(|h| !h.is_finished());
                            }
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(20));
                        break;
                    }
                }
            }
        }
    }

    for h in conn_handles {
        let _ = h.join();
    }
}

#[cfg(target_os = "linux")]
fn handle_http_proxy_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    firewall: &Arc<PerCliNetFirewall>,
    shutdown: &Arc<ShutdownSignal>,
) {
    let peer_v4 = extract_v4(peer_addr);
    let local_v4 = extract_v4(local_addr);
    // Verify caller identity IMMEDIATELY upon accept before reading any request bytes.
    if !firewall.precheck_tcp_caller(peer_v4, peer_addr.port(), local_v4, local_addr.port()) {
        let _ = write_reply_brief(
            &mut client,
            b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 36\r\n\r\nBlocked by rsandbox per-CLI firewall",
            shutdown,
        );
        return;
    }
    let Some((head_text, leftover)) = read_http_proxy_head(&mut client, shutdown) else {
        return;
    };

    let mut lines = head_text.split('\n');
    let Some(raw_req_line) = lines.next() else {
        return;
    };
    let req_line = raw_req_line.strip_suffix('\r').unwrap_or(raw_req_line);
    if req_line.contains('\r') || req_line.bytes().any(|b| b.is_ascii_control()) {
        let _ = write_reply_brief(
            &mut client,
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
            shutdown,
        );
        return;
    }
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        let _ = write_reply_brief(
            &mut client,
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
            shutdown,
        );
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let version = parts[2];

    let mut headers = Vec::new();
    let mut host_hdr: Option<String> = None;
    for raw_line in lines {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        let mut strip_hop_by_hop = line
            .get(..6)
            .is_some_and(|p| p.eq_ignore_ascii_case("proxy-"));
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim_matches([' ', '\t']).to_string());
            } else if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("keep-alive")
            {
                strip_hop_by_hop = true;
            }
        }
        if !strip_hop_by_hop {
            headers.push(format!("{line}\r\n"));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_host_port_default(raw_target, 443) else {
            let _ = write_reply_brief(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
                shutdown,
            );
            return;
        };
        match firewall.authorize_tcp_connection(
            peer_v4,
            peer_addr.port(),
            local_v4,
            local_addr.port(),
            &host,
            port,
        ) {
            Some(auth) => {
                if auth.allowed_l7 == AllowedL7::AnyTcp {
                    dial_reply_and_pump_any_tcp(
                        client,
                        &auth,
                        b"HTTP/1.1 200 Connection Established\r\n\r\n",
                        b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
                        if leftover.is_empty() {
                            None
                        } else {
                            Some(&leftover)
                        },
                        firewall,
                        shutdown,
                    );
                } else if write_reply_brief(
                    &mut client,
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                    shutdown,
                ) {
                    // For Layer-7 HTTP/HTTPS rules, accept CONNECT so the client transmits its
                    // TLS ClientHello (SNI) or HTTP request, then verify strictly BEFORE dialing upstream!
                    let _ = inspect_and_relay_stream(client, leftover, auth, firewall, shutdown);
                }
            }
            None => {
                let _ = write_reply_brief(
                    &mut client,
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 36\r\n\r\nBlocked by rsandbox per-CLI firewall",
                    shutdown,
                );
            }
        }
    } else {
        let Some((host, port, path_and_query)) =
            parse_plain_http_proxy_url(raw_target, host_hdr.as_deref())
        else {
            let _ = write_reply_brief(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
                shutdown,
            );
            return;
        };
        match firewall.authorize_tcp_connection(
            peer_v4,
            peer_addr.port(),
            local_v4,
            local_addr.port(),
            &host,
            port,
        ) {
            Some(auth) => {
                if auth.allowed_l7 == AllowedL7::HttpsOnly {
                    firewall.record_l7_block(&auth, "L7_HTTP_NOT_ALLOWED");
                    let _ = write_reply_brief(
                        &mut client,
                        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 39\r\n\r\nBlocked by rsandbox L7 HTTPS-only rule\n",
                        shutdown,
                    );
                    return;
                }
                let (forward_headers, body_gate) = if auth.allowed_l7 != AllowedL7::AnyTcp {
                    match validate_http_proxy_headers(
                        method,
                        version,
                        &headers,
                        &host,
                        port,
                        &leftover,
                    ) {
                        Ok((sanitized, gate)) => (sanitized, Some(gate)),
                        Err(reason) => {
                            firewall.record_l7_block(&auth, reason);
                            let _ = write_reply_brief(
                                &mut client,
                                b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 40\r\n\r\nBlocked by rsandbox L7 HTTP/HTTPS filter",
                                shutdown,
                            );
                            return;
                        }
                    }
                } else {
                    (headers, None)
                };
                let mut rebuilt = format!("{method} {path_and_query} {version}\r\n");
                for h in forward_headers {
                    rebuilt.push_str(&h);
                }
                rebuilt.push_str("Connection: close\r\n\r\n");
                let mut initial_payload = rebuilt.into_bytes();
                initial_payload.extend_from_slice(&leftover);

                let _ = relay_authorized_stream(
                    client,
                    auth,
                    Some(&initial_payload),
                    body_gate,
                    firewall,
                    shutdown,
                    true,
                );
            }
            None => {
                let _ = write_reply_brief(
                    &mut client,
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 36\r\n\r\nBlocked by rsandbox per-CLI firewall",
                    shutdown,
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub fn run_socks5_proxy_listener(
    listener: TcpListener,
    firewall: Arc<PerCliNetFirewall>,
    shutdown: Arc<ShutdownSignal>,
) {
    run_tcp_accept_loop(
        listener,
        firewall,
        shutdown,
        |client, peer_addr, local_addr, fw, sd| {
            handle_socks5_client(client, peer_addr, local_addr, &fw, &sd);
        },
    );
}

#[cfg(target_os = "linux")]
fn handle_socks5_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    firewall: &Arc<PerCliNetFirewall>,
    shutdown: &Arc<ShutdownSignal>,
) {
    let _ = client.set_nonblocking(true);
    let deadline = Instant::now() + Duration::from_secs(10);
    let peer_v4 = extract_v4(peer_addr);
    let local_v4 = extract_v4(local_addr);
    if !firewall.precheck_tcp_caller(peer_v4, peer_addr.port(), local_v4, local_addr.port()) {
        let _ = write_reply_brief(&mut client, &[0x05, 0xFF], shutdown);
        return;
    }

    let mut hdr = [0u8; 2];
    if !read_exact_deadline(&mut client, &mut hdr, deadline, shutdown) || hdr[0] != 0x05 {
        return;
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if !read_exact_deadline(&mut client, &mut methods, deadline, shutdown) {
        return;
    }
    if !methods.contains(&0x00) {
        let _ = write_reply_brief(&mut client, &[0x05, 0xFF], shutdown);
        return;
    }
    if !write_reply_brief(&mut client, &[0x05, 0x00], shutdown) {
        return;
    }

    let mut req = [0u8; 4];
    if !read_exact_deadline(&mut client, &mut req, deadline, shutdown)
        || req[0] != 0x05
        || req[1] != 0x01
    {
        let _ = write_reply_brief(
            &mut client,
            &[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            shutdown,
        );
        return;
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            if !read_exact_deadline(&mut client, &mut ip, deadline, shutdown) {
                return;
            }
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            if !read_exact_deadline(&mut client, &mut dlen, deadline, shutdown) || dlen[0] == 0 {
                return;
            }
            let mut dom = vec![0u8; dlen[0] as usize];
            if !read_exact_deadline(&mut client, &mut dom, deadline, shutdown) {
                return;
            }
            match String::from_utf8(dom) {
                Ok(s) if !s.is_empty() => s,
                _ => return,
            }
        }
        0x04 => {
            let mut ip6 = [0u8; 16];
            if !read_exact_deadline(&mut client, &mut ip6, deadline, shutdown) {
                return;
            }
            std::net::Ipv6Addr::from(ip6).to_string()
        }
        _ => return,
    };

    let mut pbuf = [0u8; 2];
    if !read_exact_deadline(&mut client, &mut pbuf, deadline, shutdown) {
        return;
    }
    let port = u16::from_be_bytes(pbuf);
    if port == 0 {
        let _ = write_reply_brief(
            &mut client,
            &[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            shutdown,
        );
        return;
    }

    match firewall.authorize_tcp_connection(
        peer_v4,
        peer_addr.port(),
        local_v4,
        local_addr.port(),
        &host,
        port,
    ) {
        Some(auth) => {
            if auth.allowed_l7 == AllowedL7::AnyTcp {
                dial_reply_and_pump_any_tcp(
                    client,
                    &auth,
                    &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0],
                    &[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
                    None,
                    firewall,
                    shutdown,
                );
            } else if write_reply_brief(
                &mut client,
                &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0],
                shutdown,
            ) {
                let _ = inspect_and_relay_stream(client, Vec::new(), auth, firewall, shutdown);
            }
        }
        None => {
            let _ = write_reply_brief(
                &mut client,
                &[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
                shutdown,
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn inspect_and_relay_stream(
    mut client: TcpStream,
    leftover: Vec<u8>,
    auth: AuthorizedTarget,
    firewall: &Arc<PerCliNetFirewall>,
    shutdown: &Arc<ShutdownSignal>,
) -> std::io::Result<()> {
    if auth.allowed_l7 == AllowedL7::AnyTcp {
        let init = if leftover.is_empty() {
            None
        } else {
            Some(leftover.as_slice())
        };
        return relay_authorized_stream(client, auth, init, None, firewall, shutdown, false);
    }

    let _ = client.set_nonblocking(true);
    let outcome = {
        let deadline_reader = ShutdownDeadlineReader {
            stream: &mut client,
            shutdown,
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let mut chained = Cursor::new(leftover).chain(deadline_reader);
        inspect_stream_l7(
            &mut chained,
            auth.allowed_l7,
            &auth.target_host,
            auth.target_port,
        )
    };

    match outcome {
        L7InspectResult::AllowedHttp {
            rewritten_initial,
            body_gate,
            ..
        } => relay_authorized_stream(
            client,
            auth,
            Some(&rewritten_initial),
            Some(body_gate),
            firewall,
            shutdown,
            false,
        ),
        L7InspectResult::AllowedHttps { initial_bytes, .. } => relay_authorized_stream(
            client,
            auth,
            Some(&initial_bytes),
            None,
            firewall,
            shutdown,
            false,
        ),
        L7InspectResult::Blocked { reason } => {
            firewall.record_l7_block(&auth, reason);
            let _ = client.shutdown(Shutdown::Both);
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
fn relay_authorized_stream(
    mut client: TcpStream,
    auth: AuthorizedTarget,
    initial_tx: Option<&[u8]>,
    http_body_gate: Option<HttpRequestBodyGate>,
    firewall: &Arc<PerCliNetFirewall>,
    shutdown: &Arc<ShutdownSignal>,
    send_502_on_dial_err: bool,
) -> std::io::Result<()> {
    let upstream = match connect_nonblocking_with_shutdown(
        auth.remote_addr,
        auth.connect_timeout,
        shutdown,
    ) {
        Ok(s) => s,
        Err(e) => {
            if send_502_on_dial_err {
                let _ = write_reply_brief(
                    &mut client,
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
                    shutdown,
                );
            }
            return Err(e);
        }
    };
    firewall.record_connection_allowed(&auth);
    pump_bidirectional(
        client,
        upstream,
        &auth,
        firewall,
        shutdown,
        initial_tx,
        http_body_gate,
    )
}

#[cfg(target_os = "linux")]
struct DirBuf {
    data: Vec<u8>,
    off: usize,
}

#[cfg(target_os = "linux")]
impl DirBuf {
    fn new() -> Self {
        Self {
            data: Vec::new(),
            off: 0,
        }
    }

    #[inline]
    fn pending(&self) -> usize {
        self.data.len() - self.off
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.off >= self.data.len()
    }

    #[inline]
    fn unread(&self) -> &[u8] {
        &self.data[self.off..]
    }

    fn extend(&mut self, bytes: &[u8]) {
        if self.off >= self.data.len() {
            self.data.clear();
            self.off = 0;
        } else if self.off > 8192 {
            self.data.drain(..self.off);
            self.off = 0;
        }
        self.data.extend_from_slice(bytes);
    }

    fn advance(&mut self, n: usize) {
        self.off += n;
        if self.off >= self.data.len() {
            self.data.clear();
            self.off = 0;
        }
    }
}

/// Single-thread non-blocking `poll()` multiplexed bidirectional stream pump.
/// - Zero extra threads per connection.
/// - Handles `initial_tx` non-blockingly via `c2u`.
/// - Enforces optional `HttpRequestBodyGate` so plaintext HTTP/1.x streams immediately close
///   upstream write side upon request termination (blocking delayed pipelining / tunneling).
/// - Handles `O_NONBLOCK` write backpressure, half-close grace, and per-CLI byte quotas.
#[cfg(target_os = "linux")]
fn pump_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    auth: &AuthorizedTarget,
    firewall: &PerCliNetFirewall,
    shutdown: &ShutdownSignal,
    initial_tx: Option<&[u8]>,
    mut http_body_gate: Option<HttpRequestBodyGate>,
) -> std::io::Result<()> {
    client.set_nonblocking(true)?;
    upstream.set_nonblocking(true)?;

    let mut c2u = DirBuf::new();
    let mut u2c = DirBuf::new();
    if let Some(init) = initial_tx
        && !init.is_empty()
    {
        if !firewall.record_bytes(auth, init.len() as u64, true) {
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
            return Ok(());
        }
        c2u.extend(init);
    }

    // Separate L7 single-request body completion (`gate_finished`) from true client TCP EOF (`c_eof`):
    // - When `gate_finished` becomes true, stop forwarding client->upstream bytes, DO NOT send a
    //   premature `upstream.shutdown(Shutdown::Write)` (which breaks strict HTTP/1.1 servers/proxies),
    //   and continue polling client POLLIN so any delayed pipelined second request triggers
    //   `L7_HTTP_PIPELINING_BLOCKED` and aborts the connection immediately!
    let mut gate_finished = http_body_gate
        .as_ref()
        .is_some_and(HttpRequestBodyGate::is_finished);
    let mut c_eof = false;
    let mut u_eof = false;
    let mut c_write_closed = false;
    let mut u_write_closed = false;
    let mut half_closed_since: Option<Instant> = None;
    let mut scratch = [0u8; 16 * 1024];

    loop {
        if shutdown.is_stopped() {
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
            break;
        }

        if c_eof && c2u.is_empty() && !u_write_closed {
            let _ = upstream.shutdown(Shutdown::Write);
            u_write_closed = true;
            half_closed_since.get_or_insert_with(Instant::now);
        }
        if u_eof && u2c.is_empty() && !c_write_closed {
            let _ = client.shutdown(Shutdown::Write);
            c_write_closed = true;
            half_closed_since.get_or_insert_with(Instant::now);
            // Single HTTP/1.x request-response exchange finished cleanly (`Connection: close`).
            if gate_finished && c2u.is_empty() {
                let _ = upstream.shutdown(Shutdown::Both);
                break;
            }
        }
        if c_write_closed && u_write_closed {
            break;
        }

        let poll_timeout = if let Some(since) = half_closed_since {
            let elapsed = since.elapsed();
            if elapsed >= HALF_CLOSE_GRACE {
                let _ = client.shutdown(Shutdown::Both);
                let _ = upstream.shutdown(Shutdown::Both);
                break;
            }
            let rem = (HALF_CLOSE_GRACE - elapsed).as_millis().min(u16::MAX as u128) as u16;
            PollTimeout::from(rem.max(1))
        } else {
            PollTimeout::NONE
        };

        let mut c_events = PollFlags::empty();
        if !c_eof && !u_write_closed && (gate_finished || c2u.pending() < PUMP_BUF_CAP) {
            c_events |= PollFlags::POLLIN;
        }
        if !u2c.is_empty() && !c_write_closed {
            c_events |= PollFlags::POLLOUT;
        }

        let mut u_events = PollFlags::empty();
        if !u_eof && !c_write_closed && u2c.pending() < PUMP_BUF_CAP {
            u_events |= PollFlags::POLLIN;
        }
        if !c2u.is_empty() && !u_write_closed {
            u_events |= PollFlags::POLLOUT;
        }

        if c_events.is_empty() && u_events.is_empty() {
            break;
        }

        let mut pfds = [
            PollFd::new(client.as_fd(), c_events),
            PollFd::new(upstream.as_fd(), u_events),
            PollFd::new(shutdown.efd_fd(), PollFlags::POLLIN),
        ];

        match poll(&mut pfds, poll_timeout) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }

        if pfds[2]
            .revents()
            .is_some_and(|r| r.contains(PollFlags::POLLIN))
            || shutdown.is_stopped()
        {
            let _ = client.shutdown(Shutdown::Both);
            let _ = upstream.shutdown(Shutdown::Both);
            break;
        }

        let c_rev = pfds[0].revents().unwrap_or_else(PollFlags::empty);
        let u_rev = pfds[1].revents().unwrap_or_else(PollFlags::empty);

        // Drain client -> c2u (or detect forbidden delayed pipelining when `gate_finished`)
        let mut did_read_client = false;
        if c_rev.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) && !c_eof {
            while !c_eof && (gate_finished || c2u.pending() < PUMP_BUF_CAP) {
                let cap = if gate_finished {
                    scratch.len()
                } else {
                    (PUMP_BUF_CAP - c2u.pending()).min(scratch.len())
                };
                match client.read(&mut scratch[..cap]) {
                    Ok(0) => {
                        c_eof = true;
                        break;
                    }
                    Ok(n) => {
                        if let Some(ref mut gate) = http_body_gate {
                            match gate.consume(&scratch[..n]) {
                                Ok(finished) => {
                                    if finished {
                                        gate_finished = true;
                                    }
                                }
                                Err(reason) => {
                                    firewall.record_l7_block(auth, reason);
                                    let _ = client.shutdown(Shutdown::Both);
                                    let _ = upstream.shutdown(Shutdown::Both);
                                    return Ok(());
                                }
                            }
                        }
                        if half_closed_since.is_some() {
                            half_closed_since = Some(Instant::now());
                        }
                        if !firewall.record_bytes(auth, n as u64, true) {
                            let _ = client.shutdown(Shutdown::Both);
                            let _ = upstream.shutdown(Shutdown::Both);
                            return Ok(());
                        }
                        c2u.extend(&scratch[..n]);
                        did_read_client = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        c_eof = true;
                        break;
                    }
                }
            }
        }

        // Flush c2u -> upstream only when POLLOUT/error fired or fresh client bytes just arrived.
        if !c2u.is_empty()
            && !u_write_closed
            && (did_read_client
                || u_rev.intersects(PollFlags::POLLOUT | PollFlags::POLLERR | PollFlags::POLLHUP))
        {
            while !c2u.is_empty() {
                match upstream.write(c2u.unread()) {
                    Ok(0) => {
                        let _ = upstream.shutdown(Shutdown::Write);
                        u_write_closed = true;
                        c_eof = true;
                        c2u.data.clear();
                        c2u.off = 0;
                        half_closed_since.get_or_insert_with(Instant::now);
                        break;
                    }
                    Ok(n) => {
                        c2u.advance(n);
                        if half_closed_since.is_some() {
                            half_closed_since = Some(Instant::now());
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = upstream.shutdown(Shutdown::Write);
                        u_write_closed = true;
                        c_eof = true;
                        c2u.data.clear();
                        c2u.off = 0;
                        half_closed_since.get_or_insert_with(Instant::now);
                        break;
                    }
                }
            }
        }

        // Drain upstream -> u2c
        let mut did_read_upstream = false;
        if u_rev.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR) && !u_eof {
            while u2c.pending() < PUMP_BUF_CAP {
                let cap = (PUMP_BUF_CAP - u2c.pending()).min(scratch.len());
                match upstream.read(&mut scratch[..cap]) {
                    Ok(0) => {
                        u_eof = true;
                        break;
                    }
                    Ok(n) => {
                        if half_closed_since.is_some() {
                            half_closed_since = Some(Instant::now());
                        }
                        if !firewall.record_bytes(auth, n as u64, false) {
                            let _ = client.shutdown(Shutdown::Both);
                            let _ = upstream.shutdown(Shutdown::Both);
                            return Ok(());
                        }
                        u2c.extend(&scratch[..n]);
                        did_read_upstream = true;
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        u_eof = true;
                        break;
                    }
                }
            }
        }

        // Flush u2c -> client only when POLLOUT/error fired or fresh upstream bytes just arrived.
        if !u2c.is_empty()
            && !c_write_closed
            && (did_read_upstream
                || c_rev.intersects(PollFlags::POLLOUT | PollFlags::POLLERR | PollFlags::POLLHUP))
        {
            while !u2c.is_empty() {
                match client.write(u2c.unread()) {
                    Ok(0) => {
                        let _ = client.shutdown(Shutdown::Write);
                        c_write_closed = true;
                        u_eof = true;
                        u2c.data.clear();
                        u2c.off = 0;
                        half_closed_since.get_or_insert_with(Instant::now);
                        break;
                    }
                    Ok(n) => {
                        u2c.advance(n);
                        if half_closed_since.is_some() {
                            half_closed_since = Some(Instant::now());
                        }
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        let _ = client.shutdown(Shutdown::Write);
                        c_write_closed = true;
                        u_eof = true;
                        u2c.data.clear();
                        u2c.off = 0;
                        half_closed_since.get_or_insert_with(Instant::now);
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn split_host_port_default(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let (host, port_opt) = parse_host_header_value(raw)?;
    Some((host, port_opt.unwrap_or(default_port)))
}

#[cfg(target_os = "linux")]
fn parse_plain_http_proxy_url(
    raw_url: &str,
    host_header: Option<&str>,
) -> Option<(String, u16, String)> {
    if raw_url
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"http://"))
    {
        let rest = &raw_url[7..];
        let split_pos = rest.find(['/', '?', '#']);
        let (authority, path) = match split_pos {
            Some(idx) => {
                let tail = &rest[idx..];
                let p = if tail.starts_with('/') {
                    tail.to_string()
                } else {
                    format!("/{tail}")
                };
                (&rest[..idx], p)
            }
            None => (rest, "/".to_string()),
        };
        let (host, port) = split_host_port_default(authority, 80)?;
        return Some((host, port, path));
    }
    if raw_url.starts_with('/')
        && let Some(hdr) = host_header
    {
        let (host, port) = split_host_port_default(hdr, 80)?;
        return Some((host, port, raw_url.to_string()));
    }
    None
}
