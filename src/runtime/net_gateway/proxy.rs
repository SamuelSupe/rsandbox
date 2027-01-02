#[cfg(target_os = "linux")]
mod imp {
    use crate::runtime::net_gateway::l7::{
        AllowedL7, HttpRequestBodyGate, L7InspectResult, find_header_end_from,
        has_mixed_header_newline, inspect_stream_l7, parse_host_header_value,
        validate_http_proxy_headers,
    };
    use crate::runtime::net_gateway::{
        AuthorizedTarget, PerCliNetFirewall, ShutdownSignal, WaitOutcome, extract_v4,
    };
    use crate::util::lock_unpoisoned;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::io::{self, Cursor, ErrorKind, Read, Write};
    use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    const MAX_HTTP_PROXY_HEADER_BYTES: usize = 16 * 1024;
    const PUMP_BUF_CAP: usize = 64 * 1024;
    const HALF_CLOSE_GRACE: Duration = Duration::from_secs(10);

    const HTTP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
    const HTTP_403_FW: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 36\r\n\r\nBlocked by rsandbox per-CLI firewall";
    const HTTP_403_HTTPS_ONLY: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 39\r\n\r\nBlocked by rsandbox L7 HTTPS-only rule\n";
    const HTTP_403_L7: &[u8] = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 40\r\n\r\nBlocked by rsandbox L7 HTTP/HTTPS filter";
    const HTTP_200_CONN: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    const HTTP_502: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n";
    const SOCKS5_OK: &[u8] = &[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];

    #[inline]
    fn socks5_err(rep: u8) -> [u8; 10] { [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0] }

    #[inline]
    fn rem_poll_ms(deadline: Instant) -> Option<u16> {
        let now = Instant::now();
        (now < deadline).then(|| (deadline.duration_since(now).as_millis().min(u16::MAX as u128) as u16).max(1))
    }

    struct ShutdownDeadlineReader<'a> {
        stream: &'a mut TcpStream,
        shutdown: &'a ShutdownSignal,
        deadline: Instant,
    }

    impl Read for ShutdownDeadlineReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                // MUST return ConnectionAborted (never Interrupted) so read_exact/read_chunk_retry stop.
                if self.shutdown.is_stopped() {
                    return Err(io::Error::new(ErrorKind::ConnectionAborted, "gateway shutting down"));
                }
                let rem_ms = rem_poll_ms(self.deadline)
                    .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "L7 inspection deadline elapsed"))?;
                match self.shutdown.wait_readable_timeout(self.stream, rem_ms) {
                    WaitOutcome::Ready => {}
                    WaitOutcome::Timeout => return Err(io::Error::new(ErrorKind::TimedOut, "L7 inspection read timed out")),
                    WaitOutcome::Shutdown => return Err(io::Error::new(ErrorKind::ConnectionAborted, "gateway shutting down")),
                }
                match self.stream.read(buf) {
                    Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                    other => return other,
                }
            }
        }
    }

    pub(crate) fn read_exact_deadline(stream: &mut TcpStream, buf: &mut [u8], deadline: Instant, shutdown: &ShutdownSignal) -> bool {
        ShutdownDeadlineReader { stream, shutdown, deadline }.read_exact(buf).is_ok()
    }

    fn connect_nonblocking_with_shutdown(addr: SocketAddr, timeout: Duration, shutdown: &ShutdownSignal) -> io::Result<TcpStream> {
        let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
        let raw_fd = unsafe { libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 { return Err(io::Error::last_os_error()); }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let rc = match addr {
            SocketAddr::V4(v4) => {
                let sin = libc::sockaddr_in {
                    sin_family: libc::AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) },
                    sin_zero: [0; 8],
                };
                unsafe { libc::connect(owned.as_raw_fd(), (&sin as *const libc::sockaddr_in).cast(), std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t) }
            }
            SocketAddr::V6(v6) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe { libc::connect(owned.as_raw_fd(), (&sin6 as *const libc::sockaddr_in6).cast(), std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t) }
            }
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(libc::EINPROGRESS | libc::EINTR)) { return Err(err); }
            let deadline = Instant::now() + timeout;
            loop {
                if shutdown.is_stopped() {
                    return Err(io::Error::new(ErrorKind::Interrupted, "gateway shutting down"));
                }
                let rem_ms = rem_poll_ms(deadline)
                    .ok_or_else(|| io::Error::new(ErrorKind::TimedOut, "upstream connect timed out"))?;
                let mut pfds = [
                    PollFd::new(owned.as_fd(), PollFlags::POLLOUT),
                    PollFd::new(shutdown.efd_fd(), PollFlags::POLLIN),
                ];
                match poll(&mut pfds, PollTimeout::from(rem_ms)) {
                    Ok(0) | Err(nix::errno::Errno::EINTR) => {}
                    Ok(_) => {
                        if shutdown.is_stopped() || pfds[1].revents().is_some_and(|r| r.contains(PollFlags::POLLIN)) {
                            return Err(io::Error::new(ErrorKind::Interrupted, "gateway shutting down"));
                        }
                        if pfds[0].revents().is_some_and(|r| !r.is_empty()) {
                            let (mut so_err, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
                            if unsafe { libc::getsockopt(owned.as_raw_fd(), libc::SOL_SOCKET, libc::SO_ERROR, (&mut so_err as *mut libc::c_int).cast(), &mut len) } != 0 {
                                return Err(io::Error::last_os_error());
                            }
                            if so_err != 0 { return Err(io::Error::from_raw_os_error(so_err)); }
                            break;
                        }
                    }
                    Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
                }
            }
        }
        Ok(TcpStream::from(owned))
    }

    fn spawn_conn_with_slot(
        name: String,
        client: TcpStream,
        firewall: &PerCliNetFirewall,
        handles: &mut Vec<std::thread::JoinHandle<()>>,
        work: impl FnOnce(TcpStream) + Send + 'static,
    ) {
        let Some(slot_guard) = firewall.try_acquire_gateway_slot() else {
            let _ = client.shutdown(Shutdown::Both);
            return;
        };
        if let Ok(h) = std::thread::Builder::new().name(name).spawn(move || { let _slot = slot_guard; work(client); }) {
            handles.push(h);
            if handles.len() >= 64 { handles.retain(|h| !h.is_finished()); }
        }
    }

    pub(crate) fn run_tcp_accept_loop<F>(
        listener: TcpListener,
        firewall: Arc<PerCliNetFirewall>,
        shutdown: Arc<ShutdownSignal>,
        handler: F,
    ) where
        F: Fn(TcpStream, SocketAddr, SocketAddr, Arc<PerCliNetFirewall>, Arc<ShutdownSignal>) + Send + Sync + 'static,
    {
        let _ = listener.set_nonblocking(true);
        let default_local = listener.local_addr().unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        let handler = Arc::new(handler);
        let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
        'outer: while shutdown.wait_readable(&listener) {
            handles.retain(|h| !h.is_finished());
            loop {
                if shutdown.is_stopped() { break 'outer; }
                match listener.accept() {
                    Ok((client, peer_addr)) => {
                        let local_addr = client.local_addr().unwrap_or(default_local);
                        let _ = client.set_nonblocking(true);
                        let (fw, sd, h) = (Arc::clone(&firewall), Arc::clone(&shutdown), Arc::clone(&handler));
                        spawn_conn_with_slot("rsbx-gw-conn".into(), client, &firewall, &mut handles, move |c| h(c, peer_addr, local_addr, fw, sd));
                    }
                    Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => { std::thread::sleep(Duration::from_millis(20)); break; }
                }
            }
        }
        for h in handles { let _ = h.join(); }
    }

    pub fn run_http_proxy_listener(listener: TcpListener, firewall: Arc<PerCliNetFirewall>, shutdown: Arc<ShutdownSignal>) {
        run_tcp_accept_loop(listener, firewall, shutdown, |c, p, l, fw, sd| handle_http_proxy_client(c, p, l, &fw, &sd));
    }

    pub fn run_socks5_proxy_listener(listener: TcpListener, firewall: Arc<PerCliNetFirewall>, shutdown: Arc<ShutdownSignal>) {
        run_tcp_accept_loop(listener, firewall, shutdown, |c, p, l, fw, sd| handle_socks5_client(c, p, l, &fw, &sd));
    }

    pub fn run_multiplexed_transparent_listeners(
        shared_listeners: Arc<Mutex<Vec<(TcpListener, String, u16)>>>,
        wakeup_efd: Arc<OwnedFd>,
        firewall: Arc<PerCliNetFirewall>,
        shutdown: Arc<ShutdownSignal>,
    ) {
        let (mut active, mut pfds) = (Vec::new(), Vec::with_capacity(16));
        let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();
        while !shutdown.is_stopped() {
            {
                let mut pending = lock_unpoisoned(&shared_listeners);
                if !pending.is_empty() { active.append(&mut *pending); }
            }
            handles.retain(|h| !h.is_finished());
            pfds.clear();
            let push_pfd = |pfds: &mut Vec<libc::pollfd>, fd: i32| pfds.push(libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            push_pfd(&mut pfds, shutdown.efd_fd().as_raw_fd());
            push_pfd(&mut pfds, wakeup_efd.as_raw_fd());
            for (l, _, _) in &active { push_pfd(&mut pfds, l.as_raw_fd()); }

            if unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) } < 0 {
                if io::Error::last_os_error().kind() == ErrorKind::Interrupted { continue; }
                break;
            }
            if shutdown.is_stopped() || (pfds[0].revents & libc::POLLIN) != 0 { break; }
            if (pfds[1].revents & libc::POLLIN) != 0 {
                let mut val: u64 = 0;
                unsafe { let _ = libc::read(wakeup_efd.as_raw_fd(), (&mut val as *mut u64).cast(), 8); }
            }
            for (idx, (listener, domain, target_port)) in active.iter().enumerate() {
                if (pfds[idx + 2].revents & (libc::POLLIN | libc::POLLERR)) == 0 { continue; }
                while !shutdown.is_stopped() {
                    match listener.accept() {
                        Ok((client, peer_addr)) => {
                            let local_addr = client.local_addr().unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::LOCALHOST, *target_port)));
                            let (fw, sd, dom, tport) = (Arc::clone(&firewall), Arc::clone(&shutdown), domain.clone(), *target_port);
                            spawn_conn_with_slot(format!("rsbx-tconn-{tport}"), client, &firewall, &mut handles, move |c| {
                                if let Some(auth) = fw.authorize_tcp_connection(extract_v4(peer_addr), peer_addr.port(), extract_v4(local_addr), local_addr.port(), &dom, tport) {
                                    let _ = inspect_and_relay_stream(c, Vec::new(), auth, &fw, &sd);
                                } else {
                                    let _ = c.shutdown(Shutdown::Both);
                                }
                            });
                        }
                        Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => { std::thread::sleep(Duration::from_millis(20)); break; }
                    }
                }
            }
        }
        for h in handles { let _ = h.join(); }
    }

    fn write_reply_brief(client: &mut TcpStream, bytes: &[u8], shutdown: &ShutdownSignal) -> bool {
        shutdown.write_all_deadline(client, bytes, Instant::now() + Duration::from_secs(5))
    }

    fn finish_proxy_tunnel(
        mut client: TcpStream,
        leftover: Vec<u8>,
        auth: AuthorizedTarget,
        ok_reply: &[u8],
        err_reply: &[u8],
        firewall: &Arc<PerCliNetFirewall>,
        shutdown: &Arc<ShutdownSignal>,
    ) {
        if auth.allowed_l7 == AllowedL7::AnyTcp {
            if firewall.reverify_active_caller(&auth).is_err() {
                let _ = client.shutdown(Shutdown::Both);
                return;
            }
            match connect_nonblocking_with_shutdown(auth.remote_addr, auth.connect_timeout, shutdown) {
                Ok(upstream) => {
                    if firewall.reverify_active_caller(&auth).is_err() {
                        shutdown_pair(&client, &upstream);
                        return;
                    }
                    firewall.record_connection_allowed(&auth);
                    if write_reply_brief(&mut client, ok_reply, shutdown) {
                        let init = (!leftover.is_empty()).then_some(leftover.as_slice());
                        let _ = pump_bidirectional(client, upstream, &auth, firewall, shutdown, init, None);
                    }
                }
                Err(_) => { let _ = write_reply_brief(&mut client, err_reply, shutdown); }
            }
        } else if write_reply_brief(&mut client, ok_reply, shutdown) {
            let _ = inspect_and_relay_stream(client, leftover, auth, firewall, shutdown);
        }
    }

    fn read_http_proxy_head(client: &mut TcpStream, shutdown: &ShutdownSignal) -> Option<(String, Vec<u8>)> {
        let _ = client.set_nonblocking(true);
        let mut reader = ShutdownDeadlineReader { stream: client, shutdown, deadline: Instant::now() + Duration::from_secs(10) };
        let (mut buf, mut chunk, mut header_end, mut scan_from) = (Vec::with_capacity(1024), [0u8; 2048], None, 0usize);
        while buf.len() < MAX_HTTP_PROXY_HEADER_BYTES {
            let max_read = (MAX_HTTP_PROXY_HEADER_BYTES - buf.len()).min(chunk.len());
            match reader.read(&mut chunk[..max_read]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = find_header_end_from(&buf, scan_from) { header_end = Some(end); break; }
                    scan_from = buf.len().saturating_sub(3);
                }
            }
        }
        let end = header_end?;
        if has_mixed_header_newline(&buf[..end]) { return None; }
        Some((String::from_utf8(buf[..end].to_vec()).ok()?, buf[end..].to_vec()))
    }

    fn handle_http_proxy_client(
        mut client: TcpStream,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        firewall: &Arc<PerCliNetFirewall>,
        shutdown: &Arc<ShutdownSignal>,
    ) {
        let (peer_v4, local_v4) = (extract_v4(peer_addr), extract_v4(local_addr));
        if !firewall.precheck_tcp_caller(peer_v4, peer_addr.port(), local_v4, local_addr.port()) {
            let _ = write_reply_brief(&mut client, HTTP_403_FW, shutdown);
            return;
        }
        let Some((head_text, leftover)) = read_http_proxy_head(&mut client, shutdown) else { return; };
        let mut lines = head_text.split('\n');
        let Some(raw_req) = lines.next() else { return; };
        let req_line = raw_req.strip_suffix('\r').unwrap_or(raw_req);
        let parts: Vec<&str> = req_line.split(' ').collect();
        if req_line.contains('\r') || req_line.bytes().any(|b| b.is_ascii_control()) || parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            let _ = write_reply_brief(&mut client, HTTP_400, shutdown);
            return;
        }
        let (method, raw_target, version) = (parts[0], parts[1], parts[2]);

        let (mut headers, mut host_hdr) = (Vec::new(), None);
        for raw_line in lines {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.is_empty() { break; }
            let mut strip = line.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("proxy-"));
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("host") { host_hdr = Some(v.trim_matches([' ', '\t']).to_string()); }
                else if k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("keep-alive") { strip = true; }
            }
            if !strip { headers.push(format!("{line}\r\n")); }
        }

        if method.eq_ignore_ascii_case("CONNECT") {
            let Some((host, port)) = split_host_port_default(raw_target, 443) else {
                let _ = write_reply_brief(&mut client, HTTP_400, shutdown);
                return;
            };
            let Some(auth) = firewall.authorize_tcp_connection(peer_v4, peer_addr.port(), local_v4, local_addr.port(), &host, port) else {
                let _ = write_reply_brief(&mut client, HTTP_403_FW, shutdown);
                return;
            };
            finish_proxy_tunnel(client, leftover, auth, HTTP_200_CONN, HTTP_502, firewall, shutdown);
            return;
        }

        let Some((host, port, path_and_query)) = parse_plain_http_proxy_url(raw_target, host_hdr.as_deref()) else {
            let _ = write_reply_brief(&mut client, HTTP_400, shutdown);
            return;
        };
        let Some(auth) = firewall.authorize_tcp_connection(peer_v4, peer_addr.port(), local_v4, local_addr.port(), &host, port) else {
            let _ = write_reply_brief(&mut client, HTTP_403_FW, shutdown);
            return;
        };
        if auth.allowed_l7 == AllowedL7::HttpsOnly {
            firewall.record_l7_block(&auth, "L7_HTTP_NOT_ALLOWED");
            let _ = write_reply_brief(&mut client, HTTP_403_HTTPS_ONLY, shutdown);
            return;
        }
        let (forward_headers, body_gate) = if auth.allowed_l7 != AllowedL7::AnyTcp {
            match validate_http_proxy_headers(method, version, &headers, &host, port, &leftover) {
                Ok((sanitized, gate)) => (sanitized, Some(gate)),
                Err(reason) => {
                    firewall.record_l7_block(&auth, reason);
                    let _ = write_reply_brief(&mut client, HTTP_403_L7, shutdown);
                    return;
                }
            }
        } else {
            (headers, None)
        };
        let mut rebuilt = format!("{method} {path_and_query} {version}\r\n");
        for h in forward_headers { rebuilt.push_str(&h); }
        rebuilt.push_str("Connection: close\r\n\r\n");
        let mut initial_payload = rebuilt.into_bytes();
        initial_payload.extend_from_slice(&leftover);
        let _ = relay_authorized_stream(client, auth, Some(&initial_payload), body_gate, firewall, shutdown, true);
    }

    fn handle_socks5_client(
        mut client: TcpStream,
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        firewall: &Arc<PerCliNetFirewall>,
        shutdown: &Arc<ShutdownSignal>,
    ) {
        let _ = client.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_secs(10);
        let (peer_v4, local_v4) = (extract_v4(peer_addr), extract_v4(local_addr));
        if !firewall.precheck_tcp_caller(peer_v4, peer_addr.port(), local_v4, local_addr.port()) {
            let _ = write_reply_brief(&mut client, &[0x05, 0xFF], shutdown);
            return;
        }
        let mut hdr = [0u8; 2];
        if !read_exact_deadline(&mut client, &mut hdr, deadline, shutdown) || hdr[0] != 0x05 { return; }
        let mut methods = vec![0u8; hdr[1] as usize];
        if !read_exact_deadline(&mut client, &mut methods, deadline, shutdown) { return; }
        if !methods.contains(&0x00) {
            let _ = write_reply_brief(&mut client, &[0x05, 0xFF], shutdown);
            return;
        }
        if !write_reply_brief(&mut client, &[0x05, 0x00], shutdown) { return; }
        let mut req = [0u8; 4];
        if !read_exact_deadline(&mut client, &mut req, deadline, shutdown) || req[0] != 0x05 || req[1] != 0x01 {
            let _ = write_reply_brief(&mut client, &socks5_err(0x07), shutdown);
            return;
        }
        let host = match req[3] {
            0x01 => {
                let mut ip = [0u8; 4];
                if !read_exact_deadline(&mut client, &mut ip, deadline, shutdown) { return; }
                Ipv4Addr::from(ip).to_string()
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                if !read_exact_deadline(&mut client, &mut dlen, deadline, shutdown) || dlen[0] == 0 { return; }
                let mut dom = vec![0u8; dlen[0] as usize];
                if !read_exact_deadline(&mut client, &mut dom, deadline, shutdown) { return; }
                let Ok(raw_dom) = String::from_utf8(dom) else {
                    let _ = write_reply_brief(&mut client, &socks5_err(0x01), shutdown);
                    return;
                };
                match parse_host_header_value(&raw_dom) {
                    Some((valid_host, None)) if !valid_host.is_empty() => valid_host,
                    _ => {
                        let _ = write_reply_brief(&mut client, &socks5_err(0x01), shutdown);
                        return;
                    }
                }
            }
            0x04 => {
                let mut ip6 = [0u8; 16];
                if !read_exact_deadline(&mut client, &mut ip6, deadline, shutdown) { return; }
                Ipv6Addr::from(ip6).to_string()
            }
            _ => return,
        };
        let mut pbuf = [0u8; 2];
        if !read_exact_deadline(&mut client, &mut pbuf, deadline, shutdown) { return; }
        let port = u16::from_be_bytes(pbuf);
        if port == 0 {
            let _ = write_reply_brief(&mut client, &socks5_err(0x01), shutdown);
            return;
        }
        let Some(auth) = firewall.authorize_tcp_connection(peer_v4, peer_addr.port(), local_v4, local_addr.port(), &host, port) else {
            let _ = write_reply_brief(&mut client, &socks5_err(0x02), shutdown);
            return;
        };
        finish_proxy_tunnel(client, Vec::new(), auth, SOCKS5_OK, &socks5_err(0x05), firewall, shutdown);
    }

    fn inspect_and_relay_stream(
        mut client: TcpStream,
        leftover: Vec<u8>,
        auth: AuthorizedTarget,
        firewall: &Arc<PerCliNetFirewall>,
        shutdown: &Arc<ShutdownSignal>,
    ) -> io::Result<()> {
        if auth.allowed_l7 == AllowedL7::AnyTcp {
            let init = (!leftover.is_empty()).then_some(leftover.as_slice());
            return relay_authorized_stream(client, auth, init, None, firewall, shutdown, false);
        }
        let _ = client.set_nonblocking(true);
        let outcome = {
            let reader = ShutdownDeadlineReader { stream: &mut client, shutdown, deadline: Instant::now() + Duration::from_secs(5) };
            let mut chained = Cursor::new(leftover).chain(reader);
            inspect_stream_l7(&mut chained, auth.allowed_l7, &auth.target_host, auth.target_port)
        };
        match outcome {
            L7InspectResult::AllowedHttp { rewritten_initial, body_gate, .. } => {
                relay_authorized_stream(client, auth, Some(&rewritten_initial), Some(body_gate), firewall, shutdown, false)
            }
            L7InspectResult::AllowedHttps { initial_bytes, .. } => {
                relay_authorized_stream(client, auth, Some(&initial_bytes), None, firewall, shutdown, false)
            }
            L7InspectResult::Blocked { reason } => {
                firewall.record_l7_block(&auth, reason);
                let _ = client.shutdown(Shutdown::Both);
                Ok(())
            }
        }
    }

    fn relay_authorized_stream(
        mut client: TcpStream,
        auth: AuthorizedTarget,
        initial_tx: Option<&[u8]>,
        http_body_gate: Option<HttpRequestBodyGate>,
        firewall: &Arc<PerCliNetFirewall>,
        shutdown: &Arc<ShutdownSignal>,
        send_502_on_dial_err: bool,
    ) -> io::Result<()> {
        // Re-verify caller ownership right before dialing upstream (covering plain HTTP proxy,
        // `AnyTcp`, and post-L7 inspection) and again right after upstream connect completes
        // before flushing `initial_tx`, closing any `SCM_RIGHTS` FD swap window during connect.
        if firewall.reverify_active_caller(&auth).is_err() {
            let _ = client.shutdown(Shutdown::Both);
            return Ok(());
        }
        let upstream = match connect_nonblocking_with_shutdown(auth.remote_addr, auth.connect_timeout, shutdown) {
            Ok(s) => s,
            Err(e) => {
                if send_502_on_dial_err { let _ = write_reply_brief(&mut client, HTTP_502, shutdown); }
                return Err(e);
            }
        };
        if firewall.reverify_active_caller(&auth).is_err() {
            shutdown_pair(&client, &upstream);
            return Ok(());
        }
        firewall.record_connection_allowed(&auth);
        pump_bidirectional(client, upstream, &auth, firewall, shutdown, initial_tx, http_body_gate)
    }

    struct DirBuf { data: Vec<u8>, off: usize }
    impl DirBuf {
        fn new() -> Self { Self { data: Vec::new(), off: 0 } }
        #[inline] fn pending(&self) -> usize { self.data.len() - self.off }
        #[inline] fn is_empty(&self) -> bool { self.off >= self.data.len() }
        #[inline] fn unread(&self) -> &[u8] { &self.data[self.off..] }
        fn clear(&mut self) { self.data.clear(); self.off = 0; }
        fn extend(&mut self, bytes: &[u8]) {
            if self.off >= self.data.len() { self.clear(); }
            else if self.off > 8192 { self.data.drain(..self.off); self.off = 0; }
            self.data.extend_from_slice(bytes);
        }
        fn advance(&mut self, n: usize) {
            self.off += n;
            if self.off >= self.data.len() { self.clear(); }
        }
    }

    struct DirState { stream: TcpStream, rx_buf: DirBuf, eof: bool, write_closed: bool }
    impl DirState {
        fn new(stream: TcpStream) -> Self { Self { stream, rx_buf: DirBuf::new(), eof: false, write_closed: false } }
    }

    #[allow(clippy::too_many_arguments)]
    fn drain_into_buf(
        src: &mut DirState,
        scratch: &mut [u8],
        auth: &AuthorizedTarget,
        firewall: &PerCliNetFirewall,
        is_tx: bool,
        mut gate: Option<(&mut Option<HttpRequestBodyGate>, &mut bool)>,
        half_closed_since: &mut Option<Instant>,
    ) -> Option<bool> {
        let mut did_read = false;
        while !src.eof && (gate.as_ref().is_some_and(|(_, f)| **f) || src.rx_buf.pending() < PUMP_BUF_CAP) {
            let cap = if gate.as_ref().is_some_and(|(_, f)| **f) { scratch.len() } else { (PUMP_BUF_CAP - src.rx_buf.pending()).min(scratch.len()) };
            match src.stream.read(&mut scratch[..cap]) {
                Ok(0) => { src.eof = true; break; }
                Ok(n) => {
                    if let Some((Some(g), finished)) = gate.as_mut() {
                        match g.consume(&scratch[..n]) {
                            Ok(true) => **finished = true,
                            Ok(false) => {}
                            Err(reason) => { firewall.record_l7_block(auth, reason); return None; }
                        }
                    }
                    if half_closed_since.is_some() { *half_closed_since = Some(Instant::now()); }
                    if !firewall.record_bytes(auth, n as u64, is_tx) { return None; }
                    src.rx_buf.extend(&scratch[..n]);
                    did_read = true;
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => { src.eof = true; break; }
            }
        }
        Some(did_read)
    }

    fn flush_buf_to_stream(src: &mut DirState, dst: &mut DirState, half_closed_since: &mut Option<Instant>) {
        while !src.rx_buf.is_empty() {
            match dst.stream.write(src.rx_buf.unread()) {
                Ok(n) if n > 0 => {
                    src.rx_buf.advance(n);
                    if half_closed_since.is_some() { *half_closed_since = Some(Instant::now()); }
                }
                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => {}
                Ok(_) | Err(_) => {
                    let _ = dst.stream.shutdown(Shutdown::Write);
                    dst.write_closed = true;
                    src.eof = true;
                    src.rx_buf.clear();
                    half_closed_since.get_or_insert_with(Instant::now);
                    break;
                }
            }
        }
    }

    fn shutdown_pair(a: &TcpStream, b: &TcpStream) {
        let _ = a.shutdown(Shutdown::Both);
        let _ = b.shutdown(Shutdown::Both);
    }

    /// Single-thread non-blocking `poll()` multiplexed bidirectional stream pump (`[0]=client`, `[1]=upstream`).
    fn pump_bidirectional(
        client: TcpStream,
        upstream: TcpStream,
        auth: &AuthorizedTarget,
        firewall: &PerCliNetFirewall,
        shutdown: &ShutdownSignal,
        initial_tx: Option<&[u8]>,
        mut http_body_gate: Option<HttpRequestBodyGate>,
    ) -> io::Result<()> {
        client.set_nonblocking(true)?;
        upstream.set_nonblocking(true)?;
        let mut dirs = [DirState::new(client), DirState::new(upstream)];
        if let Some(init) = initial_tx.filter(|b| !b.is_empty()) {
            if !firewall.record_bytes(auth, init.len() as u64, true) {
                shutdown_pair(&dirs[0].stream, &dirs[1].stream);
                return Ok(());
            }
            dirs[0].rx_buf.extend(init);
        }

        // Separate `gate_finished` from `dirs[0].eof`: stop forwarding client bytes without prematurely
        // half-closing upstream while continuing to poll client POLLIN to detect delayed pipelining.
        let mut gate_finished = http_body_gate.as_ref().is_some_and(HttpRequestBodyGate::is_finished);
        let (mut half_closed_since, mut scratch) = (None::<Instant>, [0u8; 16 * 1024]);
        let (read_flags, write_flags) = (PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR, PollFlags::POLLOUT | PollFlags::POLLERR | PollFlags::POLLHUP);
        // Continuously re-verify client socket ownership to block post-auth `SCM_RIGHTS` FD
        // reclamation by unbound sandbox processes while keeping short connections low-overhead.
        const REVERIFY_INTERVAL: Duration = Duration::from_millis(15);
        let mut client_reads_verified: u32 = 0;
        let mut first_rx_verified = false;
        let mut last_reverify = Instant::now();

        loop {
            if shutdown.is_stopped() { shutdown_pair(&dirs[0].stream, &dirs[1].stream); break; }
            let mut close_done = false;
            for i in 0..2 {
                let peer = 1 - i;
                if dirs[i].eof && dirs[i].rx_buf.is_empty() && !dirs[peer].write_closed {
                    let _ = dirs[peer].stream.shutdown(Shutdown::Write);
                    dirs[peer].write_closed = true;
                    half_closed_since.get_or_insert_with(Instant::now);
                    if i == 1 && gate_finished && dirs[0].rx_buf.is_empty() {
                        let _ = dirs[1].stream.shutdown(Shutdown::Both);
                        close_done = true;
                        break;
                    }
                }
            }
            if close_done || (dirs[0].write_closed && dirs[1].write_closed) { break; }

            let poll_timeout = match half_closed_since {
                Some(since) => {
                    let elapsed = since.elapsed();
                    if elapsed >= HALF_CLOSE_GRACE { shutdown_pair(&dirs[0].stream, &dirs[1].stream); break; }
                    PollTimeout::from(((HALF_CLOSE_GRACE - elapsed).as_millis().min(u16::MAX as u128) as u16).max(1))
                }
                None => PollTimeout::NONE,
            };

            let mut evs = [PollFlags::empty(); 2];
            for i in 0..2 {
                let peer = 1 - i;
                if !dirs[i].eof && !dirs[peer].write_closed && ((i == 0 && gate_finished) || dirs[i].rx_buf.pending() < PUMP_BUF_CAP) {
                    evs[i] |= PollFlags::POLLIN;
                }
                if !dirs[peer].rx_buf.is_empty() && !dirs[i].write_closed { evs[i] |= PollFlags::POLLOUT; }
            }
            if evs[0].is_empty() && evs[1].is_empty() { break; }

            // Never pass a socket with `events == empty()` to `poll(2)`: POSIX/Linux still
            // reports `POLLHUP`/`POLLERR` unconditionally, causing 100% CPU busy-spins on
            // backpressured or RST half-closed connections.
            let mut pfds = Vec::with_capacity(3);
            let mut dir_slot = [None::<usize>; 2];
            for i in 0..2 {
                if !evs[i].is_empty() {
                    dir_slot[i] = Some(pfds.len());
                    pfds.push(PollFd::new(dirs[i].stream.as_fd(), evs[i]));
                }
            }
            let shutdown_slot = pfds.len();
            pfds.push(PollFd::new(shutdown.efd_fd(), PollFlags::POLLIN));
            match poll(&mut pfds, poll_timeout) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                Ok(_) => {}
                Err(_) => break,
            }
            if shutdown.is_stopped() || pfds[shutdown_slot].revents().is_some_and(|r| r.contains(PollFlags::POLLIN)) {
                shutdown_pair(&dirs[0].stream, &dirs[1].stream);
                break;
            }
            let revs = [
                dir_slot[0].and_then(|idx| pfds[idx].revents()).unwrap_or_else(PollFlags::empty),
                dir_slot[1].and_then(|idx| pfds[idx].revents()).unwrap_or_else(PollFlags::empty),
            ];
            for i in 0..2 {
                let peer = 1 - i;
                let (src, dst) = { let [d0, d1] = &mut dirs; if i == 0 { (d0, d1) } else { (d1, d0) } };
                let did_read = if revs[i].intersects(read_flags) && !src.eof {
                    if i == 0 && (client_reads_verified < 4 || last_reverify.elapsed() >= REVERIFY_INTERVAL) {
                        if firewall.reverify_active_caller(auth).is_err() {
                            shutdown_pair(&src.stream, &dst.stream);
                            return Ok(());
                        }
                        client_reads_verified = client_reads_verified.saturating_add(1);
                        last_reverify = Instant::now();
                    }
                    let gate = (i == 0).then_some((&mut http_body_gate, &mut gate_finished));
                    let Some(r) = drain_into_buf(src, &mut scratch, auth, firewall, i == 0, gate, &mut half_closed_since) else {
                        shutdown_pair(&src.stream, &dst.stream);
                        return Ok(());
                    };
                    r
                } else { false };
                if !src.rx_buf.is_empty() && !dst.write_closed && (did_read || revs[peer].intersects(write_flags)) {
                    // Always re-verify caller ownership before forwarding upstream response bytes,
                    // even when `dst.eof` is set (`shutdown(SHUT_WR)` half-close), so an unbound
                    // process cannot reclaim a half-closed FD via `SCM_RIGHTS` and read the response.
                    if i == 1 && (!first_rx_verified || last_reverify.elapsed() >= REVERIFY_INTERVAL) {
                        if firewall.reverify_active_caller(auth).is_err() {
                            shutdown_pair(&src.stream, &dst.stream);
                            return Ok(());
                        }
                        first_rx_verified = true;
                        last_reverify = Instant::now();
                    }
                    flush_buf_to_stream(src, dst, &mut half_closed_since);
                }
            }
        }
        Ok(())
    }

    fn split_host_port_default(raw: &str, default_port: u16) -> Option<(String, u16)> {
        let (host, port) = parse_host_header_value(raw)?;
        Some((host, port.unwrap_or(default_port)))
    }

    fn parse_plain_http_proxy_url(raw_url: &str, host_header: Option<&str>) -> Option<(String, u16, String)> {
        if raw_url.as_bytes().get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"http://")) {
            let rest = &raw_url[7..];
            let (authority, path) = match rest.find(['/', '?', '#']) {
                Some(idx) => {
                    let tail = &rest[idx..];
                    (&rest[..idx], if tail.starts_with('/') { tail.to_string() } else { format!("/{tail}") })
                }
                None => (rest, "/".to_string()),
            };
            let (host, port) = split_host_port_default(authority, 80)?;
            return Some((host, port, path));
        }
        if raw_url.starts_with('/') && let Some(hdr) = host_header {
            let (host, port) = split_host_port_default(hdr, 80)?;
            return Some((host, port, raw_url.to_string()));
        }
        None
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::runtime::net_gateway::CliUsageCounters;
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[test]
        fn rt03_finish_proxy_tunnel_anytcp_reverify_blocks_before_connect_and_leftover() {
            let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let upstream_addr = upstream_listener.local_addr().unwrap();
            upstream_listener.set_nonblocking(true).unwrap();
            let accepted = Arc::new(AtomicBool::new(false));
            let acc_bg = Arc::clone(&accepted);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let up_thread = std::thread::spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    if upstream_listener.accept().is_ok() {
                        acc_bg.store(true, Ordering::Release);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            });

            let client_listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client_addr = client_listener.local_addr().unwrap();
            let mut client_peer = TcpStream::connect(client_addr).unwrap();
            client_peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let (server_side_client, _) = client_listener.accept().unwrap();

            let shutdown = Arc::new(ShutdownSignal::new().unwrap());
            let (_, helper_fd) = nix::sys::socket::socketpair(
                nix::sys::socket::AddressFamily::Unix,
                nix::sys::socket::SockType::SeqPacket,
                None,
                nix::sys::socket::SockFlag::SOCK_CLOEXEC,
            )
            .unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let fw = Arc::new(
                PerCliNetFirewall::new(std::process::id() as i32, tmp.path().to_path_buf(), BTreeMap::new(), helper_fd, Arc::clone(&shutdown))
                    .unwrap(),
            );
            // Construct an `AuthorizedTarget` with `AnyTcp` whose `sock_inode` is not owned by the bound CLI
            // (simulating post-auth FD swap / caller disappearance right before upstream connect).
            let auth = AuthorizedTarget::new_for_test(
                "/usr/bin/sealed-cli",
                999_999_999,
                "127.0.0.1",
                upstream_addr.port(),
                upstream_addr,
                AllowedL7::AnyTcp,
                Arc::new(CliUsageCounters::new_for_test()),
            );

            finish_proxy_tunnel(
                server_side_client,
                b"SMUGGLED_LEFTOVER".to_vec(),
                auth,
                HTTP_200_CONN,
                HTTP_502,
                &fw,
                &shutdown,
            );

            let mut reply = Vec::new();
            let _ = client_peer.read_to_end(&mut reply);
            assert!(reply.is_empty(), "must abort without sending 200 OK; got {:?}", String::from_utf8_lossy(&reply));
            stop.store(true, Ordering::Relaxed);
            let _ = up_thread.join();
            assert!(!accepted.load(Ordering::Acquire), "must not dial upstream when pre-connect reverify fails");
            let summary = fw.build_summary();
            assert_eq!(summary.allowed_connections, 0);
            assert!(summary.blocked_requests >= 1);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::{read_exact_deadline, run_tcp_accept_loop};
#[cfg(target_os = "linux")]
pub use imp::{run_http_proxy_listener, run_multiplexed_transparent_listeners, run_socks5_proxy_listener};
