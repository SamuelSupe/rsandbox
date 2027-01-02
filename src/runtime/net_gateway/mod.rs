pub mod caller_id;
pub mod dns;
pub mod l7;
pub mod proxy;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetAuditEvent {
    pub caller_cli: String,
    pub target: String,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Persisted per-sandbox NetGateway audit event stored in host-protected `net_events.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxNetEventRecord {
    pub timestamp: String,
    pub policy: String,
    pub caller_cli: String,
    pub target: String,
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetExecSummary {
    pub policy: String,
    pub allowed_connections: usize,
    pub blocked_requests: usize,
    pub events: Vec<NetAuditEvent>,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub quota_exceeded: bool,
}

impl NetExecSummary {
    pub fn empty(policy: &str) -> Self {
        Self {
            policy: policy.to_string(),
            allowed_connections: 0,
            blocked_requests: 0,
            events: Vec::new(),
            bytes_tx: 0,
            bytes_rx: 0,
            quota_exceeded: false,
        }
    }
}

/// Maps index `0..64516` bijectively onto `127.88.<0..253>.<1..254>` with zero collisions.
pub fn allocate_synthetic_loopback_ip(idx: u32) -> Option<std::net::Ipv4Addr> {
    (idx < 254 * 254).then(|| std::net::Ipv4Addr::new(127, 88, (idx / 254) as u8, ((idx % 254) + 1) as u8))
}

/// Normalizes a hostname by stripping at most ONE trailing dot (I-10), rejecting empty,
/// multi-trailing-dot (`example.com..`), or empty-label (`a..b`) hostnames.
pub fn normalize_gateway_hostname(raw: &str) -> Option<String> {
    let norm = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if norm.is_empty() || norm.ends_with('.') || norm.contains("..") {
        return None;
    }
    Some(norm)
}

#[cfg(target_os = "linux")]
mod imp {
    use super::caller_id::{CallerCheckResult, CallerVerifier, SocketProto};
    use super::l7::AllowedL7;
    use super::{
        NetAuditEvent, NetExecSummary, allocate_synthetic_loopback_ip, dns,
        normalize_gateway_hostname, proxy,
    };
    use crate::config::{CliNetBinding, NetRule, NetTargetMatcher, is_private_or_special_ip};
    use crate::error::{Result, SandboxError};
    use crate::util::lock_unpoisoned;
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    use std::collections::{BTreeMap, HashMap};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    const MAX_SYNTHETIC_DOMAINS: usize = 256;
    const MAX_DYNAMIC_LISTENERS: usize = 128;
    const MAX_GATEWAY_CONNS: usize = 128;
    const MAX_DNS_LOOKUP_THREADS: usize = 32;

    fn make_eventfd(ctx: &str) -> Result<OwnedFd> {
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 { return Err(SandboxError::isolation(format!("{ctx}: {}", std::io::Error::last_os_error()))); }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    pub(crate) fn extract_v4(addr: SocketAddr) -> Ipv4Addr {
        match addr.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::LOCALHOST),
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WaitOutcome { Ready, Timeout, Shutdown }

    /// Kernel `eventfd`-backed broadcast shutdown primitive for immediate worker wakeup.
    pub struct ShutdownSignal { stopped: AtomicBool, efd: OwnedFd }

    impl ShutdownSignal {
        pub fn new() -> Result<Self> {
            Ok(Self { stopped: AtomicBool::new(false), efd: make_eventfd("eventfd() failed")? })
        }
        #[inline] pub fn is_stopped(&self) -> bool { self.stopped.load(Ordering::Relaxed) }
        #[inline] pub fn efd_fd(&self) -> BorrowedFd<'_> { self.efd.as_fd() }

        pub fn trigger(&self) {
            self.stopped.store(true, Ordering::Release);
            let _ = nix::unistd::write(self.efd.as_fd(), &1u64.to_ne_bytes());
        }

        pub fn wait_readable<F: AsFd>(&self, io_fd: &F) -> bool {
            matches!(self.wait_readable_inner(io_fd, PollTimeout::NONE), WaitOutcome::Ready)
        }
        pub fn wait_readable_timeout<F: AsFd>(&self, io_fd: &F, timeout_ms: u16) -> WaitOutcome {
            self.wait_readable_inner(io_fd, PollTimeout::from(timeout_ms))
        }

        pub fn write_all_deadline(&self, stream: &mut std::net::TcpStream, buf: &[u8], deadline: Instant) -> bool {
            use std::io::Write as _;
            let _ = stream.set_nonblocking(true);
            let mut off = 0usize;
            while off < buf.len() {
                if self.is_stopped() { return false; }
                match stream.write(&buf[off..]) {
                    Ok(0) => return false,
                    Ok(n) => off += n,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        let now = Instant::now();
                        if now >= deadline { return false; }
                        let rem_ms = (deadline.duration_since(now).as_millis().min(u16::MAX as u128) as u16).max(1);
                        let mut pfds = [
                            PollFd::new(stream.as_fd(), PollFlags::POLLOUT),
                            PollFd::new(self.efd.as_fd(), PollFlags::POLLIN),
                        ];
                        match poll(&mut pfds, PollTimeout::from(rem_ms)) {
                            Ok(0) | Err(nix::errno::Errno::EINTR) => continue,
                            Ok(_) if self.is_stopped()
                                || pfds[1].revents().is_some_and(|r| r.contains(PollFlags::POLLIN))
                                || pfds[0].revents().is_some_and(|r| r.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL)) => return false,
                            Ok(_) => {}
                            Err(_) => return false,
                        }
                    }
                    Err(_) => return false,
                }
            }
            true
        }

        fn wait_readable_inner<F: AsFd>(&self, io_fd: &F, timeout: PollTimeout) -> WaitOutcome {
            if self.is_stopped() { return WaitOutcome::Shutdown; }
            let mut pfds = [
                PollFd::new(io_fd.as_fd(), PollFlags::POLLIN),
                PollFd::new(self.efd.as_fd(), PollFlags::POLLIN),
            ];
            loop {
                match poll(&mut pfds, timeout) {
                    Ok(0) => return WaitOutcome::Timeout,
                    Ok(_) => {
                        if self.is_stopped() || pfds[1].revents().is_some_and(|r| r.contains(PollFlags::POLLIN)) {
                            return WaitOutcome::Shutdown;
                        }
                        if let Some(rev) = pfds[0].revents() {
                            if rev.contains(PollFlags::POLLNVAL) { return WaitOutcome::Shutdown; }
                            // Return Ready on POLLIN/POLLERR/POLLHUP so caller's `read()` observes EOF/RST.
                            if rev.intersects(PollFlags::POLLIN | PollFlags::POLLERR | PollFlags::POLLHUP) {
                                return WaitOutcome::Ready;
                            }
                        }
                    }
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(_) => return WaitOutcome::Shutdown,
                }
            }
        }
    }

    fn try_acquire_atomic_slot(counter: &AtomicUsize, max: usize) -> bool {
        let mut cur = counter.load(Ordering::Relaxed);
        while cur < max {
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    /// Lock-free per-CLI active connection & byte quota counters.
    pub struct CliUsageCounters { active_conns: AtomicUsize, bytes_total: AtomicU64 }

    impl CliUsageCounters {
        fn new() -> Self { Self { active_conns: AtomicUsize::new(0), bytes_total: AtomicU64::new(0) } }
        #[cfg(test)]
        pub(crate) fn new_for_test() -> Self { Self::new() }
        fn try_acquire_conn(&self, max_conns: usize) -> bool { try_acquire_atomic_slot(&self.active_conns, max_conns) }
        fn release_conn(&self) { self.active_conns.fetch_sub(1, Ordering::AcqRel); }
        fn try_add_bytes(&self, bytes: u64, max_bytes: u64) -> bool {
            let mut cur = self.bytes_total.load(Ordering::Relaxed);
            loop {
                let next = cur.saturating_add(bytes);
                if next > max_bytes { return false; }
                match self.bytes_total.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                    Ok(_) => return true,
                    Err(actual) => cur = actual,
                }
            }
        }
    }

    /// RAII handle for an authorized outbound TCP flow; releases the CLI's connection slot on drop.
    pub struct AuthorizedTarget {
        pub cli_path: String,
        pub sock_inode: u64,
        pub target_host: String,
        pub target_port: u16,
        pub target_desc: String,
        pub remote_addr: SocketAddr,
        pub connect_timeout: Duration,
        pub max_bytes: u64,
        pub allowed_l7: AllowedL7,
        counters: Arc<CliUsageCounters>,
        quota_block_recorded: AtomicBool,
    }
    impl AuthorizedTarget {
        #[cfg(test)]
        pub(crate) fn new_for_test(
            cli_path: &str,
            sock_inode: u64,
            target_host: &str,
            target_port: u16,
            remote_addr: SocketAddr,
            allowed_l7: AllowedL7,
            counters: Arc<CliUsageCounters>,
        ) -> Self {
            counters.active_conns.fetch_add(1, Ordering::AcqRel);
            Self {
                cli_path: cli_path.to_string(),
                sock_inode,
                target_host: target_host.to_string(),
                target_port,
                target_desc: format!("{target_host}:{target_port}"),
                remote_addr,
                connect_timeout: Duration::from_secs(1),
                max_bytes: 1024 * 1024,
                allowed_l7,
                counters,
                quota_block_recorded: AtomicBool::new(false),
            }
        }
    }
    impl Drop for AuthorizedTarget { fn drop(&mut self) { self.counters.release_conn(); } }

    /// RAII concurrency guard capping concurrent gateway handler / DNS threads.
    pub struct GatewayConnGuard { counter: Arc<AtomicUsize> }
    impl Drop for GatewayConnGuard { fn drop(&mut self) { self.counter.fetch_sub(1, Ordering::AcqRel); } }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ListenerBindState { Binding, Bound }

    type GatewayTask = (&'static str, Box<dyn FnOnce(Arc<PerCliNetFirewall>, Arc<ShutdownSignal>) + Send>);

    struct SyntheticRouteState {
        next_idx: u32,
        domain_to_ip: HashMap<String, Ipv4Addr>,
        listener_states: HashMap<(Ipv4Addr, u16), ListenerBindState>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct DomainBindPlan {
        ip: Ipv4Addr,
        is_new: bool,
        to_bind: Vec<u16>,
        wait_for: Vec<u16>,
    }

    impl SyntheticRouteState {
        /// Atomically plans synthetic IP allocation and new listener binds without mutating
        /// state if adding all missing ports for `domain` would exceed `max_listeners` or `max_domains`.
        fn plan_domain_binds(
            &mut self,
            domain: &str,
            allowed_ports: &[u16],
            max_domains: usize,
            max_listeners: usize,
        ) -> std::result::Result<DomainBindPlan, &'static str> {
            let (ip, is_new) = match self.domain_to_ip.get(domain).copied() {
                Some(existing) => (existing, false),
                None => {
                    if self.domain_to_ip.len() >= max_domains {
                        return Err("DNS_SYNTHETIC_DOMAIN_LIMIT_EXCEEDED");
                    }
                    let alloc = allocate_synthetic_loopback_ip(self.next_idx)
                        .ok_or("DNS_SYNTHETIC_DOMAIN_LIMIT_EXCEEDED")?;
                    (alloc, true)
                }
            };
            let needed_new_binds = allowed_ports
                .iter()
                .filter(|&&p| !self.listener_states.contains_key(&(ip, p)))
                .count();
            if self.listener_states.len().saturating_add(needed_new_binds) > max_listeners {
                return Err("DYNAMIC_BIND_FAILED");
            }
            if is_new {
                self.next_idx += 1;
                self.domain_to_ip.insert(domain.to_string(), ip);
            }
            let (mut to_bind, mut wait_for) = (Vec::new(), Vec::new());
            for &p in allowed_ports {
                match self.listener_states.get(&(ip, p)) {
                    None => {
                        self.listener_states.insert((ip, p), ListenerBindState::Binding);
                        to_bind.push(p);
                    }
                    Some(ListenerBindState::Binding) => wait_for.push(p),
                    Some(ListenerBindState::Bound) => {}
                }
            }
            Ok(DomainBindPlan { ip, is_new, to_bind, wait_for })
        }
    }

    pub struct PerCliNetFirewall {
        verifier: CallerVerifier,
        host_overrides: HashMap<String, IpAddr>,
        stage1_helper_sock: Mutex<Option<OwnedFd>>,
        routes: Mutex<SyntheticRouteState>,
        route_cv: Condvar,
        dynamic_listeners: Arc<Mutex<Vec<(TcpListener, String, u16)>>>,
        dynamic_wakeup: Arc<OwnedFd>,
        usage: HashMap<String, Arc<CliUsageCounters>>,
        active_gateway_conns: Arc<AtomicUsize>,
        active_dns_lookups: Arc<AtomicUsize>,
        events: Mutex<Vec<NetAuditEvent>>,
        allowed_conns: AtomicU64,
        blocked_reqs: AtomicU64,
        bytes_tx: AtomicU64,
        bytes_rx: AtomicU64,
        quota_exceeded: AtomicBool,
        shutdown: Arc<ShutdownSignal>,
    }

    impl PerCliNetFirewall {
        pub fn new(
            stage2_host_pid: i32,
            sealed_bins_dir: PathBuf,
            bindings: BTreeMap<String, CliNetBinding>,
            stage1_helper_sock: OwnedFd,
            shutdown: Arc<ShutdownSignal>,
        ) -> Result<Self> {
            let usage = bindings.keys().map(|k| (k.clone(), Arc::new(CliUsageCounters::new()))).collect();
            let dynamic_wakeup = Arc::new(make_eventfd("dynamic listener wakeup eventfd() failed")?);
            Ok(Self {
                verifier: CallerVerifier::new(stage2_host_pid, &sealed_bins_dir, bindings),
                host_overrides: load_host_etc_hosts(),
                stage1_helper_sock: Mutex::new(Some(stage1_helper_sock)),
                routes: Mutex::new(SyntheticRouteState { next_idx: 0, domain_to_ip: HashMap::new(), listener_states: HashMap::new() }),
                route_cv: Condvar::new(),
                dynamic_listeners: Arc::new(Mutex::new(Vec::new())),
                dynamic_wakeup,
                usage,
                active_gateway_conns: Arc::new(AtomicUsize::new(0)),
                active_dns_lookups: Arc::new(AtomicUsize::new(0)),
                events: Mutex::new(Vec::new()),
                allowed_conns: AtomicU64::new(0),
                blocked_reqs: AtomicU64::new(0),
                bytes_tx: AtomicU64::new(0),
                bytes_rx: AtomicU64::new(0),
                quota_exceeded: AtomicBool::new(false),
                shutdown,
            })
        }

        fn verify_or_record_block(
            &self,
            proto: SocketProto,
            peer_ip: Ipv4Addr,
            peer_port: u16,
            local_ip: Ipv4Addr,
            local_port: u16,
            target_desc: &str,
        ) -> Option<(String, Arc<CliNetBinding>, u64)> {
            match self.verifier.verify_caller(proto, peer_ip, peer_port, local_ip, local_port) {
                CallerCheckResult::Authorized { cli_path, binding, sock_inode } => Some((cli_path, binding, sock_inode)),
                CallerCheckResult::Unbound { caller_label } => { self.record_block(&caller_label, target_desc, "CLI_HAS_NO_NET_BINDING"); None }
                CallerCheckResult::Tampered { caller_label, reason } => { self.record_block(&caller_label, target_desc, reason); None }
                CallerCheckResult::UnresolvedSocket => { self.record_block("unknown", target_desc, "CALLER_SOCKET_UNRESOLVED"); None }
            }
        }

        /// Re-verifies that `auth.sock_inode` is still exclusively held by untampered `auth.cli_path`
        /// processes, blocking post-authorization `SCM_RIGHTS` FD reclamation by unbound processes.
        pub fn reverify_active_caller(&self, auth: &AuthorizedTarget) -> std::result::Result<(), &'static str> {
            match self.verifier.verify_socket_inode(auth.sock_inode, Some(&auth.cli_path)) {
                CallerCheckResult::Authorized { .. } => Ok(()),
                CallerCheckResult::Tampered { caller_label, reason } => {
                    self.record_block(&caller_label, &auth.target_desc, reason);
                    Err(reason)
                }
                CallerCheckResult::Unbound { caller_label } => {
                    self.record_block(&caller_label, &auth.target_desc, "CLI_HAS_NO_NET_BINDING");
                    Err("CLI_HAS_NO_NET_BINDING")
                }
                CallerCheckResult::UnresolvedSocket => {
                    self.record_block(&auth.cli_path, &auth.target_desc, "CALLER_SOCKET_OWNER_LOST");
                    Err("CALLER_SOCKET_OWNER_LOST")
                }
            }
        }

        pub fn precheck_tcp_caller(&self, peer_ip: Ipv4Addr, peer_port: u16, local_ip: Ipv4Addr, local_port: u16) -> bool {
            self.verify_or_record_block(SocketProto::Tcp, peer_ip, peer_port, local_ip, local_port, "proxy:accept").is_some()
        }

        pub fn try_acquire_gateway_slot(&self) -> Option<GatewayConnGuard> {
            try_acquire_atomic_slot(&self.active_gateway_conns, MAX_GATEWAY_CONNS)
                .then(|| GatewayConnGuard { counter: Arc::clone(&self.active_gateway_conns) })
        }

        pub fn start_gateway_workers(
            self: &Arc<Self>,
            dns_udp: UdpSocket,
            dns_tcp: TcpListener,
            http_proxy: TcpListener,
            socks_proxy: TcpListener,
        ) -> Result<Vec<std::thread::JoinHandle<()>>> {
            let (listeners, wake) = (Arc::clone(&self.dynamic_listeners), Arc::clone(&self.dynamic_wakeup));
            let tasks: [GatewayTask; 5] = [
                ("rsbx-tcp-mux", Box::new(move |fw, sd| proxy::run_multiplexed_transparent_listeners(listeners, wake, fw, sd))),
                ("rsbx-dns-udp", Box::new(move |fw, sd| dns::run_udp_dns_loop(dns_udp, fw, sd))),
                ("rsbx-dns-tcp", Box::new(move |fw, sd| dns::run_tcp_dns_loop(dns_tcp, fw, sd))),
                ("rsbx-http-proxy", Box::new(move |fw, sd| proxy::run_http_proxy_listener(http_proxy, fw, sd))),
                ("rsbx-socks-proxy", Box::new(move |fw, sd| proxy::run_socks5_proxy_listener(socks_proxy, fw, sd))),
            ];
            let mut handles = Vec::with_capacity(5);
            for (name, work) in tasks {
                let (fw, sd) = (Arc::clone(self), Arc::clone(&self.shutdown));
                match std::thread::Builder::new().name(name.to_string()).spawn(move || work(fw, sd)) {
                    Ok(h) => handles.push(h),
                    Err(e) => {
                        self.shutdown.trigger();
                        for h in handles { let _ = h.join(); }
                        return Err(SandboxError::isolation(format!("spawn gateway worker '{name}' failed: {e}")));
                    }
                }
            }
            Ok(handles)
        }

        #[allow(clippy::too_many_arguments)]
        pub fn authorize_dns_and_allocate_synthetic_ip(
            self: &Arc<Self>,
            proto: SocketProto,
            peer_ip: Ipv4Addr,
            peer_port: u16,
            local_ip: Ipv4Addr,
            local_port: u16,
            qname: &str,
            allocate_a_record: bool,
        ) -> Option<Option<Ipv4Addr>> {
            let domain = normalize_gateway_hostname(qname)?;
            if domain == "localhost" { return Some(allocate_a_record.then_some(Ipv4Addr::LOCALHOST)); }
            let dns_target = format!("dns:{domain}");
            let (cli_path, binding, _) = self.verify_or_record_block(proto, peer_ip, peer_port, local_ip, local_port, &dns_target)?;

            let mut allowed_ports = Vec::new();
            for rule in &binding.rules {
                if matches!(rule.target, NetTargetMatcher::DomainExact { .. } | NetTargetMatcher::DomainWildcard { .. }) {
                    for p in rule.ports.concrete_ports() {
                        if rule.matches_domain(&domain, p) && !allowed_ports.contains(&p) { allowed_ports.push(p); }
                    }
                }
            }
            if allowed_ports.is_empty() {
                self.record_block(&cli_path, &dns_target, "TARGET_NOT_IN_CLI_ALLOWLIST");
                return None;
            }
            if !allocate_a_record { return Some(None); }

            let DomainBindPlan { ip: synthetic_ip, is_new: newly_allocated, to_bind, wait_for } = {
                let mut routes = lock_unpoisoned(&self.routes);
                match routes.plan_domain_binds(&domain, &allowed_ports, MAX_SYNTHETIC_DOMAINS, MAX_DYNAMIC_LISTENERS) {
                    Ok(plan) => plan,
                    Err(reason) => {
                        drop(routes);
                        self.record_block(&cli_path, &dns_target, reason);
                        return None;
                    }
                }
            };

            // Bind all newly requested ports atomically: if ANY allowed port fails (e.g. squatted
            // by an untrusted sandbox process on port >= 1024), drop all partial listeners and
            // fail closed so DNS never hands out an IP with an unbound/hijackable port.
            let mut newly_bound: Vec<(u16, TcpListener)> = Vec::with_capacity(to_bind.len());
            let mut bind_failed = false;
            for &port in &to_bind {
                if let Some(listener) = self.request_stage1_tcp_bind(synthetic_ip, port) {
                    let _ = listener.set_nonblocking(true);
                    newly_bound.push((port, listener));
                } else {
                    bind_failed = true;
                    break;
                }
            }
            if !to_bind.is_empty() {
                if bind_failed {
                    drop(newly_bound);
                    let mut routes = lock_unpoisoned(&self.routes);
                    for &port in &to_bind {
                        routes.listener_states.remove(&(synthetic_ip, port));
                    }
                    if newly_allocated && !routes.listener_states.keys().any(|&(ip, _)| ip == synthetic_ip) {
                        routes.domain_to_ip.remove(&domain);
                    }
                    self.route_cv.notify_all();
                    drop(routes);
                    self.record_block(&cli_path, &dns_target, "DYNAMIC_BIND_FAILED");
                    return None;
                }
                {
                    let mut listeners = lock_unpoisoned(&self.dynamic_listeners);
                    for (port, listener) in newly_bound {
                        listeners.push((listener, domain.clone(), port));
                    }
                }
                let _ = nix::unistd::write(self.dynamic_wakeup.as_fd(), &1u64.to_ne_bytes());
                let mut routes = lock_unpoisoned(&self.routes);
                for &port in &to_bind {
                    routes.listener_states.insert((synthetic_ip, port), ListenerBindState::Bound);
                }
                self.route_cv.notify_all();
            }

            if !wait_for.is_empty() {
                let deadline = Instant::now() + Duration::from_secs(2);
                let mut routes = lock_unpoisoned(&self.routes);
                while !self.shutdown.is_stopped()
                    && wait_for.iter().any(|&p| routes.listener_states.get(&(synthetic_ip, p)) == Some(&ListenerBindState::Binding))
                {
                    let now = Instant::now();
                    if now >= deadline { break; }
                    routes = self.route_cv.wait_timeout(routes, deadline.duration_since(now)).unwrap_or_else(|e| e.into_inner()).0;
                }
            }

            let all_bound = {
                let mut routes = lock_unpoisoned(&self.routes);
                let ok = allowed_ports.iter().all(|&p| routes.listener_states.get(&(synthetic_ip, p)) == Some(&ListenerBindState::Bound));
                if !ok && newly_allocated && !routes.listener_states.keys().any(|&(ip, _)| ip == synthetic_ip) {
                    routes.domain_to_ip.remove(&domain);
                }
                ok
            };
            if !all_bound {
                self.record_block(&cli_path, &dns_target, "DYNAMIC_BIND_FAILED");
                return None;
            }
            Some(Some(synthetic_ip))
        }

        pub fn authorize_tcp_connection(
            &self,
            peer_ip: Ipv4Addr,
            peer_port: u16,
            local_ip: Ipv4Addr,
            local_port: u16,
            target_host: &str,
            target_port: u16,
        ) -> Option<AuthorizedTarget> {
            let Some(clean_host) = normalize_gateway_hostname(target_host) else {
                self.record_block("unknown", &format!("{target_host}:{target_port}"), "TARGET_NOT_IN_CLI_ALLOWLIST");
                return None;
            };
            let target_desc = format!("{clean_host}:{target_port}");
            let (cli_path, binding, sock_inode) = self.verify_or_record_block(SocketProto::Tcp, peer_ip, peer_port, local_ip, local_port, &target_desc)?;

            let matching_rules: Vec<&NetRule> = match clean_host.parse::<IpAddr>() {
                Ok(ip) => binding.rules.iter().filter(|r| r.matches_ip(ip, target_port)).collect(),
                Err(_) => binding.rules.iter().filter(|r| r.matches_domain(&clean_host, target_port)).collect(),
            };
            if matching_rules.is_empty() {
                self.record_block(&cli_path, &target_desc, "TARGET_NOT_IN_CLI_ALLOWLIST");
                return None;
            }
            let allowed_l7 = if matching_rules.iter().any(|r| r.allows_raw_tcp()) {
                AllowedL7::AnyTcp
            } else {
                match (matching_rules.iter().any(|r| r.allows_http()), matching_rules.iter().any(|r| r.allows_https())) {
                    (true, true) => AllowedL7::HttpOrHttps,
                    (true, false) => AllowedL7::HttpOnly,
                    (false, true) => AllowedL7::HttpsOnly,
                    (false, false) => { self.record_block(&cli_path, &target_desc, "L7_PROTOCOL_NOT_ALLOWED"); return None; }
                }
            };

            // Acquire per-CLI connection slot BEFORE blocking DNS lookup.
            let counters = self.usage.get(&cli_path).cloned().unwrap_or_else(|| Arc::new(CliUsageCounters::new()));
            if counters.bytes_total.load(Ordering::Relaxed) >= binding.limits.max_bytes {
                self.quota_exceeded.store(true, Ordering::Relaxed);
                self.record_block(&cli_path, &target_desc, "CLI_NET_BYTE_QUOTA_EXCEEDED");
                return None;
            }
            if !counters.try_acquire_conn(binding.limits.max_connections) {
                self.record_block(&cli_path, &target_desc, "CLI_MAX_CONNECTIONS_EXCEEDED");
                return None;
            }
            struct PendingConnSlot(Option<Arc<CliUsageCounters>>);
            impl Drop for PendingConnSlot {
                fn drop(&mut self) { if let Some(c) = self.0.take() { c.release_conn(); } }
            }
            let mut slot_guard = PendingConnSlot(Some(counters));

            let connect_timeout = Duration::from_millis(binding.limits.connect_timeout_ms);
            let remote_addr = match self.resolve_and_validate_ssrf(
                &clean_host, target_port, binding.limits.allow_private_ips, &binding.rules, allowed_l7, connect_timeout,
            ) {
                Ok(addr) => addr,
                Err(reason) => { self.record_block(&cli_path, &target_desc, reason); return None; }
            };
            Some(AuthorizedTarget {
                cli_path, sock_inode, target_host: clean_host, target_port, target_desc, remote_addr,
                connect_timeout, max_bytes: binding.limits.max_bytes, allowed_l7,
                counters: slot_guard.0.take().expect("slot guard populated"),
                quota_block_recorded: AtomicBool::new(false),
            })
        }

        pub fn record_connection_allowed(&self, auth: &AuthorizedTarget) {
            self.allowed_conns.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("rsandbox_net_gateway_events_total", "action" => "allow", "reason" => "ALLOWED").increment(1);
            tracing::debug!(caller_cli = %auth.cli_path, target = %auth.target_desc, "net gateway allowed outbound connection");
            self.push_event(NetAuditEvent { caller_cli: auth.cli_path.clone(), target: auth.target_desc.clone(), allowed: true, reason: None });
        }

        pub fn record_l7_block(&self, auth: &AuthorizedTarget, reason: &'static str) {
            self.record_block(&auth.cli_path, &auth.target_desc, reason);
        }

        #[inline]
        pub fn record_bytes(&self, auth: &AuthorizedTarget, bytes: u64, is_tx: bool) -> bool {
            if !auth.counters.try_add_bytes(bytes, auth.max_bytes) {
                self.quota_exceeded.store(true, Ordering::Relaxed);
                if !auth.quota_block_recorded.swap(true, Ordering::AcqRel) {
                    self.record_block(&auth.cli_path, &auth.target_desc, "CLI_NET_BYTE_QUOTA_EXCEEDED");
                }
                return false;
            }
            (if is_tx { &self.bytes_tx } else { &self.bytes_rx }).fetch_add(bytes, Ordering::Relaxed);
            true
        }

        pub fn build_summary(&self) -> NetExecSummary {
            NetExecSummary {
                policy: "cli_bound".to_string(),
                allowed_connections: self.allowed_conns.load(Ordering::Relaxed) as usize,
                blocked_requests: self.blocked_reqs.load(Ordering::Relaxed) as usize,
                events: lock_unpoisoned(&self.events).clone(),
                bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
                bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
                quota_exceeded: self.quota_exceeded.load(Ordering::Relaxed),
            }
        }

        pub fn close_helper_sock(&self) {
            let _ = lock_unpoisoned(&self.stage1_helper_sock).take();
            self.route_cv.notify_all();
        }

        fn resolve_and_validate_ssrf(
            &self,
            host: &str,
            port: u16,
            allow_private_ips: bool,
            rules: &[NetRule],
            allowed_l7: AllowedL7,
            connect_timeout: Duration,
        ) -> std::result::Result<SocketAddr, &'static str> {
            let candidates = if let Ok(ip) = host.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, port)]
            } else if let Some(&override_ip) = self.host_overrides.get(host) {
                vec![SocketAddr::new(override_ip, port)]
            } else {
                self.resolve_host_bounded(host, port, connect_timeout.min(Duration::from_secs(5)))?
            };
            if candidates.is_empty() { return Err("HOST_DNS_RESOLVE_FAILED"); }
            let (mut valid_v4, mut valid_any) = (None, None);
            for addr in candidates {
                let ip = addr.ip();
                if is_private_or_special_ip(ip)
                    && !allow_private_ips
                    && !rules.iter().any(|r| r.matches_ip(ip, port) && rule_permits_l7(r, allowed_l7))
                {
                    return Err("SSRF_PRIVATE_IP_BLOCKED");
                }
                valid_any.get_or_insert(addr);
                if ip.is_ipv4() { valid_v4.get_or_insert(addr); }
            }
            valid_v4.or(valid_any).ok_or("SSRF_PRIVATE_IP_BLOCKED")
        }

        fn resolve_host_bounded(&self, host: &str, port: u16, timeout: Duration) -> std::result::Result<Vec<SocketAddr>, &'static str> {
            if self.shutdown.is_stopped() { return Err("HOST_DNS_RESOLVE_FAILED"); }
            if !try_acquire_atomic_slot(&self.active_dns_lookups, MAX_DNS_LOOKUP_THREADS) { return Err("HOST_DNS_SATURATED"); }
            let dns_guard = GatewayConnGuard { counter: Arc::clone(&self.active_dns_lookups) };
            let (host_owned, (tx, rx)) = (host.to_string(), std::sync::mpsc::sync_channel(1));
            if std::thread::Builder::new().name("rsbx-dns-lookup".into()).spawn(move || {
                let _guard = dns_guard;
                let _ = tx.send((host_owned.as_str(), port).to_socket_addrs().map(Iterator::collect));
            }).is_err() {
                return Err("HOST_DNS_RESOLVE_FAILED");
            }
            let deadline = Instant::now() + timeout;
            loop {
                if self.shutdown.is_stopped() { return Err("HOST_DNS_RESOLVE_FAILED"); }
                let now = Instant::now();
                if now >= deadline { return Err("HOST_DNS_RESOLVE_TIMEOUT"); }
                match rx.recv_timeout(deadline.duration_since(now).min(Duration::from_millis(50))) {
                    Ok(Ok(addrs)) => return Ok(addrs),
                    Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err("HOST_DNS_RESOLVE_FAILED"),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                }
            }
        }

        fn request_stage1_tcp_bind(&self, ip: Ipv4Addr, port: u16) -> Option<TcpListener> {
            let mut guard = lock_unpoisoned(&self.stage1_helper_sock);
            let sock = guard.as_ref()?;
            let (oct, pb) = (ip.octets(), port.to_be_bytes());
            let req = [b'B', oct[0], oct[1], oct[2], oct[3], pb[0], pb[1]];
            if crate::runtime::linux::net::send_seqpacket_bytes(sock.as_raw_fd(), &req).is_err()
                || self.shutdown.wait_readable_timeout(sock, 2000) != WaitOutcome::Ready
            {
                // Invalidate helper socket on error/timeout so a late Stage 1 reply can never desync.
                guard.take();
                return None;
            }
            match crate::runtime::linux::net::recv_seqpacket_fds(sock.as_raw_fd(), 1) {
                Ok(mut fds) => fds.pop().map(TcpListener::from),
                Err(_) => { guard.take(); None }
            }
        }

        fn record_block(&self, caller_cli: &str, target: &str, reason: &'static str) {
            self.blocked_reqs.fetch_add(1, Ordering::Relaxed);
            metrics::counter!("rsandbox_net_gateway_events_total", "action" => "block", "reason" => reason).increment(1);
            tracing::warn!(caller_cli = %caller_cli, target = %target, reason = %reason, "net gateway blocked outbound request");
            self.push_event(NetAuditEvent {
                caller_cli: caller_cli.to_string(), target: target.to_string(), allowed: false, reason: Some(reason.to_string()),
            });
        }

        fn push_event(&self, ev: NetAuditEvent) {
            let mut events = lock_unpoisoned(&self.events);
            if events.len() < 128 { events.push(ev); }
        }
    }

    fn rule_permits_l7(rule: &NetRule, allowed_l7: AllowedL7) -> bool {
        match allowed_l7 {
            AllowedL7::AnyTcp => rule.allows_raw_tcp(),
            AllowedL7::HttpOnly => rule.allows_raw_tcp() || rule.allows_http(),
            AllowedL7::HttpsOnly => rule.allows_raw_tcp() || rule.allows_https(),
            AllowedL7::HttpOrHttps => rule.allows_raw_tcp() || (rule.allows_http() && rule.allows_https()),
        }
    }

    fn load_host_etc_hosts() -> HashMap<String, IpAddr> {
        let mut map = HashMap::new();
        if let Ok(extra) = std::env::var("RSANDBOX_HOST_MAP") {
            for item in extra.split(',') {
                if let Some((dom, ip_s)) = item.trim().split_once('=')
                    && let Ok(ip) = ip_s.trim().parse::<IpAddr>()
                {
                    map.insert(dom.trim().to_ascii_lowercase(), ip);
                }
            }
        }
        if let Ok(raw) = std::fs::read_to_string("/etc/hosts") {
            for line in raw.lines() {
                let mut toks = line.split('#').next().unwrap_or("").split_whitespace();
                if let Some(ip) = toks.next().and_then(|s| s.parse::<IpAddr>().ok()) {
                    for name in toks { map.entry(name.to_ascii_lowercase()).or_insert(ip); }
                }
            }
        }
        map
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn rt10_plan_domain_binds_is_atomic_at_listener_capacity_boundary() {
            let mut state = SyntheticRouteState {
                next_idx: 0,
                domain_to_ip: HashMap::new(),
                listener_states: HashMap::new(),
            };
            // Fill 3 of 4 listener slots; requesting a 2-port domain must fail atomically with zero leaks.
            let plan1 = state.plan_domain_binds("a.example", &[80, 443, 8443], 16, 4).unwrap();
            assert!(plan1.is_new && plan1.to_bind == vec![80, 443, 8443]);
            for p in plan1.to_bind { state.listener_states.insert((plan1.ip, p), ListenerBindState::Bound); }
            assert_eq!(state.listener_states.len(), 3);
            assert_eq!(state.next_idx, 1);

            assert_eq!(
                state.plan_domain_binds("b.example", &[80, 443], 16, 4),
                Err("DYNAMIC_BIND_FAILED")
            );
            assert_eq!(state.listener_states.len(), 3, "no partial port state leaked");
            assert!(!state.domain_to_ip.contains_key("b.example"), "no synthetic IP leaked");
            assert_eq!(state.next_idx, 1, "index not incremented on failure");

            // A 1-port domain fits cleanly in the final slot.
            let plan2 = state.plan_domain_binds("c.example", &[443], 16, 4).unwrap();
            assert!(plan2.is_new && plan2.to_bind == vec![443]);
            assert_eq!(state.listener_states.len(), 4);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::extract_v4;
#[cfg(target_os = "linux")]
pub use imp::{AuthorizedTarget, CliUsageCounters, GatewayConnGuard, PerCliNetFirewall, ShutdownSignal, WaitOutcome};
