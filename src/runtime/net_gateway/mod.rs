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

#[cfg(target_os = "linux")]
use crate::config::{CliNetBinding, NetRule, is_private_or_special_ip};
#[cfg(target_os = "linux")]
use crate::error::{ErrorCode, Result, SandboxError};
#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::caller_id::{CallerCheckResult, CallerVerifier, SocketProto};
#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::l7::AllowedL7;
#[cfg(target_os = "linux")]
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
#[cfg(target_os = "linux")]
use std::collections::{BTreeMap, HashMap};
#[cfg(target_os = "linux")]
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, ToSocketAddrs, UdpSocket};
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Condvar, Mutex};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const MAX_SYNTHETIC_DOMAINS: usize = 256;
#[cfg(target_os = "linux")]
const MAX_DYNAMIC_LISTENERS: usize = 128;
#[cfg(target_os = "linux")]
const MAX_GATEWAY_CONNS: usize = 128;

#[cfg(target_os = "linux")]
pub(crate) fn extract_v4(addr: SocketAddr) -> Ipv4Addr {
    match addr.ip() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::LOCALHOST),
    }
}

/// Kernel `eventfd`-backed broadcast shutdown primitive: wakes all `poll()`ing DNS and proxy
/// threads in microseconds with zero sleep/polling latency.
#[cfg(target_os = "linux")]
pub struct ShutdownSignal {
    stopped: AtomicBool,
    efd: OwnedFd,
}

#[cfg(target_os = "linux")]
impl ShutdownSignal {
    pub fn new() -> Result<Self> {
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "eventfd() failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        Ok(Self {
            stopped: AtomicBool::new(false),
            efd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    #[inline]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn trigger(&self) {
        self.stopped.store(true, Ordering::Release);
        let inc = 1u64.to_ne_bytes();
        let _ = nix::unistd::write(&self.efd, &inc);
    }

    #[inline]
    pub fn efd_fd(&self) -> BorrowedFd<'_> {
        self.efd.as_fd()
    }

    /// Blocks until `io_fd` becomes readable (`true`) OR shutdown is triggered (`false`).
    pub fn wait_readable<F: AsFd>(&self, io_fd: &F) -> bool {
        matches!(self.wait_readable_inner(io_fd, PollTimeout::NONE), WaitOutcome::Ready)
    }

    /// Blocks until `io_fd` becomes readable, `timeout_ms` elapses, or shutdown is triggered.
    pub fn wait_readable_timeout<F: AsFd>(&self, io_fd: &F, timeout_ms: u16) -> WaitOutcome {
        self.wait_readable_inner(io_fd, PollTimeout::from(timeout_ms))
    }

    /// Non-blocking, shutdown-aware write loop with a strict wall-clock deadline (polling both
    /// `POLLOUT` and the shutdown eventfd so gateway teardown wakes blocked writers immediately).
    pub fn write_all_deadline(
        &self,
        stream: &mut std::net::TcpStream,
        buf: &[u8],
        deadline: Instant,
    ) -> bool {
        use std::io::Write as _;
        let _ = stream.set_nonblocking(true);
        let mut off = 0usize;
        while off < buf.len() {
            if self.is_stopped() {
                return false;
            }
            match stream.write(&buf[off..]) {
                Ok(0) => return false,
                Ok(n) => off += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    if now >= deadline {
                        return false;
                    }
                    let rem_ms = deadline
                        .duration_since(now)
                        .as_millis()
                        .min(u16::MAX as u128) as u16;
                    let mut pfds = [
                        PollFd::new(stream.as_fd(), PollFlags::POLLOUT),
                        PollFd::new(self.efd.as_fd(), PollFlags::POLLIN),
                    ];
                    match poll(&mut pfds, PollTimeout::from(rem_ms.max(1))) {
                        Ok(0) => continue,
                        Ok(_) => {
                            if self.is_stopped()
                                || pfds[1]
                                    .revents()
                                    .is_some_and(|r| r.contains(PollFlags::POLLIN))
                            {
                                return false;
                            }
                            if pfds[0].revents().is_some_and(|r| {
                                r.intersects(
                                    PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL,
                                )
                            }) {
                                return false;
                            }
                        }
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(_) => return false,
                    }
                }
                Err(_) => return false,
            }
        }
        true
    }

    fn wait_readable_inner<F: AsFd>(&self, io_fd: &F, timeout: PollTimeout) -> WaitOutcome {
        if self.is_stopped() {
            return WaitOutcome::Shutdown;
        }
        let b_io: BorrowedFd<'_> = io_fd.as_fd();
        let b_ef: BorrowedFd<'_> = self.efd.as_fd();
        let mut pfds = [
            PollFd::new(b_io, PollFlags::POLLIN),
            PollFd::new(b_ef, PollFlags::POLLIN),
        ];
        loop {
            match poll(&mut pfds, timeout) {
                Ok(0) => return WaitOutcome::Timeout,
                Ok(_) => {
                    if self.is_stopped() {
                        return WaitOutcome::Shutdown;
                    }
                    if let Some(rev) = pfds[1].revents()
                        && rev.contains(PollFlags::POLLIN)
                    {
                        return WaitOutcome::Shutdown;
                    }
                    if let Some(rev) = pfds[0].revents() {
                        if rev.contains(PollFlags::POLLNVAL) {
                            return WaitOutcome::Shutdown;
                        }
                        // Return Ready on POLLIN, POLLERR, or POLLHUP (when not shutting down)
                        // so the caller's `read()` observes true EOF (`Ok(0)`) or `ECONNRESET`
                        // instead of mistaking a client RST for gateway shutdown.
                        if rev.intersects(PollFlags::POLLIN | PollFlags::POLLERR | PollFlags::POLLHUP)
                        {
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

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Ready,
    Timeout,
    Shutdown,
}

#[cfg(target_os = "linux")]
const MAX_DNS_LOOKUP_THREADS: usize = 32;

#[cfg(target_os = "linux")]
fn try_acquire_atomic_slot(counter: &AtomicUsize, max: usize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= max {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

/// Lock-free per-CLI active connection & byte quota counters.
#[cfg(target_os = "linux")]
pub struct CliUsageCounters {
    active_conns: AtomicUsize,
    bytes_total: AtomicU64,
}

#[cfg(target_os = "linux")]
impl CliUsageCounters {
    fn new() -> Self {
        Self {
            active_conns: AtomicUsize::new(0),
            bytes_total: AtomicU64::new(0),
        }
    }

    fn try_acquire_conn(&self, max_conns: usize) -> bool {
        try_acquire_atomic_slot(&self.active_conns, max_conns)
    }

    fn release_conn(&self) {
        self.active_conns.fetch_sub(1, Ordering::AcqRel);
    }

    fn try_add_bytes(&self, bytes: u64, max_bytes: u64) -> bool {
        let mut cur = self.bytes_total.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            if next > max_bytes {
                return false;
            }
            match self.bytes_total.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }
}

/// RAII handle for an authorized outbound TCP flow; releasing the CLI's active-connection slot
/// automatically on drop makes connection-slot leaks structurally impossible across all exit paths.
#[cfg(target_os = "linux")]
pub struct AuthorizedTarget {
    pub cli_path: String,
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

#[cfg(target_os = "linux")]
impl Drop for AuthorizedTarget {
    fn drop(&mut self) {
        self.counters.release_conn();
    }
}

/// RAII concurrency guard capping total concurrent gateway handler threads across all listeners.
#[cfg(target_os = "linux")]
pub struct GatewayConnGuard {
    counter: Arc<AtomicUsize>,
}

#[cfg(target_os = "linux")]
impl Drop for GatewayConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListenerBindState {
    Binding,
    Bound,
}

#[cfg(target_os = "linux")]
struct SyntheticRouteState {
    next_idx: u32,
    domain_to_ip: HashMap<String, Ipv4Addr>,
    listener_states: HashMap<(Ipv4Addr, u16), ListenerBindState>,
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
impl PerCliNetFirewall {
    pub fn new(
        stage2_host_pid: i32,
        sealed_bins_dir: PathBuf,
        bindings: BTreeMap<String, CliNetBinding>,
        stage1_helper_sock: OwnedFd,
        shutdown: Arc<ShutdownSignal>,
    ) -> Result<Self> {
        let usage = bindings
            .keys()
            .map(|k| (k.clone(), Arc::new(CliUsageCounters::new())))
            .collect();
        let dyn_efd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if dyn_efd < 0 {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "dynamic listener wakeup eventfd() failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }
        let dynamic_wakeup = Arc::new(unsafe { OwnedFd::from_raw_fd(dyn_efd) });
        Ok(Self {
            verifier: CallerVerifier::new(stage2_host_pid, &sealed_bins_dir, bindings),
            host_overrides: load_host_etc_hosts(),
            stage1_helper_sock: Mutex::new(Some(stage1_helper_sock)),
            routes: Mutex::new(SyntheticRouteState {
                next_idx: 0,
                domain_to_ip: HashMap::new(),
                listener_states: HashMap::new(),
            }),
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
    ) -> Option<(String, Arc<CliNetBinding>)> {
        match self
            .verifier
            .verify_caller(proto, peer_ip, peer_port, local_ip, local_port)
        {
            CallerCheckResult::Authorized { cli_path, binding } => Some((cli_path, binding)),
            CallerCheckResult::Unbound { caller_label } => {
                self.record_block(&caller_label, target_desc, "CLI_HAS_NO_NET_BINDING");
                None
            }
            CallerCheckResult::Tampered {
                caller_label,
                reason,
            } => {
                self.record_block(&caller_label, target_desc, reason);
                None
            }
            CallerCheckResult::UnresolvedSocket => {
                self.record_block("unknown", target_desc, "CALLER_SOCKET_UNRESOLVED");
                None
            }
        }
    }

    /// Immediate accept-time caller pre-check for HTTP/SOCKS5 proxies to shrink the window
    /// between `connect()` and `execve()` FD inheritance before reading request bytes.
    pub fn precheck_tcp_caller(
        &self,
        peer_ip: Ipv4Addr,
        peer_port: u16,
        local_ip: Ipv4Addr,
        local_port: u16,
    ) -> bool {
        self.verify_or_record_block(
            SocketProto::Tcp,
            peer_ip,
            peer_port,
            local_ip,
            local_port,
            "proxy:accept",
        )
        .is_some()
    }

    pub fn try_acquire_gateway_slot(&self) -> Option<GatewayConnGuard> {
        if !try_acquire_atomic_slot(&self.active_gateway_conns, MAX_GATEWAY_CONNS) {
            return None;
        }
        Some(GatewayConnGuard {
            counter: Arc::clone(&self.active_gateway_conns),
        })
    }

    pub fn start_gateway_workers(
        self: &Arc<Self>,
        dns_udp: UdpSocket,
        dns_tcp: TcpListener,
        http_proxy: TcpListener,
        socks_proxy: TcpListener,
    ) -> Result<Vec<std::thread::JoinHandle<()>>> {
        let mut handles = Vec::with_capacity(5);
        let spawn_worker = |name: &str, f: Box<dyn FnOnce() + Send>| -> Result<std::thread::JoinHandle<()>> {
            std::thread::Builder::new()
                .name(name.to_string())
                .spawn(f)
                .map_err(|e| {
                    SandboxError::new(
                        ErrorCode::IsolationFailed,
                        format!("spawn gateway worker '{name}' failed: {e}"),
                    )
                })
        };

        let res: Result<()> = (|| {
            {
                let fw = Arc::clone(self);
                let sd = Arc::clone(&self.shutdown);
                let listeners = Arc::clone(&self.dynamic_listeners);
                let wake = Arc::clone(&self.dynamic_wakeup);
                handles.push(spawn_worker(
                    "rsbx-tcp-mux",
                    Box::new(move || {
                        proxy::run_multiplexed_transparent_listeners(listeners, wake, fw, sd);
                    }),
                )?);
            }
            {
                let fw = Arc::clone(self);
                let sd = Arc::clone(&self.shutdown);
                handles.push(spawn_worker(
                    "rsbx-dns-udp",
                    Box::new(move || dns::run_udp_dns_loop(dns_udp, fw, sd)),
                )?);
            }
            {
                let fw = Arc::clone(self);
                let sd = Arc::clone(&self.shutdown);
                handles.push(spawn_worker(
                    "rsbx-dns-tcp",
                    Box::new(move || dns::run_tcp_dns_loop(dns_tcp, fw, sd)),
                )?);
            }
            {
                let fw = Arc::clone(self);
                let sd = Arc::clone(&self.shutdown);
                handles.push(spawn_worker(
                    "rsbx-http-proxy",
                    Box::new(move || proxy::run_http_proxy_listener(http_proxy, fw, sd)),
                )?);
            }
            {
                let fw = Arc::clone(self);
                let sd = Arc::clone(&self.shutdown);
                handles.push(spawn_worker(
                    "rsbx-socks-proxy",
                    Box::new(move || proxy::run_socks5_proxy_listener(socks_proxy, fw, sd)),
                )?);
            }
            Ok(())
        })();

        if let Err(e) = res {
            self.shutdown.trigger();
            for h in handles {
                let _ = h.join();
            }
            return Err(e);
        }
        Ok(handles)
    }

    /// Authorizes a DNS query from `(peer_ip, peer_port) -> (local_ip, local_port)`.
    /// Returns:
    /// - `None`: caller or target denied (respond REFUSED)
    /// - `Some(None)`: authorized non-A/IN query (respond NOERROR NODATA without allocating IP/listeners)
    /// - `Some(Some(ip))`: authorized A/IN query with synthetic IP whose dynamic TCP listeners are bound & ready.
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
        let domain = qname.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return None;
        }
        if domain == "localhost" {
            return Some(allocate_a_record.then_some(Ipv4Addr::LOCALHOST));
        }

        let dns_target = format!("dns:{domain}");
        let (cli_path, binding) = self.verify_or_record_block(
            proto,
            peer_ip,
            peer_port,
            local_ip,
            local_port,
            &dns_target,
        )?;

        let mut allowed_ports = Vec::new();
        for rule in &binding.rules {
            if matches!(
                rule.target,
                crate::config::NetTargetMatcher::DomainExact { .. }
                    | crate::config::NetTargetMatcher::DomainWildcard { .. }
            ) {
                for p in rule.ports.concrete_ports() {
                    if rule.matches_domain(&domain, p) && !allowed_ports.contains(&p) {
                        allowed_ports.push(p);
                    }
                }
            }
        }

        if allowed_ports.is_empty() {
            self.record_block(&cli_path, &format!("dns:{domain}"), "TARGET_NOT_IN_CLI_ALLOWLIST");
            return None;
        }

        if !allocate_a_record {
            return Some(None);
        }

        let mut to_bind = Vec::new();
        let mut wait_for = Vec::new();
        let (synthetic_ip, newly_allocated) = {
            let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            let (ip, is_new) = if let Some(&existing) = routes.domain_to_ip.get(&domain) {
                (existing, false)
            } else {
                if routes.domain_to_ip.len() >= MAX_SYNTHETIC_DOMAINS {
                    drop(routes);
                    self.record_block(
                        &cli_path,
                        &format!("dns:{domain}"),
                        "DNS_SYNTHETIC_DOMAIN_LIMIT_EXCEEDED",
                    );
                    return None;
                }
                let alloc = allocate_synthetic_loopback_ip(routes.next_idx)?;
                routes.next_idx += 1;
                routes.domain_to_ip.insert(domain.clone(), alloc);
                (alloc, true)
            };
            for &p in &allowed_ports {
                match routes.listener_states.get(&(ip, p)) {
                    None => {
                        if routes.listener_states.len() >= MAX_DYNAMIC_LISTENERS {
                            continue;
                        }
                        routes
                            .listener_states
                            .insert((ip, p), ListenerBindState::Binding);
                        to_bind.push(p);
                    }
                    Some(ListenerBindState::Binding) => {
                        wait_for.push(p);
                    }
                    Some(ListenerBindState::Bound) => {}
                }
            }
            (ip, is_new)
        };

        for port in to_bind {
            let mut bound_ok = false;
            if let Some(listener) = self.request_stage1_tcp_bind(synthetic_ip, port) {
                let _ = listener.set_nonblocking(true);
                self.dynamic_listeners
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push((listener, domain.clone(), port));
                // Wake the single multiplexed dynamic listener reactor (`rsbx-tcp-mux`) immediately.
                let val: u64 = 1;
                unsafe {
                    let _ = libc::write(
                        self.dynamic_wakeup.as_raw_fd(),
                        &val as *const u64 as *const libc::c_void,
                        std::mem::size_of::<u64>(),
                    );
                }
                bound_ok = true;
            }
            let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            if bound_ok {
                routes
                    .listener_states
                    .insert((synthetic_ip, port), ListenerBindState::Bound);
            } else {
                routes.listener_states.remove(&(synthetic_ip, port));
            }
            self.route_cv.notify_all();
        }

        if !wait_for.is_empty() {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            while !self.shutdown.is_stopped()
                && wait_for
                    .iter()
                    .any(|&p| routes.listener_states.get(&(synthetic_ip, p)) == Some(&ListenerBindState::Binding))
            {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (next_guard, _) = self
                    .route_cv
                    .wait_timeout(routes, deadline.duration_since(now))
                    .unwrap_or_else(|e| e.into_inner());
                routes = next_guard;
            }
        }

        // Verify at least one allowed port is actually bound for `synthetic_ip`. If all binds
        // failed or hit `MAX_DYNAMIC_LISTENERS`, roll back any newly allocated synthetic IP and
        // return `None` so we never hand out a dead A record.
        let any_bound = {
            let mut routes = self.routes.lock().unwrap_or_else(|e| e.into_inner());
            let ok = allowed_ports
                .iter()
                .any(|&p| routes.listener_states.get(&(synthetic_ip, p)) == Some(&ListenerBindState::Bound));
            if !ok && newly_allocated {
                // Only roll back `domain_to_ip` if no sibling CLI bound/is binding another port
                // on the same `synthetic_ip` concurrently.
                let used_by_other_port = routes
                    .listener_states
                    .keys()
                    .any(|&(ip, _)| ip == synthetic_ip);
                if !used_by_other_port {
                    routes.domain_to_ip.remove(&domain);
                }
            }
            ok
        };
        if !any_bound {
            self.record_block(&cli_path, &format!("dns:{domain}"), "DYNAMIC_BIND_FAILED");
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
        let clean_host = target_host.trim_end_matches('.').to_ascii_lowercase();
        let target_desc = format!("{clean_host}:{target_port}");

        let (cli_path, binding) = self.verify_or_record_block(
            SocketProto::Tcp,
            peer_ip,
            peer_port,
            local_ip,
            local_port,
            &target_desc,
        )?;

        let matching_rules: Vec<&NetRule> = if let Ok(ip_lit) = clean_host.parse::<IpAddr>() {
            binding
                .rules
                .iter()
                .filter(|r| r.matches_ip(ip_lit, target_port))
                .collect()
        } else {
            binding
                .rules
                .iter()
                .filter(|r| r.matches_domain(&clean_host, target_port))
                .collect()
        };

        if matching_rules.is_empty() {
            self.record_block(&cli_path, &target_desc, "TARGET_NOT_IN_CLI_ALLOWLIST");
            return None;
        }

        let allowed_l7 = if matching_rules.iter().any(|r| r.allows_raw_tcp()) {
            AllowedL7::AnyTcp
        } else {
            let allow_http = matching_rules.iter().any(|r| r.allows_http());
            let allow_https = matching_rules.iter().any(|r| r.allows_https());
            match (allow_http, allow_https) {
                (true, true) => AllowedL7::HttpOrHttps,
                (true, false) => AllowedL7::HttpOnly,
                (false, true) => AllowedL7::HttpsOnly,
                (false, false) => {
                    self.record_block(&cli_path, &target_desc, "L7_PROTOCOL_NOT_ALLOWED");
                    return None;
                }
            }
        };

        // Enforce byte quota and acquire per-CLI connection slot BEFORE blocking DNS lookup
        // so a wildcard-bound CLI cannot spawn unbounded DNS lookup threads past `max_connections`.
        let counters = self
            .usage
            .get(&cli_path)
            .cloned()
            .unwrap_or_else(|| Arc::new(CliUsageCounters::new()));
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
            fn drop(&mut self) {
                if let Some(c) = self.0.take() {
                    c.release_conn();
                }
            }
        }
        let mut slot_guard = PendingConnSlot(Some(counters));

        let connect_timeout = Duration::from_millis(binding.limits.connect_timeout_ms);
        let resolved_addr = match self.resolve_and_validate_ssrf(
            &clean_host,
            target_port,
            binding.limits.allow_private_ips,
            &binding.rules,
            allowed_l7,
            connect_timeout,
        ) {
            Ok(addr) => addr,
            Err(reason) => {
                self.record_block(&cli_path, &target_desc, reason);
                return None;
            }
        };

        let counters = slot_guard.0.take().expect("slot guard populated");
        Some(AuthorizedTarget {
            cli_path,
            target_host: clean_host,
            target_port,
            target_desc,
            remote_addr: resolved_addr,
            connect_timeout,
            max_bytes: binding.limits.max_bytes,
            allowed_l7,
            counters,
            quota_block_recorded: AtomicBool::new(false),
        })
    }

    pub fn record_connection_allowed(&self, auth: &AuthorizedTarget) {
        self.allowed_conns.fetch_add(1, Ordering::Relaxed);
        metrics::counter!(
            "rsandbox_net_gateway_events_total",
            "action" => "allow",
            "reason" => "ALLOWED"
        )
        .increment(1);
        tracing::debug!(
            caller_cli = %auth.cli_path,
            target = %auth.target_desc,
            "net gateway allowed outbound connection"
        );
        self.push_event(NetAuditEvent {
            caller_cli: auth.cli_path.clone(),
            target: auth.target_desc.clone(),
            allowed: true,
            reason: None,
        });
    }

    pub fn record_l7_block(&self, auth: &AuthorizedTarget, reason: &'static str) {
        self.record_block(&auth.cli_path, &auth.target_desc, reason);
    }

    /// Lock-free, allocation-free byte quota accounting on the data-plane hot path.
    /// Emits a bounded block metric & audit event once when a live flow hits its byte quota.
    #[inline]
    pub fn record_bytes(&self, auth: &AuthorizedTarget, bytes: u64, is_tx: bool) -> bool {
        if !auth.counters.try_add_bytes(bytes, auth.max_bytes) {
            self.quota_exceeded.store(true, Ordering::Relaxed);
            if !auth.quota_block_recorded.swap(true, Ordering::AcqRel) {
                self.record_block(&auth.cli_path, &auth.target_desc, "CLI_NET_BYTE_QUOTA_EXCEEDED");
            }
            return false;
        }
        if is_tx {
            self.bytes_tx.fetch_add(bytes, Ordering::Relaxed);
        } else {
            self.bytes_rx.fetch_add(bytes, Ordering::Relaxed);
        }
        true
    }

    pub fn build_summary(&self) -> NetExecSummary {
        let events = self.events.lock().unwrap_or_else(|e| e.into_inner()).clone();
        NetExecSummary {
            policy: "cli_bound".to_string(),
            allowed_connections: self.allowed_conns.load(Ordering::Relaxed) as usize,
            blocked_requests: self.blocked_reqs.load(Ordering::Relaxed) as usize,
            events,
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            quota_exceeded: self.quota_exceeded.load(Ordering::Relaxed),
        }
    }

    pub fn close_helper_sock(&self) {
        let _ = self
            .stage1_helper_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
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
        let candidates: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else if let Some(&override_ip) = self.host_overrides.get(host) {
            vec![SocketAddr::new(override_ip, port)]
        } else {
            self.resolve_host_bounded(host, port, connect_timeout.min(Duration::from_secs(5)))?
        };

        if candidates.is_empty() {
            return Err("HOST_DNS_RESOLVE_FAILED");
        }

        let mut valid_v4 = None;
        let mut valid_any = None;

        for addr in candidates {
            let ip = addr.ip();
            if is_private_or_special_ip(ip) {
                let explicitly_permitted_ip = allow_private_ips
                    || rules
                        .iter()
                        .any(|r| r.matches_ip(ip, port) && rule_permits_l7(r, allowed_l7));
                if !explicitly_permitted_ip {
                    return Err("SSRF_PRIVATE_IP_BLOCKED");
                }
            }
            if valid_any.is_none() {
                valid_any = Some(addr);
            }
            if ip.is_ipv4() && valid_v4.is_none() {
                valid_v4 = Some(addr);
            }
        }

        valid_v4.or(valid_any).ok_or("SSRF_PRIVATE_IP_BLOCKED")
    }

    /// Deadline-bounded, shutdown-cancellable host DNS lookup so a stalled glibc `getaddrinfo`
    /// never blocks gateway teardown for 30s.
    fn resolve_host_bounded(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> std::result::Result<Vec<SocketAddr>, &'static str> {
        if self.shutdown.is_stopped() {
            return Err("HOST_DNS_RESOLVE_FAILED");
        }
        // Cap total concurrent detached DNS threads across all CLIs so stalled/tarpitted
        // `getaddrinfo` lookups cannot exhaust host OS threads.
        if !try_acquire_atomic_slot(&self.active_dns_lookups, MAX_DNS_LOOKUP_THREADS) {
            return Err("HOST_DNS_SATURATED");
        }
        let dns_guard = GatewayConnGuard {
            counter: Arc::clone(&self.active_dns_lookups),
        };
        let host_owned = host.to_string();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if std::thread::Builder::new()
            .name("rsbx-dns-lookup".to_string())
            .spawn(move || {
                let _guard = dns_guard;
                let res = (host_owned.as_str(), port)
                    .to_socket_addrs()
                    .map(|it| it.collect::<Vec<_>>());
                let _ = tx.send(res);
            })
            .is_err()
        {
            return Err("HOST_DNS_RESOLVE_FAILED");
        }
        let deadline = Instant::now() + timeout;
        loop {
            if self.shutdown.is_stopped() {
                return Err("HOST_DNS_RESOLVE_FAILED");
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("HOST_DNS_RESOLVE_TIMEOUT");
            }
            let slice = deadline
                .duration_since(now)
                .min(Duration::from_millis(50));
            match rx.recv_timeout(slice) {
                Ok(Ok(addrs)) => return Ok(addrs),
                Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("HOST_DNS_RESOLVE_FAILED");
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    fn request_stage1_tcp_bind(&self, ip: Ipv4Addr, port: u16) -> Option<TcpListener> {
        let mut guard = self
            .stage1_helper_sock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let sock = guard.as_ref()?;
        let oct = ip.octets();
        let pb = port.to_be_bytes();
        let req = [b'B', oct[0], oct[1], oct[2], oct[3], pb[0], pb[1]];

        if crate::runtime::linux::net::send_seqpacket_bytes(sock.as_raw_fd(), &req).is_err() {
            guard.take();
            return None;
        }
        if self.shutdown.wait_readable_timeout(sock, 2000) != WaitOutcome::Ready {
            // Invalidate the helper socket on timeout so a late Stage 1 reply can never desync
            // a subsequent (ip, port) dynamic bind onto the wrong listener.
            guard.take();
            return None;
        }
        let mut fds = match crate::runtime::linux::net::recv_seqpacket_fds(sock.as_raw_fd(), 1) {
            Ok(f) => f,
            Err(_) => {
                guard.take();
                return None;
            }
        };
        let owned_fd = fds.pop()?;
        Some(TcpListener::from(owned_fd))
    }

    fn record_block(&self, caller_cli: &str, target: &str, reason: &'static str) {
        self.blocked_reqs.fetch_add(1, Ordering::Relaxed);
        metrics::counter!(
            "rsandbox_net_gateway_events_total",
            "action" => "block",
            "reason" => reason
        )
        .increment(1);
        tracing::warn!(
            caller_cli = %caller_cli,
            target = %target,
            reason = %reason,
            "net gateway blocked outbound request"
        );
        self.push_event(NetAuditEvent {
            caller_cli: caller_cli.to_string(),
            target: target.to_string(),
            allowed: false,
            reason: Some(reason.to_string()),
        });
    }

    fn push_event(&self, ev: NetAuditEvent) {
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if events.len() < 128 {
            events.push(ev);
        }
    }
}

#[cfg(target_os = "linux")]
fn rule_permits_l7(rule: &NetRule, allowed_l7: AllowedL7) -> bool {
    match allowed_l7 {
        AllowedL7::AnyTcp => rule.allows_raw_tcp(),
        AllowedL7::HttpOnly => rule.allows_raw_tcp() || rule.allows_http(),
        AllowedL7::HttpsOnly => rule.allows_raw_tcp() || rule.allows_https(),
        AllowedL7::HttpOrHttps => {
            rule.allows_raw_tcp() || (rule.allows_http() && rule.allows_https())
        }
    }
}

/// Maps index `0..64516` bijectively onto `127.88.<0..253>.<1..254>` with zero collisions.
pub fn allocate_synthetic_loopback_ip(idx: u32) -> Option<std::net::Ipv4Addr> {
    if idx >= 254 * 254 {
        return None;
    }
    let hi = (idx / 254) as u8;
    let lo = ((idx % 254) + 1) as u8;
    Some(std::net::Ipv4Addr::new(127, 88, hi, lo))
}

#[cfg(target_os = "linux")]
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
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut toks = line.split_whitespace();
            if let Some(ip_str) = toks.next()
                && let Ok(ip) = ip_str.parse::<IpAddr>()
            {
                for name in toks {
                    map.entry(name.to_ascii_lowercase()).or_insert(ip);
                }
            }
        }
    }
    map
}
