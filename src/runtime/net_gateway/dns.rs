#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::caller_id::SocketProto;
#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::{
    PerCliNetFirewall, ShutdownSignal, WaitOutcome, extract_v4,
};
#[cfg(target_os = "linux")]
use std::io::{ErrorKind, Read};
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const QTYPE_A: u16 = 1;
#[cfg(target_os = "linux")]
const QCLASS_IN: u16 = 1;

#[cfg(target_os = "linux")]
pub fn run_udp_dns_loop(
    sock: UdpSocket,
    firewall: Arc<PerCliNetFirewall>,
    shutdown: Arc<ShutdownSignal>,
) {
    let _ = sock.set_nonblocking(true);
    let local_addr = sock
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::new(127, 0, 0, 53), 53)));
    let mut buf = [0u8; 1500];
    while shutdown.wait_readable(&sock) {
        loop {
            if shutdown.is_stopped() {
                return;
            }
            match sock.recv_from(&mut buf) {
                Ok((n, src_addr)) => {
                    if let Some(reply) =
                        handle_dns_packet(&buf[..n], src_addr, local_addr, SocketProto::Udp, &firewall)
                    {
                        let _ = sock.send_to(&reply, src_addr);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    if shutdown.is_stopped() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                    break;
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn read_exact_with_shutdown(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    shutdown: &ShutdownSignal,
) -> bool {
    let mut off = 0usize;
    while off < buf.len() {
        let now = Instant::now();
        if now >= deadline || shutdown.is_stopped() {
            return false;
        }
        let rem_ms = deadline.duration_since(now).as_millis().min(u16::MAX as u128) as u16;
        if shutdown.wait_readable_timeout(stream, rem_ms.max(1)) != WaitOutcome::Ready {
            return false;
        }
        match stream.read(&mut buf[off..]) {
            Ok(0) => return false,
            Ok(n) => off += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

#[cfg(target_os = "linux")]
fn handle_tcp_dns_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    firewall: &Arc<PerCliNetFirewall>,
    shutdown: &ShutdownSignal,
) {
    let _ = stream.set_nonblocking(true);
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut len_buf = [0u8; 2];
    if !read_exact_with_shutdown(&mut stream, &mut len_buf, deadline, shutdown) {
        return;
    }
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 4096 {
        return;
    }
    let mut pkt = vec![0u8; msg_len];
    if read_exact_with_shutdown(&mut stream, &mut pkt, deadline, shutdown)
        && let Some(reply) =
            handle_dns_packet(&pkt, peer_addr, local_addr, SocketProto::Tcp, firewall)
    {
        let rlen = (reply.len() as u16).to_be_bytes();
        let write_deadline = Instant::now() + Duration::from_secs(2);
        let _ = shutdown.write_all_deadline(&mut stream, &rlen, write_deadline)
            && shutdown.write_all_deadline(&mut stream, &reply, write_deadline);
    }
}

#[cfg(target_os = "linux")]
pub fn run_tcp_dns_loop(
    listener: TcpListener,
    firewall: Arc<PerCliNetFirewall>,
    shutdown: Arc<ShutdownSignal>,
) {
    let _ = listener.set_nonblocking(true);
    let default_local = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::new(127, 0, 0, 53), 53)));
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
                Ok((stream, peer_addr)) => {
                    let Some(slot_guard) = firewall.try_acquire_gateway_slot() else {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    };
                    let local_addr = stream.local_addr().unwrap_or(default_local);
                    let fw = Arc::clone(&firewall);
                    let sd = Arc::clone(&shutdown);
                    if let Ok(h) = std::thread::Builder::new()
                        .name("rsbx-dns-tcp-conn".to_string())
                        .spawn(move || {
                            let _slot = slot_guard;
                            handle_tcp_dns_client(stream, peer_addr, local_addr, &fw, &sd);
                        })
                    {
                        conn_handles.push(h);
                        if conn_handles.len() >= 64 {
                            conn_handles.retain(|h| !h.is_finished());
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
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
fn handle_dns_packet(
    pkt: &[u8],
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    proto: SocketProto,
    firewall: &Arc<PerCliNetFirewall>,
) -> Option<Vec<u8>> {
    if pkt.len() < 12 {
        return None;
    }
    let tx_id = [pkt[0], pkt[1]];
    let req_flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rd = req_flags & 0x0100;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return Some(build_empty_dns_response(tx_id, rd, 1, &[])); // FORMERR (RFC 1035 RCODE=1)
    }

    let (qname, qtype, qclass, qend) = parse_first_question(pkt)?;
    let question_slice = &pkt[12..qend];

    let peer_v4 = extract_v4(peer_addr);
    let local_v4 = extract_v4(local_addr);
    let allocate_a_record = qtype == QTYPE_A && qclass == QCLASS_IN;

    match firewall.authorize_dns_and_allocate_synthetic_ip(
        proto,
        peer_v4,
        peer_addr.port(),
        local_v4,
        local_addr.port(),
        &qname,
        allocate_a_record,
    ) {
        Some(Some(synthetic_ip)) => {
            Some(build_a_dns_response(tx_id, rd, question_slice, synthetic_ip))
        }
        Some(None) => {
            // Return NOERROR with ANCOUNT=0 (NODATA) for authorized AAAA/non-A queries without
            // allocating synthetic IPv4 addresses or spawning TCP listeners.
            Some(build_empty_dns_response(tx_id, rd, 0, question_slice))
        }
        None => Some(build_empty_dns_response(tx_id, rd, 5, question_slice)), // REFUSED
    }
}

#[cfg(target_os = "linux")]
fn parse_first_question(pkt: &[u8]) -> Option<(String, u16, u16, usize)> {
    let mut idx = 12usize;
    let mut qname = String::with_capacity(64);
    loop {
        if idx >= pkt.len() {
            return None;
        }
        let len = pkt[idx] as usize;
        idx += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || idx + len > pkt.len() {
            return None;
        }
        let raw_label = &pkt[idx..idx + len];
        if raw_label
            .iter()
            .any(|&b| b == b'.' || b <= 0x20 || b >= 0x7f)
        {
            return None;
        }
        let label = std::str::from_utf8(raw_label).ok()?;
        let next_len = qname.len() + usize::from(!qname.is_empty()) + label.len();
        if next_len > 253 {
            return None;
        }
        if !qname.is_empty() {
            qname.push('.');
        }
        qname.push_str(label);
        idx += len;
    }
    qname.make_ascii_lowercase();
    if idx + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
    let qclass = u16::from_be_bytes([pkt[idx + 2], pkt[idx + 3]]);
    idx += 4;
    Some((qname, qtype, qclass, idx))
}

#[cfg(target_os = "linux")]
fn build_empty_dns_response(tx_id: [u8; 2], rd: u16, rcode: u16, question: &[u8]) -> Vec<u8> {
    let flags: u16 = 0x8000 | rd | 0x0080 | (rcode & 0x000F);
    let qdcount: u16 = if question.is_empty() { 0 } else { 1 };
    let mut out = Vec::with_capacity(12 + question.len());
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qdcount.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);
    out
}

#[cfg(target_os = "linux")]
fn build_a_dns_response(
    tx_id: [u8; 2],
    rd: u16,
    question: &[u8],
    ip: Ipv4Addr,
) -> Vec<u8> {
    let flags: u16 = 0x8000 | 0x0400 | rd | 0x0080;
    let mut out = Vec::with_capacity(12 + question.len() + 16);
    out.extend_from_slice(&tx_id);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);

    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&30u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}
