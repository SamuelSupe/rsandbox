#[cfg(target_os = "linux")]
mod imp {
    use crate::runtime::net_gateway::caller_id::SocketProto;
    use crate::runtime::net_gateway::proxy::{read_exact_deadline, run_tcp_accept_loop};
    use crate::runtime::net_gateway::{PerCliNetFirewall, ShutdownSignal, extract_v4};
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const QTYPE_A: u16 = 1;
    const QCLASS_IN: u16 = 1;

    pub fn run_udp_dns_loop(sock: UdpSocket, firewall: Arc<PerCliNetFirewall>, shutdown: Arc<ShutdownSignal>) {
        let _ = sock.set_nonblocking(true);
        let local_addr = sock.local_addr().unwrap_or_else(|_| SocketAddr::from((Ipv4Addr::new(127, 0, 0, 53), 53)));
        let mut buf = [0u8; 1500];
        while shutdown.wait_readable(&sock) {
            loop {
                if shutdown.is_stopped() { return; }
                match sock.recv_from(&mut buf) {
                    Ok((n, src)) => {
                        if let Some(reply) = handle_dns_packet(&buf[..n], src, local_addr, SocketProto::Udp, &firewall) {
                            let _ = sock.send_to(&reply, src);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if shutdown.is_stopped() { return; }
                        std::thread::sleep(Duration::from_millis(10));
                        break;
                    }
                }
            }
        }
    }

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
        if !read_exact_deadline(&mut stream, &mut len_buf, deadline, shutdown) { return; }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 || msg_len > 4096 { return; }
        let mut pkt = vec![0u8; msg_len];
        if read_exact_deadline(&mut stream, &mut pkt, deadline, shutdown)
            && let Some(reply) = handle_dns_packet(&pkt, peer_addr, local_addr, SocketProto::Tcp, firewall)
        {
            let rlen = (reply.len() as u16).to_be_bytes();
            let wd = Instant::now() + Duration::from_secs(2);
            let _ = shutdown.write_all_deadline(&mut stream, &rlen, wd)
                && shutdown.write_all_deadline(&mut stream, &reply, wd);
        }
    }

    pub fn run_tcp_dns_loop(listener: TcpListener, firewall: Arc<PerCliNetFirewall>, shutdown: Arc<ShutdownSignal>) {
        run_tcp_accept_loop(listener, firewall, shutdown, |s, p, l, fw, sd| {
            handle_tcp_dns_client(s, p, l, &fw, &sd);
        });
    }

    fn handle_dns_packet(
        pkt: &[u8],
        peer_addr: SocketAddr,
        local_addr: SocketAddr,
        proto: SocketProto,
        firewall: &Arc<PerCliNetFirewall>,
    ) -> Option<Vec<u8>> {
        if pkt.len() < 12 { return None; }
        let tx_id = [pkt[0], pkt[1]];
        let rd = u16::from_be_bytes([pkt[2], pkt[3]]) & 0x0100;
        if u16::from_be_bytes([pkt[4], pkt[5]]) == 0 {
            return Some(build_dns_response(tx_id, rd, 1, &[], None)); // FORMERR
        }
        let (qname, qtype, qclass, qend) = parse_first_question(pkt)?;
        let q_slice = &pkt[12..qend];
        let alloc_a = qtype == QTYPE_A && qclass == QCLASS_IN;
        match firewall.authorize_dns_and_allocate_synthetic_ip(
            proto, extract_v4(peer_addr), peer_addr.port(), extract_v4(local_addr), local_addr.port(), &qname, alloc_a,
        ) {
            Some(Some(ip)) => Some(build_dns_response(tx_id, rd, 0, q_slice, Some(ip))),
            Some(None) => Some(build_dns_response(tx_id, rd, 0, q_slice, None)), // NODATA
            None => Some(build_dns_response(tx_id, rd, 5, q_slice, None)),       // REFUSED
        }
    }

    fn parse_first_question(pkt: &[u8]) -> Option<(String, u16, u16, usize)> {
        let (mut idx, mut qname) = (12usize, String::with_capacity(64));
        loop {
            let len = *pkt.get(idx)? as usize;
            idx += 1;
            if len == 0 { break; }
            if (len & 0xC0) != 0 || idx + len > pkt.len() { return None; }
            let raw = &pkt[idx..idx + len];
            if raw.iter().any(|&b| b == b'.' || b <= 0x20 || b >= 0x7f) { return None; }
            let label = std::str::from_utf8(raw).ok()?;
            if qname.len() + usize::from(!qname.is_empty()) + label.len() > 253 { return None; }
            if !qname.is_empty() { qname.push('.'); }
            qname.push_str(label);
            idx += len;
        }
        qname.make_ascii_lowercase();
        if idx + 4 > pkt.len() { return None; }
        let qtype = u16::from_be_bytes([pkt[idx], pkt[idx + 1]]);
        let qclass = u16::from_be_bytes([pkt[idx + 2], pkt[idx + 3]]);
        Some((qname, qtype, qclass, idx + 4))
    }

    fn build_dns_response(tx_id: [u8; 2], rd: u16, rcode: u16, question: &[u8], answer_ip: Option<Ipv4Addr>) -> Vec<u8> {
        let (flags, qdcount, ancount) = if answer_ip.is_some() {
            (0x8000 | 0x0400 | rd | 0x0080, 1u16, 1u16)
        } else {
            (0x8000 | rd | 0x0080 | (rcode & 0x000F), u16::from(!question.is_empty()), 0u16)
        };
        let mut out = Vec::with_capacity(12 + question.len() + if answer_ip.is_some() { 16 } else { 0 });
        out.extend_from_slice(&tx_id);
        for v in [flags, qdcount, ancount, 0u16, 0u16] { out.extend_from_slice(&v.to_be_bytes()); }
        out.extend_from_slice(question);
        if let Some(ip) = answer_ip {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&QTYPE_A.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&30u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        out
    }
}

#[cfg(target_os = "linux")]
pub use imp::{run_tcp_dns_loop, run_udp_dns_loop};
