use crate::error::{ErrorCode, Result, SandboxError};
use nix::cmsg_space;
use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg,
};
use std::io::{IoSlice, IoSliceMut};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Activates `lo` (`127.0.0.0/8`) inside the isolated `CLONE_NEWNET` via `SIOCSIFFLAGS`.
pub fn bring_up_loopback() -> Result<()> {
    unsafe {
        let sock = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!(
                    "socket(AF_INET) for loopback failed: {}",
                    std::io::Error::last_os_error()
                ),
            ));
        }

        let mut ifr: libc::ifreq = std::mem::zeroed();
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;
        ifr.ifr_name[2] = 0;

        if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(sock);
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("ioctl(SIOCGIFFLAGS, lo) failed: {err}"),
            ));
        }

        ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;

        if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) < 0 {
            let err = std::io::Error::last_os_error();
            libc::close(sock);
            return Err(SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("ioctl(SIOCSIFFLAGS, lo UP) failed: {err}"),
            ));
        }

        libc::close(sock);
    }
    Ok(())
}

/// Binds DNS (`127.0.0.53:53` UDP+TCP), HTTP Proxy (`127.0.0.1:3128`), and SOCKS5h (`127.0.0.1:1080`)
/// inside the sandbox's `CLONE_NEWNET` and passes the 4 file descriptors via `SCM_RIGHTS` to Host Supervisor.
pub fn bind_and_pass_initial_gateway_sockets(seqpacket_fd: RawFd) -> Result<()> {
    let dns_udp = UdpSocket::bind("127.0.0.53:53").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("bind sandbox DNS UDP 127.0.0.53:53 failed: {e}"),
        )
    })?;
    let dns_tcp = TcpListener::bind("127.0.0.53:53").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("bind sandbox DNS TCP 127.0.0.53:53 failed: {e}"),
        )
    })?;
    let http_proxy = TcpListener::bind("127.0.0.1:3128").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("bind sandbox HTTP proxy 127.0.0.1:3128 failed: {e}"),
        )
    })?;
    let socks_proxy = TcpListener::bind("127.0.0.1:1080").map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("bind sandbox SOCKS5 proxy 127.0.0.1:1080 failed: {e}"),
        )
    })?;

    let fds = [
        dns_udp.as_raw_fd(),
        dns_tcp.as_raw_fd(),
        http_proxy.as_raw_fd(),
        socks_proxy.as_raw_fd(),
    ];
    send_seqpacket_fds(seqpacket_fd, b"INIT", &fds)?;
    // Dropping `dns_udp`, `dns_tcp`, `http_proxy`, `socks_proxy` closes Stage 1's copies immediately!
    Ok(())
}

pub fn recv_initial_gateway_sockets(
    seqpacket_fd: RawFd,
) -> Result<(UdpSocket, TcpListener, TcpListener, TcpListener)> {
    let mut fds = recv_seqpacket_fds(seqpacket_fd, 4)?;
    if fds.len() != 4 {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("expected 4 gateway socket FDs from Stage 1, got {}", fds.len()),
        ));
    }
    let mut it = fds.drain(..);
    Ok((
        UdpSocket::from(it.next().unwrap()),
        TcpListener::from(it.next().unwrap()),
        TcpListener::from(it.next().unwrap()),
        TcpListener::from(it.next().unwrap()),
    ))
}

/// Binds an ephemeral read-only Keychain HTTP listener (`127.0.0.2:0`, fallback `127.0.0.1:0`)
/// inside the sandbox network namespace and passes the socket FD to Host Supervisor via `SCM_RIGHTS`.
/// Returns the bound `http://<ip>:<port>` URL for `RSANDBOX_KEYCHAIN_URL`.
pub fn bind_and_pass_keychain_listener(seqpacket_fd: RawFd) -> Result<String> {
    let listener = TcpListener::bind("127.0.0.2:0")
        .or_else(|_| TcpListener::bind("127.0.0.1:0"))
        .map_err(|e| {
            SandboxError::new(
                ErrorCode::IsolationFailed,
                format!("bind sandbox keychain listener failed: {e}"),
            )
        })?;
    let addr = listener.local_addr().map_err(|e| {
        SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("keychain listener local_addr failed: {e}"),
        )
    })?;
    send_seqpacket_fds(seqpacket_fd, b"KC", &[listener.as_raw_fd()])?;
    // Dropping `listener` closes Stage 1's copy immediately; only Host Supervisor holds the FD.
    Ok(format!("http://{}:{}", addr.ip(), addr.port()))
}

pub fn recv_keychain_listener(seqpacket_fd: RawFd) -> Result<TcpListener> {
    let mut fds = recv_seqpacket_fds(seqpacket_fd, 1)?;
    if fds.len() != 1 {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!(
                "expected 1 keychain listener FD from Stage 1, got {}",
                fds.len()
            ),
        ));
    }
    Ok(TcpListener::from(fds.pop().unwrap()))
}

/// Services a single dynamic synthetic-IP bind request (`[b'B', ip0..3, port_hi, port_lo]`) inside Stage 1.
/// Returns `false` if the socket was closed by Host Supervisor.
pub fn handle_stage1_dynamic_bind(seqpacket_fd: RawFd) -> bool {
    let mut buf = [0u8; 16];
    let bytes = loop {
        let mut iov = [IoSliceMut::new(&mut buf)];
        match recvmsg::<()>(seqpacket_fd, &mut iov, None, MsgFlags::empty()) {
            Ok(m) => break m.bytes,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return false,
        }
    };
    if bytes == 0 {
        return false;
    }
    if bytes == 7 && buf[0] == b'B' {
        let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
        let port = u16::from_be_bytes([buf[5], buf[6]]);
        if let Ok(listener) = TcpListener::bind((ip, port)) {
            let _ = send_seqpacket_fds(seqpacket_fd, b"OK", &[listener.as_raw_fd()]);
        } else {
            let _ = send_seqpacket_bytes(seqpacket_fd, b"ER");
        }
    }
    true
}

pub fn send_seqpacket_bytes(fd: RawFd, payload: &[u8]) -> Result<()> {
    let iov = [IoSlice::new(payload)];
    loop {
        match sendmsg::<()>(fd, &iov, &[], MsgFlags::MSG_NOSIGNAL, None) {
            Ok(_) => return Ok(()),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("sendmsg(SOCK_SEQPACKET) failed: {e}"),
                ));
            }
        }
    }
}

pub fn send_seqpacket_fds(fd: RawFd, payload: &[u8], fds: &[RawFd]) -> Result<()> {
    let iov = [IoSlice::new(payload)];
    let cmsg = [ControlMessage::ScmRights(fds)];
    loop {
        match sendmsg::<()>(fd, &iov, &cmsg, MsgFlags::MSG_NOSIGNAL, None) {
            Ok(_) => return Ok(()),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("sendmsg(SCM_RIGHTS) failed: {e}"),
                ));
            }
        }
    }
}

pub fn recv_seqpacket_fds(fd: RawFd, max_fds: usize) -> Result<Vec<OwnedFd>> {
    let mut buf = [0u8; 32];
    let mut cmsg_buf = cmsg_space!([RawFd; 4]);
    let cap = max_fds.min(4);

    let mut iov = [IoSliceMut::new(&mut buf)];
    let msg = loop {
        match recvmsg::<()>(
            fd,
            &mut iov,
            Some(&mut cmsg_buf),
            MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(m) => break m,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::IsolationFailed,
                    format!("recvmsg(SCM_RIGHTS) failed: {e}"),
                ));
            }
        }
    };

    if msg.bytes == 0 {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            "unexpected EOF on Stage 1 netns socket helper",
        ));
    }

    let mut received = Vec::with_capacity(cap);
    if let Ok(cmsgs) = msg.cmsgs() {
        for cmsg in cmsgs {
            if let ControlMessageOwned::ScmRights(fds) = cmsg {
                for raw in fds {
                    // Wrap every received FD in OwnedFd immediately so none can ever leak on error.
                    received.push(unsafe { OwnedFd::from_raw_fd(raw) });
                }
            }
        }
    }
    if msg.flags.contains(MsgFlags::MSG_CTRUNC) {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            "SCM_RIGHTS control message truncated (MSG_CTRUNC)",
        ));
    }
    if received.len() > cap {
        return Err(SandboxError::new(
            ErrorCode::IsolationFailed,
            format!("received {} FDs exceeding expected max {cap}", received.len()),
        ));
    }
    Ok(received)
}
