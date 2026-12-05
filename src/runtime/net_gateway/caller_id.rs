#[cfg(target_os = "linux")]
use crate::config::CliNetBinding;
#[cfg(target_os = "linux")]
use crate::image::sha256_file;
#[cfg(target_os = "linux")]
use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::os::unix::fs::MetadataExt;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketProto {
    Tcp,
    Udp,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub enum CallerCheckResult {
    Authorized {
        cli_path: String,
        binding: Arc<CliNetBinding>,
    },
    Unbound {
        caller_label: String,
    },
    Tampered {
        caller_label: String,
        reason: &'static str,
    },
    UnresolvedSocket,
}

#[cfg(target_os = "linux")]
pub struct CallerVerifier {
    stage2_host_pid: i32,
    bindings: BTreeMap<String, Arc<CliNetBinding>>,
    inode_index: HashMap<(u64, u64), String>,
    digest_cache: Mutex<HashMap<(u64, u64), String>>,
}

#[cfg(target_os = "linux")]
impl CallerVerifier {
    pub fn new(
        stage2_host_pid: i32,
        sealed_bins_dir: &Path,
        bindings: BTreeMap<String, CliNetBinding>,
    ) -> Self {
        let mut inode_index = HashMap::new();
        for cli_path in bindings.keys() {
            let rel = cli_path.trim_start_matches('/');
            let sealed_file = sealed_bins_dir.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&sealed_file) {
                inode_index.insert((meta.dev(), meta.ino()), cli_path.clone());
            }
        }
        let bindings = bindings
            .into_iter()
            .map(|(k, v)| (k, Arc::new(v)))
            .collect();
        Self {
            stage2_host_pid,
            bindings,
            inode_index,
            digest_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn verify_caller(
        &self,
        proto: SocketProto,
        peer_ip: Ipv4Addr,
        peer_port: u16,
        local_ip: Ipv4Addr,
        local_port: u16,
    ) -> CallerCheckResult {
        let mut sock_inode = None;
        for attempt in 0..3 {
            if let Some(ino) = find_socket_inode_in_netns(
                self.stage2_host_pid,
                proto,
                peer_ip,
                peer_port,
                local_ip,
                local_port,
            ) {
                sock_inode = Some(ino);
                break;
            }
            if attempt < 2 {
                std::thread::yield_now();
            }
        }

        let Some(inode) = sock_inode else {
            return CallerCheckResult::UnresolvedSocket;
        };

        let sandbox_pids = collect_sandbox_pids(self.stage2_host_pid);
        let socket_link = format!("socket:[{inode}]");
        let mut owner_pids = Vec::new();
        let mut denied_pid: Option<i32> = None;
        for pid in sandbox_pids {
            match pid_holds_socket_fast(pid, socket_link.as_bytes()) {
                FdScanResult::HoldsSocket => owner_pids.push(pid),
                FdScanResult::NotHeld => {}
                FdScanResult::AccessDenied => {
                    denied_pid.get_or_insert(pid);
                }
            }
        }
        // Fail closed whenever ANY live sandbox process denies `/proc/<pid>/fd` inspection
        // (e.g. non-dumpable process trying to hide socket co-ownership from rootless supervisor).
        if let Some(dpid) = denied_pid {
            return CallerCheckResult::Tampered {
                caller_label: describe_pid(dpid),
                reason: "CLI_PROC_FD_UNREADABLE",
            };
        }

        let Some(&caller_pid) = owner_pids.first() else {
            return CallerCheckResult::UnresolvedSocket;
        };

        let primary = self.verify_single_pid(caller_pid);
        if let CallerCheckResult::Authorized { ref cli_path, .. } = primary {
            for &extra_pid in &owner_pids[1..] {
                match self.verify_single_pid(extra_pid) {
                    CallerCheckResult::Authorized {
                        cli_path: other_cli,
                        ..
                    } if &other_cli == cli_path => {}
                    CallerCheckResult::Tampered {
                        caller_label,
                        reason,
                    } => {
                        return CallerCheckResult::Tampered {
                            caller_label,
                            reason,
                        };
                    }
                    other => {
                        let label = match other {
                            CallerCheckResult::Unbound { caller_label } => caller_label,
                            _ => describe_pid(extra_pid),
                        };
                        return CallerCheckResult::Unbound {
                            caller_label: label,
                        };
                    }
                }
            }
        }
        primary
    }

    fn verify_single_pid(&self, pid: i32) -> CallerCheckResult {
        let exe_proc_path = PathBuf::from(format!("/proc/{pid}/exe"));
        let Ok(exe_meta) = fs::metadata(&exe_proc_path) else {
            return CallerCheckResult::UnresolvedSocket;
        };
        let dev_ino = (exe_meta.dev(), exe_meta.ino());

        let (matched_cli_path, verified_in_sandbox) = if let Some(cli) = self.inode_index.get(&dev_ino)
        {
            (Some(cli.clone()), false)
        } else {
            let mut found = None;
            for cli_path in self.bindings.keys() {
                let in_root = PathBuf::from(format!("/proc/{pid}/root{cli_path}"));
                if let Ok(m) = fs::symlink_metadata(&in_root)
                    && (m.dev(), m.ino()) == dev_ino
                {
                    found = Some(cli_path.clone());
                    break;
                }
            }
            (found, true)
        };

        let Some(cli_path) = matched_cli_path else {
            return CallerCheckResult::Unbound {
                caller_label: describe_pid(pid),
            };
        };

        if !verified_in_sandbox {
            let canonical_in_sandbox = PathBuf::from(format!("/proc/{pid}/root{cli_path}"));
            match fs::symlink_metadata(&canonical_in_sandbox) {
                Ok(m) if (m.dev(), m.ino()) == dev_ino => {}
                _ => {
                    return CallerCheckResult::Unbound {
                        caller_label: describe_pid(pid),
                    };
                }
            }
        }

        let Some(binding) = self.bindings.get(&cli_path) else {
            return CallerCheckResult::Unbound {
                caller_label: describe_pid(pid),
            };
        };

        let cached_sha = {
            let guard = self.digest_cache.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&dev_ino).cloned()
        };
        let actual_sha = if let Some(digest) = cached_sha {
            digest
        } else {
            // Fail closed: ALWAYS hash the actual executing `/proc/{pid}/exe` binary (never fall
            // back to host `sealed_bins_dir` which could mask an unreadable/unlinked process image).
            match sha256_file(&exe_proc_path) {
                Ok(digest) => {
                    self.digest_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(dev_ino, digest.clone());
                    digest
                }
                Err(_) => {
                    return CallerCheckResult::Tampered {
                        caller_label: cli_path,
                        reason: "CLI_EXE_UNREADABLE",
                    };
                }
            }
        };

        if actual_sha != binding.sha256 {
            return CallerCheckResult::Tampered {
                caller_label: cli_path,
                reason: "CLI_SHA256_MISMATCH",
            };
        }

        if let Some(expected_applet) = &binding.verify_argv0 {
            match read_argv0_basename(pid) {
                Some(ref actual) if actual == expected_applet => {}
                _ => {
                    return CallerCheckResult::Tampered {
                        caller_label: cli_path,
                        reason: "CLI_ARGV0_MISMATCH",
                    };
                }
            }
        }

        if let Some(tamper_reason) = check_process_tampering(pid) {
            return CallerCheckResult::Tampered {
                caller_label: cli_path,
                reason: tamper_reason,
            };
        }

        CallerCheckResult::Authorized {
            cli_path,
            binding: Arc::clone(binding),
        }
    }
}

#[cfg(target_os = "linux")]
#[inline]
fn encode_u32_hex_upper(v: u32) -> [u8; 8] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = [0u8; 8];
    for (i, slot) in out.iter_mut().enumerate() {
        let shift = (7 - i) * 4;
        *slot = HEX[((v >> shift) & 0xF) as usize];
    }
    out
}

#[cfg(target_os = "linux")]
#[inline]
fn ipv4_proc_hex_bytes(ip: Ipv4Addr) -> [u8; 8] {
    encode_u32_hex_upper(u32::from_ne_bytes(ip.octets()))
}

#[cfg(target_os = "linux")]
#[inline]
fn matches_v6_for_v4(v6_hex: &str, v4_hex: &[u8; 8], allow_unspecified: bool) -> bool {
    let b = v6_hex.as_bytes();
    if b.len() != 32 {
        return false;
    }
    if allow_unspecified && b == b"00000000000000000000000000000000" {
        return true;
    }
    // IPv4-mapped IPv6 address (::ffff:a.b.c.d) in Linux `/proc/net/{tcp6,udp6}` host-order words.
    let v4_mapped_word = encode_u32_hex_upper(u32::from_ne_bytes([0x00, 0x00, 0xFF, 0xFF]));
    if &b[..16] == b"0000000000000000"
        && b[16..24].eq_ignore_ascii_case(&v4_mapped_word)
        && b[24..32].eq_ignore_ascii_case(v4_hex)
    {
        return true;
    }
    // IPv6 loopback `::1` when matching `127.0.0.1`
    let loopback_v4_hex = ipv4_proc_hex_bytes(Ipv4Addr::LOCALHOST);
    let v6_lo_word = encode_u32_hex_upper(u32::from_ne_bytes([0x00, 0x00, 0x00, 0x01]));
    v4_hex.eq_ignore_ascii_case(&loopback_v4_hex)
        && &b[..24] == b"000000000000000000000000"
        && b[24..32].eq_ignore_ascii_case(&v6_lo_word)
}

#[cfg(target_os = "linux")]
fn is_valid_client_tcp_state(st: &str) -> bool {
    // 01=ESTABLISHED, 04=FIN_WAIT1, 05=FIN_WAIT2, 08=CLOSE_WAIT (excludes LISTEN/TIME_WAIT/etc.)
    matches!(st, "01" | "04" | "05" | "08")
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn scan_proc_net_table(
    path: &str,
    is_v6: bool,
    proto: SocketProto,
    peer_ip_hex: &[u8; 8],
    peer_port_hex: &str,
    local_ip_hex: &[u8; 8],
    local_port_hex: &str,
) -> Option<u64> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(local_addr) = cols.nth(1) else {
            continue;
        };
        let Some(rem_addr) = cols.next() else {
            continue;
        };
        let Some(st) = cols.next() else {
            continue;
        };
        let Some((l_ip, l_port)) = local_addr.split_once(':') else {
            continue;
        };
        let Some((r_ip, r_port)) = rem_addr.split_once(':') else {
            continue;
        };
        if !l_port.eq_ignore_ascii_case(peer_port_hex) {
            continue;
        }
        let match_ip = |raw: &str, expected: &[u8; 8], allow_unspec: bool| -> bool {
            if is_v6 {
                matches_v6_for_v4(raw, expected, allow_unspec)
            } else {
                raw.as_bytes().eq_ignore_ascii_case(expected)
                    || (allow_unspec && raw == "00000000")
            }
        };
        let tuple_match = match proto {
            SocketProto::Tcp => {
                is_valid_client_tcp_state(st)
                    && match_ip(l_ip, peer_ip_hex, false)
                    && match_ip(r_ip, local_ip_hex, false)
                    && r_port.eq_ignore_ascii_case(local_port_hex)
            }
            SocketProto::Udp => {
                let local_ok = match_ip(l_ip, peer_ip_hex, true);
                let rem_unspec = if is_v6 {
                    r_ip == "00000000000000000000000000000000" && r_port == "0000"
                } else {
                    r_ip == "00000000" && r_port == "0000"
                };
                let rem_ok = rem_unspec
                    || (match_ip(r_ip, local_ip_hex, false)
                        && r_port.eq_ignore_ascii_case(local_port_hex));
                local_ok && rem_ok
            }
        };
        if tuple_match
            && let Some(ino_str) = cols.nth(5)
            && let Ok(ino) = ino_str.parse::<u64>()
            && ino > 0
        {
            return Some(ino);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_socket_inode_in_netns(
    netns_pid: i32,
    proto: SocketProto,
    peer_ip: Ipv4Addr,
    peer_port: u16,
    local_ip: Ipv4Addr,
    local_port: u16,
) -> Option<u64> {
    let peer_ip_hex = ipv4_proc_hex_bytes(peer_ip);
    let peer_port_hex = format!("{peer_port:04X}");
    let local_ip_hex = ipv4_proc_hex_bytes(local_ip);
    let local_port_hex = format!("{local_port:04X}");

    let (v4_table, v6_table) = match proto {
        SocketProto::Tcp => ("tcp", "tcp6"),
        SocketProto::Udp => ("udp", "udp6"),
    };

    if let Some(ino) = scan_proc_net_table(
        &format!("/proc/{netns_pid}/net/{v4_table}"),
        false,
        proto,
        &peer_ip_hex,
        &peer_port_hex,
        &local_ip_hex,
        &local_port_hex,
    ) {
        return Some(ino);
    }
    scan_proc_net_table(
        &format!("/proc/{netns_pid}/net/{v6_table}"),
        true,
        proto,
        &peer_ip_hex,
        &peer_port_hex,
        &local_ip_hex,
        &local_port_hex,
    )
}

#[cfg(target_os = "linux")]
fn collect_sandbox_pids(root_pid: i32) -> Vec<i32> {
    let mut visited = BTreeSet::new();
    // Iterate until fixed-point (capped at 3 sweeps) so a child process reparented to PID 1
    // (`root_pid`) mid-traversal cannot slip past the first walk.
    for _pass in 0..3 {
        let prev_len = visited.len();
        let mut queue: Vec<i32> = if visited.is_empty() {
            vec![root_pid]
        } else {
            visited.iter().copied().collect()
        };
        let mut seen_this_pass = BTreeSet::new();
        while let Some(pid) = queue.pop() {
            if !seen_this_pass.insert(pid) {
                continue;
            }
            visited.insert(pid);
            let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else {
                continue;
            };
            for tid_entry in tasks.flatten() {
                if let Ok(children_raw) = fs::read_to_string(tid_entry.path().join("children")) {
                    for tok in children_raw.split_whitespace() {
                        if let Ok(child_pid) = tok.parse::<i32>()
                            && !seen_this_pass.contains(&child_pid)
                        {
                            queue.push(child_pid);
                        }
                    }
                }
            }
        }
        if visited.len() == prev_len && prev_len > 0 {
            break;
        }
    }
    visited.into_iter().collect()
}

#[cfg(target_os = "linux")]
enum FdScanResult {
    HoldsSocket,
    NotHeld,
    AccessDenied,
}

/// Single-open, zero-per-FD-allocation `opendir` + `readdir` + `readlinkat` scan over `/proc/<pid>/fd`.
/// Distinguishes `EACCES`/`EPERM` (non-dumpable or tampered process -> fail closed) from `ENOENT`/`ESRCH`
/// (normal short-lived process exit).
#[cfg(target_os = "linux")]
fn pid_holds_socket_fast(pid: i32, expected_target: &[u8]) -> FdScanResult {
    let Ok(c_path) = CString::new(format!("/proc/{pid}/fd")) else {
        return FdScanResult::NotHeld;
    };
    let dirp = unsafe { libc::opendir(c_path.as_ptr()) };
    if dirp.is_null() {
        return match std::io::Error::last_os_error().raw_os_error() {
            Some(libc::EACCES) | Some(libc::EPERM) => FdScanResult::AccessDenied,
            _ => FdScanResult::NotHeld,
        };
    }
    let dir_fd = unsafe { libc::dirfd(dirp) };
    let mut found = false;
    let mut link_buf = [0u8; 64];
    if dir_fd >= 0 {
        loop {
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            let d_name = unsafe { (*ent).d_name.as_ptr() };
            let first = unsafe { *d_name as u8 };
            if first == b'.' {
                continue;
            }
            let n = unsafe {
                libc::readlinkat(
                    dir_fd,
                    d_name,
                    link_buf.as_mut_ptr() as *mut libc::c_char,
                    link_buf.len(),
                )
            };
            if n > 0 && &link_buf[..n as usize] == expected_target {
                found = true;
                break;
            }
            if n < 0
                && matches!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EACCES) | Some(libc::EPERM)
                )
            {
                unsafe {
                    libc::closedir(dirp);
                }
                return FdScanResult::AccessDenied;
            }
        }
    }
    unsafe {
        libc::closedir(dirp);
    }
    if found {
        FdScanResult::HoldsSocket
    } else {
        FdScanResult::NotHeld
    }
}

#[cfg(target_os = "linux")]
fn read_argv0_basename(pid: i32) -> Option<String> {
    let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let first = bytes.split(|&b| b == 0).next()?;
    let s = std::str::from_utf8(first).ok()?;
    let base = s.rsplit('/').next().unwrap_or(s);
    Some(base.to_string())
}

#[cfg(target_os = "linux")]
fn check_process_tampering(pid: i32) -> Option<&'static str> {
    const MAX_PROC_ENVIRON_BYTES: usize = 1024 * 1024;
    const LOCKED_RO_LIB_PREFIXES: &[&str] = &[
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/usr/local/lib64",
    ];

    // Fail closed if `/proc/{pid}/environ` or `/proc/{pid}/maps` cannot be inspected.
    let Ok(env_file) = fs::File::open(format!("/proc/{pid}/environ")) else {
        return Some("CLI_PROC_UNREADABLE");
    };
    let Ok(env_bytes) = crate::util::read_bounded_bytes(
        env_file,
        MAX_PROC_ENVIRON_BYTES,
        "/proc/pid/environ",
    ) else {
        return Some("CLI_PROC_UNREADABLE");
    };
    for kv in env_bytes.split(|&b| b == 0) {
        if kv.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(kv);
        let Some((key, val)) = s.split_once('=') else {
            continue;
        };
        if key == "LD_PRELOAD" || key == "LD_AUDIT" {
            if !val.is_empty() {
                return Some("CLI_TAMPERED_LD_PRELOAD");
            }
        } else if key == "LD_LIBRARY_PATH" {
            // Strict allowlist: only locked read-only system library dirs are permitted so
            // `--writable-rootfs` guests cannot load rogue `.so` from `/opt`, `/root`, `/etc`, etc.
            let suspicious = val.split(':').any(|seg| {
                let norm = seg.trim_end_matches('/');
                norm.is_empty()
                    || !norm.starts_with('/')
                    || norm.split('/').any(|c| c == "." || c == "..")
                    || !LOCKED_RO_LIB_PREFIXES.iter().any(|p| {
                        norm == *p
                            || norm
                                .strip_prefix(p)
                                .is_some_and(|rest| rest.starts_with('/'))
                    })
            });
            if suspicious {
                return Some("CLI_TAMPERED_LD_LIBRARY_PATH");
            }
        } else if crate::runtime::is_forbidden_cli_bound_env_key(key) && !val.is_empty() {
            return Some("CLI_TAMPERED_LD_ENV");
        }
    }

    let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return Some("CLI_PROC_UNREADABLE");
    };
    for line in maps.lines() {
        // /proc/pid/maps has 5 whitespace-separated fields followed by optional path (which may contain spaces).
        let mut fields = line.split_whitespace();
        let Some(addr_range) = fields.next() else {
            continue;
        };
        let Some(perms) = fields.next() else {
            continue;
        };
        if !perms.contains('x') {
            continue;
        }
        // Reject ANY simultaneously writable+executable (`rwx`) mapping (shellcode/mprotect pivot).
        if perms.contains('w') {
            return Some("CLI_TAMPERED_RWX_MAPPING");
        }
        // Extract the optional 6th column (pathname, preserving any internal spaces).
        let mut rest = line.trim_start();
        let mut has_path = true;
        for _ in 0..5 {
            match rest.find(char::is_whitespace) {
                Some(ws) => rest = rest[ws..].trim_start(),
                None => {
                    has_path = false;
                    break;
                }
            }
        }
        let mapped_path = if has_path { rest } else { "" };
        if mapped_path.is_empty()
            || mapped_path == "[heap]"
            || mapped_path == "[stack]"
            || mapped_path.starts_with("[anon:")
        {
            return Some("CLI_TAMPERED_ANON_EXEC_MAPPING");
        }
        if mapped_path == "[vdso]" || mapped_path == "[vsyscall]" {
            continue;
        }
        if mapped_path.starts_with("/workspace/")
            || mapped_path == "/workspace"
            || mapped_path.starts_with("/tmp/")
            || mapped_path.starts_with("/data/")
            || mapped_path.starts_with("/dev/shm/")
            || mapped_path.starts_with("/var/tmp/")
            || mapped_path.starts_with("/memfd:")
            || mapped_path.ends_with(" (deleted)")
            || mapped_path.contains("/workspace/")
            || mapped_path.contains("/upper/")
        {
            return Some("CLI_TAMPERED_WRITABLE_SHARED_OBJECT");
        }
        // When `/proc/{pid}/map_files/{addr}` is inspectable (privileged host or same userns),
        // enforce kernel-verified `ST_RDONLY` on every file-backed executable mapping (catches
        // VFS `--writable-rootfs` `.so` hijacks under arbitrary directories like `/opt` or `/root`).
        let map_file = format!("/proc/{pid}/map_files/{addr_range}");
        if let Ok(vfs) = nix::sys::statvfs::statvfs(map_file.as_str())
            && !vfs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY)
        {
            return Some("CLI_TAMPERED_WRITABLE_SHARED_OBJECT");
        }
    }

    None
}

#[cfg(target_os = "linux")]
fn describe_pid(pid: i32) -> String {
    if let Some(argv0) = read_argv0_basename(pid)
        && !argv0.is_empty()
    {
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            return format!("{}({argv0})", exe.display());
        }
        return argv0;
    }
    fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| format!("pid:{pid}"))
}
