use crate::runtime::linux::{LOCKED_RO_LIB_PREFIXES, unescape_mountinfo_path};
use std::io::{BufRead, BufReader, Read};
use std::net::Ipv4Addr;

pub const MAX_PROC_SMAPS_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketProto { Tcp, Udp }

/// Strict allowlist for file-backed executable memory mappings when `/proc/<pid>/map_files/<addr>`
/// is not kernel-inspectable (e.g. rootless userns `EACCES`). Rejects any deleted, relative,
/// traversal, or non-read-only-system path so `--writable-rootfs` guests cannot inject rogue `.so`.
pub fn is_allowed_cli_exec_mapping(mapped_path: &str, bound_cli_path: &str) -> bool {
    if matches!(mapped_path, "[vdso]" | "[vsyscall]") { return true; }
    const BLOCKED_PREFIXES: &[&str] = &["/workspace/", "/tmp/", "/data/", "/dev/shm/", "/var/tmp/", "/memfd:"];
    if !mapped_path.starts_with('/')
        || mapped_path.ends_with(" (deleted)")
        || mapped_path.contains('\0')
        || mapped_path == "/workspace"
        || mapped_path.split('/').any(|c| c == "." || c == "..")
        || BLOCKED_PREFIXES.iter().any(|p| mapped_path.starts_with(p))
        || mapped_path.contains("/workspace/")
        || mapped_path.contains("/upper/")
    {
        return false;
    }
    mapped_path == bound_cli_path
        || LOCKED_RO_LIB_PREFIXES.iter().any(|p| mapped_path.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
}

/// Checks `/proc/<pid>/mountinfo` to verify whether the topmost mount covering `mapped_path`
/// has the `ro` flag (either mount-level or superblock-level). Fails closed (`false`) if no
/// matching read-only mount exists.
pub fn is_mountinfo_path_readonly(mountinfo: &str, mapped_path: &str) -> bool {
    if !mapped_path.starts_with('/') { return false; }
    let norm_path = if mapped_path == "/" { "/" } else { mapped_path.trim_end_matches('/') };
    let mut best: Option<(usize, bool)> = None;
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else { continue };
        let mut pre_fields = pre.split(' ');
        let Some(raw_mp) = pre_fields.nth(4) else { continue };
        let Some(mnt_opts) = pre_fields.next() else { continue };
        let Some(super_opts) = post.split(' ').nth(2) else { continue };
        let mp = unescape_mountinfo_path(raw_mp);
        let norm_mp = if mp == "/" { "/" } else { mp.trim_end_matches('/') };
        let matches = norm_path == norm_mp
            || norm_mp == "/"
            || (norm_path.starts_with(norm_mp) && norm_path.as_bytes().get(norm_mp.len()) == Some(&b'/'));
        if !matches { continue; }
        let is_ro = mnt_opts.split(',').any(|o| o == "ro") || super_opts.split(',').any(|o| o == "ro");
        let len = norm_mp.len();
        if best.is_none_or(|(best_len, _)| len >= best_len) {
            best = Some((len, is_ro));
        }
    }
    best.is_some_and(|(_, is_ro)| is_ro)
}

/// Pure-Rust `/proc/<pid>/smaps` validator rejecting RWX, `MAP_SHARED` executable,
/// anonymous-executable, COW-modified file-backed executable VMAs (`Anonymous > 0` or `Swap > 0`),
/// and executable mappings outside read-only allowlisted paths.
/// Note: Linux reports `Private_Dirty > 0` with `Anonymous == 0` for clean, unmodified file-backed
/// pages whose underlying page-cache folio has not yet been written back (or lives on `tmpfs`).
/// Copy-on-Write writes into a `MAP_PRIVATE` executable VMA always convert the page to an
/// anonymous (or swapped-out anonymous) folio (`Anonymous > 0 || Swap > 0`).
pub fn check_smaps_exec_mappings(
    smaps: &str,
    bound_cli_path: &str,
    is_ro_mapping: impl FnMut(&str, &str) -> bool,
) -> Option<&'static str> {
    check_smaps_exec_mappings_reader(std::io::Cursor::new(smaps.as_bytes()), usize::MAX, bound_cli_path, is_ro_mapping)
}

/// Bounded streaming `/proc/<pid>/smaps` validator (prevents host OOM on VMA-dense guests).
/// Fails closed with `CLI_PROC_UNREADABLE` if the stream exceeds `max_bytes` or errors.
pub fn check_smaps_exec_mappings_reader<R: Read>(
    reader: R,
    max_bytes: usize,
    bound_cli_path: &str,
    mut is_ro_mapping: impl FnMut(&str, &str) -> bool,
) -> Option<&'static str> {
    let cap = (max_bytes as u64).saturating_add(1);
    let mut br = BufReader::with_capacity(16 * 1024, reader.take(cap));
    let mut line = String::with_capacity(256);
    let mut total_bytes: usize = 0;
    let mut in_checked_exec_vma = false;
    let mut saw_any_vma = false;
    loop {
        line.clear();
        let n = match br.read_line(&mut line) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => return Some("CLI_PROC_UNREADABLE"),
        };
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > max_bytes {
            return Some("CLI_PROC_UNREADABLE");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let mut fields = trimmed.split_whitespace();
        let Some(first) = fields.next() else { continue };
        let is_vma_header = !first.ends_with(':') && first.contains('-');
        if is_vma_header {
            saw_any_vma = true;
            in_checked_exec_vma = false;
            let Some(perms) = fields.next() else { continue };
            if !perms.contains('x') { continue; }
            if perms.contains('w') { return Some("CLI_TAMPERED_RWX_MAPPING"); }
            // Extract optional 6th column (pathname, preserving internal spaces).
            let mut rest = trimmed.trim_start();
            let mut has_path = true;
            for _ in 0..5 {
                match rest.find(char::is_whitespace) {
                    Some(ws) => rest = rest[ws..].trim_start(),
                    None => { has_path = false; break; }
                }
            }
            let mapped_path = if has_path { rest } else { "" };
            if mapped_path.is_empty() || matches!(mapped_path, "[heap]" | "[stack]") || mapped_path.starts_with("[anon:") {
                return Some("CLI_TAMPERED_ANON_EXEC_MAPPING");
            }
            if matches!(mapped_path, "[vdso]" | "[vsyscall]") { continue; }
            if perms.contains('s') { return Some("CLI_TAMPERED_DIRTY_EXEC_MAPPING"); }
            if !is_ro_mapping(first, mapped_path) || !is_allowed_cli_exec_mapping(mapped_path, bound_cli_path) {
                return Some("CLI_TAMPERED_WRITABLE_SHARED_OBJECT");
            }
            in_checked_exec_vma = true;
        } else if in_checked_exec_vma && matches!(first, "Anonymous:" | "Swap:") {
            let kb = fields.next().and_then(|v| v.parse::<u64>().ok()).unwrap_or(1);
            if kb > 0 { return Some("CLI_TAMPERED_DIRTY_EXEC_MAPPING"); }
        }
    }
    if !saw_any_vma { return Some("CLI_PROC_UNREADABLE"); }
    None
}

#[inline]
fn encode_u32_hex_upper(v: u32) -> [u8; 8] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    std::array::from_fn(|i| HEX[((v >> ((7 - i) * 4)) & 0xF) as usize])
}

#[inline]
fn ipv4_proc_hex_bytes(ip: Ipv4Addr) -> [u8; 8] { encode_u32_hex_upper(u32::from_ne_bytes(ip.octets())) }

#[inline]
fn matches_v6_for_v4(v6_hex: &str, v4_hex: &[u8; 8], allow_unspecified: bool) -> bool {
    let b = v6_hex.as_bytes();
    if b.len() != 32 { return false; }
    if allow_unspecified && b == b"00000000000000000000000000000000" { return true; }
    let v4_mapped_word = encode_u32_hex_upper(u32::from_ne_bytes([0x00, 0x00, 0xFF, 0xFF]));
    if &b[..16] == b"0000000000000000" && b[16..24].eq_ignore_ascii_case(&v4_mapped_word) && b[24..32].eq_ignore_ascii_case(v4_hex) {
        return true;
    }
    let loopback_v4_hex = ipv4_proc_hex_bytes(Ipv4Addr::LOCALHOST);
    let v6_lo_word = encode_u32_hex_upper(u32::from_ne_bytes([0x00, 0x00, 0x00, 0x01]));
    v4_hex.eq_ignore_ascii_case(&loopback_v4_hex) && &b[..24] == b"000000000000000000000000" && b[24..32].eq_ignore_ascii_case(&v6_lo_word)
}

/// Parses a `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` table and returns matching `(inode, specificity)`
/// entries (`specificity`: 2 = exact local+remote tuple, 1 = exact local IP, 0 = wildcard local IP).
pub fn parse_proc_net_matching_inodes(
    content: &str,
    is_v6: bool,
    proto: SocketProto,
    peer_ip: Ipv4Addr,
    peer_port: u16,
    local_ip: Ipv4Addr,
    local_port: u16,
) -> Vec<(u64, u8)> {
    let (peer_ip_hex, local_ip_hex) = (ipv4_proc_hex_bytes(peer_ip), ipv4_proc_hex_bytes(local_ip));
    let (peer_port_hex, local_port_hex) = (format!("{peer_port:04X}"), format!("{local_port:04X}"));
    let unspec_ip = if is_v6 { "00000000000000000000000000000000" } else { "00000000" };
    let match_ip_exact = |raw: &str, expected: &[u8; 8]| {
        if is_v6 { matches_v6_for_v4(raw, expected, false) } else { raw.as_bytes().eq_ignore_ascii_case(expected) }
    };
    let mut out = Vec::new();
    for line in content.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(local_addr), Some(rem_addr), Some(st)) = (cols.nth(1), cols.next(), cols.next()) else { continue; };
        let (Some((l_ip, l_port)), Some((r_ip, r_port))) = (local_addr.split_once(':'), rem_addr.split_once(':')) else { continue; };
        if !l_port.eq_ignore_ascii_case(&peer_port_hex) { continue; }
        let spec = match proto {
            SocketProto::Tcp => {
                if matches!(st, "01" | "04" | "05" | "08")
                    && match_ip_exact(l_ip, &peer_ip_hex)
                    && match_ip_exact(r_ip, &local_ip_hex)
                    && r_port.eq_ignore_ascii_case(&local_port_hex)
                {
                    Some(2u8)
                } else {
                    None
                }
            }
            SocketProto::Udp => {
                let l_exact = match_ip_exact(l_ip, &peer_ip_hex);
                let l_wild = !l_exact && l_ip == unspec_ip;
                if !l_exact && !l_wild {
                    None
                } else if match_ip_exact(r_ip, &local_ip_hex) && r_port.eq_ignore_ascii_case(&local_port_hex) {
                    Some(if l_exact { 2u8 } else { 1u8 })
                } else if r_ip == unspec_ip && r_port == "0000" {
                    Some(if l_exact { 1u8 } else { 0u8 })
                } else {
                    None
                }
            }
        };
        if let Some(s) = spec
            && let Some(ino_str) = cols.nth(5)
            && let Ok(ino) = ino_str.parse::<u64>()
            && ino > 0
        {
            out.push((ino, s));
        }
    }
    out
}

/// Orders candidate socket inodes by descending specificity (deduplicated) for fail-closed caller verification.
pub fn rank_candidate_socket_inodes(mut candidates: Vec<(u64, u8)>) -> Vec<u64> {
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut out = Vec::with_capacity(candidates.len());
    for (ino, _) in candidates {
        if !out.contains(&ino) {
            out.push(ino);
        }
    }
    out
}

#[cfg(target_os = "linux")]
mod imp {
    use super::{
        MAX_PROC_SMAPS_BYTES, SocketProto, check_smaps_exec_mappings_reader,
        is_mountinfo_path_readonly, parse_proc_net_matching_inodes, rank_candidate_socket_inodes,
    };
    use crate::config::CliNetBinding;
    use crate::image::sha256_file;
    use crate::util::lock_unpoisoned;
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    use std::ffi::CString;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone)]
    pub enum CallerCheckResult {
        Authorized { cli_path: String, binding: Arc<CliNetBinding>, sock_inode: u64 },
        Unbound { caller_label: String },
        Tampered { caller_label: String, reason: &'static str },
        UnresolvedSocket,
    }

    pub struct CallerVerifier {
        stage2_host_pid: i32,
        bindings: BTreeMap<String, Arc<CliNetBinding>>,
        inode_index: HashMap<(u64, u64), String>,
        digest_cache: Mutex<HashMap<(u64, u64), String>>,
    }

    impl CallerVerifier {
        pub fn new(stage2_host_pid: i32, sealed_bins_dir: &Path, bindings: BTreeMap<String, CliNetBinding>) -> Self {
            let mut inode_index = HashMap::new();
            for cli_path in bindings.keys() {
                if let Ok(meta) = fs::symlink_metadata(sealed_bins_dir.join(cli_path.trim_start_matches('/'))) {
                    inode_index.insert((meta.dev(), meta.ino()), cli_path.clone());
                }
            }
            Self {
                stage2_host_pid,
                bindings: bindings.into_iter().map(|(k, v)| (k, Arc::new(v))).collect(),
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
            let inodes = (0..3).find_map(|attempt| {
                let found = find_socket_inodes_in_netns(self.stage2_host_pid, proto, peer_ip, peer_port, local_ip, local_port);
                if found.is_empty() {
                    if attempt < 2 { std::thread::yield_now(); }
                    None
                } else {
                    Some(found)
                }
            });
            let Some(inodes) = inodes else { return CallerCheckResult::UnresolvedSocket; };
            // Verify EVERY matching socket inode (ordered by descending tuple specificity) so an
            // unbound/tampered process sharing a UDP port with a wildcard bound CLI can never slip through.
            let mut primary_auth: Option<CallerCheckResult> = None;
            let mut primary_cli: Option<String> = None;
            for inode in inodes {
                match self.verify_socket_inode(inode, primary_cli.as_deref()) {
                    CallerCheckResult::Authorized { cli_path, binding, sock_inode } => {
                        if primary_auth.is_none() {
                            primary_cli = Some(cli_path.clone());
                            primary_auth = Some(CallerCheckResult::Authorized { cli_path, binding, sock_inode });
                        }
                    }
                    denied @ (CallerCheckResult::Tampered { .. } | CallerCheckResult::Unbound { .. }) => {
                        return denied;
                    }
                    CallerCheckResult::UnresolvedSocket => {}
                }
            }
            primary_auth.unwrap_or(CallerCheckResult::UnresolvedSocket)
        }

        /// Verifies that every live sandbox PID currently holding `socket:[inode]` is an untampered
        /// instance of the same bound CLI (and matches `expected_cli_path` when supplied).
        pub fn verify_socket_inode(&self, inode: u64, expected_cli_path: Option<&str>) -> CallerCheckResult {
            let socket_link = format!("socket:[{inode}]");
            let (mut owner_pids, mut denied_pid) = (Vec::new(), None);
            for pid in collect_sandbox_pids(self.stage2_host_pid) {
                match pid_holds_socket_fast(pid, socket_link.as_bytes()) {
                    FdScanResult::HoldsSocket => owner_pids.push(pid),
                    FdScanResult::NotHeld => {}
                    FdScanResult::AccessDenied => { denied_pid.get_or_insert(pid); }
                }
            }
            // Fail closed whenever ANY live sandbox process denies `/proc/<pid>/fd` inspection.
            if let Some(dpid) = denied_pid {
                return CallerCheckResult::Tampered { caller_label: describe_pid(dpid), reason: "CLI_PROC_FD_UNREADABLE" };
            }
            let Some(&caller_pid) = owner_pids.first() else { return CallerCheckResult::UnresolvedSocket; };

            let primary = self.verify_single_pid(caller_pid, inode);
            if let CallerCheckResult::Authorized { ref cli_path, .. } = primary {
                if let Some(expected) = expected_cli_path && cli_path != expected {
                    return CallerCheckResult::Unbound { caller_label: cli_path.clone() };
                }
                for &extra_pid in &owner_pids[1..] {
                    match self.verify_single_pid(extra_pid, inode) {
                        CallerCheckResult::Authorized { cli_path: other, .. } if &other == cli_path => {}
                        tampered @ CallerCheckResult::Tampered { .. } => return tampered,
                        CallerCheckResult::Unbound { caller_label } => return CallerCheckResult::Unbound { caller_label },
                        _ => return CallerCheckResult::Unbound { caller_label: describe_pid(extra_pid) },
                    }
                }
            }
            primary
        }

        fn verify_single_pid(&self, pid: i32, sock_inode: u64) -> CallerCheckResult {
            let exe_proc_path = PathBuf::from(format!("/proc/{pid}/exe"));
            let Ok(exe_meta) = fs::metadata(&exe_proc_path) else { return CallerCheckResult::UnresolvedSocket; };
            let dev_ino = (exe_meta.dev(), exe_meta.ino());
            let matches_in_root = |cli_path: &str| {
                fs::symlink_metadata(format!("/proc/{pid}/root{cli_path}")).is_ok_and(|m| (m.dev(), m.ino()) == dev_ino)
            };
            let (matched_cli_path, verified_in_sandbox) = match self.inode_index.get(&dev_ino) {
                Some(cli) => (Some(cli.clone()), false),
                None => (self.bindings.keys().find(|p| matches_in_root(p)).cloned(), true),
            };
            let Some(cli_path) = matched_cli_path.filter(|p| verified_in_sandbox || matches_in_root(p)) else {
                return CallerCheckResult::Unbound { caller_label: describe_pid(pid) };
            };
            let Some(binding) = self.bindings.get(&cli_path) else {
                return CallerCheckResult::Unbound { caller_label: describe_pid(pid) };
            };

            let cached = lock_unpoisoned(&self.digest_cache).get(&dev_ino).cloned();
            let actual_sha = match cached {
                Some(d) => d,
                None => match sha256_file(&exe_proc_path) {
                    // Fail closed: ALWAYS hash `/proc/{pid}/exe`.
                    Ok(digest) => { lock_unpoisoned(&self.digest_cache).insert(dev_ino, digest.clone()); digest }
                    Err(_) => return CallerCheckResult::Tampered { caller_label: cli_path, reason: "CLI_EXE_UNREADABLE" },
                },
            };
            if actual_sha != binding.sha256 {
                return CallerCheckResult::Tampered { caller_label: cli_path, reason: "CLI_SHA256_MISMATCH" };
            }
            if let Some(expected_applet) = &binding.verify_argv0
                && read_argv0_basename(pid).as_deref() != Some(expected_applet.as_str())
            {
                return CallerCheckResult::Tampered { caller_label: cli_path, reason: "CLI_ARGV0_MISMATCH" };
            }
            if let Some(reason) = check_process_tampering(pid, &cli_path) {
                return CallerCheckResult::Tampered { caller_label: cli_path, reason };
            }
            CallerCheckResult::Authorized { cli_path, binding: Arc::clone(binding), sock_inode }
        }
    }

    fn find_socket_inodes_in_netns(
        netns_pid: i32,
        proto: SocketProto,
        peer_ip: Ipv4Addr,
        peer_port: u16,
        local_ip: Ipv4Addr,
        local_port: u16,
    ) -> Vec<u64> {
        let tables = match proto { SocketProto::Tcp => [("tcp", false), ("tcp6", true)], SocketProto::Udp => [("udp", false), ("udp6", true)] };
        let mut all = Vec::new();
        for (tbl, is_v6) in tables {
            if let Ok(content) = fs::read_to_string(format!("/proc/{netns_pid}/net/{tbl}")) {
                all.extend(parse_proc_net_matching_inodes(&content, is_v6, proto, peer_ip, peer_port, local_ip, local_port));
            }
        }
        rank_candidate_socket_inodes(all)
    }

    fn collect_sandbox_pids(root_pid: i32) -> Vec<i32> {
        let mut visited = BTreeSet::new();
        // Fixed-point sweep (capped at 3) so a child reparented to PID 1 mid-walk cannot slip past.
        for _ in 0..3 {
            let prev_len = visited.len();
            let mut queue: Vec<i32> = if visited.is_empty() { vec![root_pid] } else { visited.iter().copied().collect() };
            let mut seen = BTreeSet::new();
            while let Some(pid) = queue.pop() {
                if !seen.insert(pid) { continue; }
                visited.insert(pid);
                let Ok(tasks) = fs::read_dir(format!("/proc/{pid}/task")) else { continue; };
                for tid in tasks.flatten() {
                    if let Ok(raw) = fs::read_to_string(tid.path().join("children")) {
                        for cpid in raw.split_whitespace().filter_map(|t| t.parse::<i32>().ok()) {
                            if !seen.contains(&cpid) { queue.push(cpid); }
                        }
                    }
                }
            }
            if visited.len() == prev_len && prev_len > 0 { break; }
        }
        visited.into_iter().collect()
    }

    enum FdScanResult { HoldsSocket, NotHeld, AccessDenied }

    fn is_access_denied() -> bool {
        matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::EACCES | libc::EPERM))
    }

    /// Single-open `opendir` + `readdir` + `readlinkat` scan over `/proc/<pid>/fd`.
    fn pid_holds_socket_fast(pid: i32, expected_target: &[u8]) -> FdScanResult {
        let Ok(c_path) = CString::new(format!("/proc/{pid}/fd")) else { return FdScanResult::NotHeld; };
        let dirp = unsafe { libc::opendir(c_path.as_ptr()) };
        if dirp.is_null() {
            return if is_access_denied() { FdScanResult::AccessDenied } else { FdScanResult::NotHeld };
        }
        let dir_fd = unsafe { libc::dirfd(dirp) };
        let (mut res, mut link_buf) = (FdScanResult::NotHeld, [0u8; 64]);
        if dir_fd >= 0 {
            loop {
                let ent = unsafe { libc::readdir(dirp) };
                if ent.is_null() { break; }
                let d_name = unsafe { (*ent).d_name.as_ptr() };
                if unsafe { *d_name as u8 } == b'.' { continue; }
                let n = unsafe { libc::readlinkat(dir_fd, d_name, link_buf.as_mut_ptr().cast(), link_buf.len()) };
                if n > 0 && &link_buf[..n as usize] == expected_target { res = FdScanResult::HoldsSocket; break; }
                if n < 0 && is_access_denied() { res = FdScanResult::AccessDenied; break; }
            }
        }
        unsafe { libc::closedir(dirp) };
        res
    }

    fn read_argv0_basename(pid: i32) -> Option<String> {
        let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let s = std::str::from_utf8(bytes.split(|&b| b == 0).next()?).ok()?;
        Some(s.rsplit('/').next().unwrap_or(s).to_string())
    }

    fn check_process_tampering(pid: i32, bound_cli_path: &str) -> Option<&'static str> {
        const MAX_PROC_ENVIRON_BYTES: usize = 1024 * 1024;
        let Ok(env_file) = fs::File::open(format!("/proc/{pid}/environ")) else {
            return Some("CLI_PROC_UNREADABLE");
        };
        let Ok(env_bytes) = crate::util::read_bounded_bytes(env_file, MAX_PROC_ENVIRON_BYTES, "/proc/pid/environ") else {
            return Some("CLI_PROC_UNREADABLE");
        };
        for kv in env_bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let s = String::from_utf8_lossy(kv);
            let Some((key, val)) = s.split_once('=') else { continue; };
            if matches!(key, "LD_PRELOAD" | "LD_AUDIT") && !val.is_empty() {
                return Some("CLI_TAMPERED_LD_PRELOAD");
            } else if key == "LD_LIBRARY_PATH" && !val.is_empty() {
                return Some("CLI_TAMPERED_LD_LIBRARY_PATH");
            } else if crate::runtime::is_forbidden_cli_bound_env_key(key) && !val.is_empty() {
                return Some("CLI_TAMPERED_LD_ENV");
            }
        }

        let Ok(smaps_file) = fs::File::open(format!("/proc/{pid}/smaps")) else { return Some("CLI_PROC_UNREADABLE"); };
        let mut mountinfo_cache: Option<Option<String>> = None;
        check_smaps_exec_mappings_reader(smaps_file, MAX_PROC_SMAPS_BYTES, bound_cli_path, |addr_range, mapped_path| {
            let map_file = format!("/proc/{pid}/map_files/{addr_range}");
            match nix::sys::statvfs::statvfs(map_file.as_str()) {
                Ok(vfs) => vfs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY),
                Err(_) => {
                    // Fail closed when `/proc/<pid>/map_files` is unreadable (rootless userns EACCES):
                    // verify read-only mount status via `/proc/<pid>/mountinfo`.
                    let mi = mountinfo_cache.get_or_insert_with(|| fs::read_to_string(format!("/proc/{pid}/mountinfo")).ok());
                    mi.as_deref().is_some_and(|raw| is_mountinfo_path_readonly(raw, mapped_path))
                }
            }
        })
    }

    fn describe_pid(pid: i32) -> String {
        let exe = fs::read_link(format!("/proc/{pid}/exe")).ok();
        if let Some(argv0) = read_argv0_basename(pid).filter(|s| !s.is_empty()) {
            return match exe { Some(p) => format!("{}({argv0})", p.display()), None => argv0 };
        }
        exe.map(|p| p.display().to_string()).unwrap_or_else(|| format!("pid:{pid}"))
    }
}

#[cfg(target_os = "linux")]
pub use imp::{CallerCheckResult, CallerVerifier};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_readonly_detection_handles_overmounts_and_escapes() {
        let mi = "\
10 1 0:30 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
11 10 0:30 /usr /usr ro,nosuid,relatime - overlay overlay rw
12 10 0:31 /cli /usr/local/bin/my\\040cli ro,nosuid - ext4 /dev/vda1 rw
13 10 0:32 / /workspace rw,nosuid,nodev - tmpfs tmpfs rw
14 11 0:33 / /usr/local/lib rw,nosuid - tmpfs tmpfs rw
";
        assert!(!is_mountinfo_path_readonly(mi, "/etc/foo"));
        assert!(is_mountinfo_path_readonly(mi, "/usr/lib/libc.so.6"));
        assert!(is_mountinfo_path_readonly(mi, "/usr/local/bin/my cli"));
        assert!(!is_mountinfo_path_readonly(mi, "/usr/local/lib/evil.so"));
        assert!(!is_mountinfo_path_readonly(mi, "/workspace/evil.so"));
        assert!(!is_mountinfo_path_readonly("", "/usr/lib/libc.so.6"));
    }

    #[test]
    fn smaps_rejects_cow_dirty_or_anonymous_exec_vmas() {
        // Freshly written / tmpfs file-backed pages may have Private_Dirty > 0 while Anonymous == 0 && Swap == 0.
        let clean = "\
7f000000-7f010000 r-xp 00000000 00:26 100 /usr/lib/libc.so.6
Size:                 64 kB
Private_Clean:        52 kB
Private_Dirty:        12 kB
Anonymous:             0 kB
Swap:                  0 kB
7f020000-7f030000 rw-p 00010000 00:26 100 /usr/lib/libc.so.6
Private_Dirty:         8 kB
Anonymous:             8 kB
";
        assert_eq!(check_smaps_exec_mappings(clean, "/usr/local/bin/cli", |_, _| true), None);

        let cow_dirty = "\
7f000000-7f010000 r-xp 00000000 00:26 100 /usr/lib/libc.so.6
Size:                 64 kB
Private_Dirty:         4 kB
Anonymous:             4 kB
Swap:                  0 kB
";
        assert_eq!(
            check_smaps_exec_mappings(cow_dirty, "/usr/local/bin/cli", |_, _| true),
            Some("CLI_TAMPERED_DIRTY_EXEC_MAPPING")
        );

        let cow_swapped = "\
7f000000-7f010000 r-xp 00000000 00:26 100 /usr/lib/libc.so.6
Anonymous:             0 kB
Swap:                  4 kB
";
        assert_eq!(
            check_smaps_exec_mappings(cow_swapped, "/usr/local/bin/cli", |_, _| true),
            Some("CLI_TAMPERED_DIRTY_EXEC_MAPPING")
        );

        let shared_exec = "\
7f000000-7f010000 r-xs 00000000 00:26 100 /usr/lib/libc.so.6
Anonymous:             0 kB
";
        assert_eq!(
            check_smaps_exec_mappings(shared_exec, "/usr/local/bin/cli", |_, _| true),
            Some("CLI_TAMPERED_DIRTY_EXEC_MAPPING")
        );

        let nameless_exec = "\
7f000000-7f010000 r-xp 00000000 00:00 0
Anonymous:             4 kB
";
        assert_eq!(
            check_smaps_exec_mappings(nameless_exec, "/usr/local/bin/cli", |_, _| true),
            Some("CLI_TAMPERED_ANON_EXEC_MAPPING")
        );
        assert_eq!(
            check_smaps_exec_mappings(clean, "/usr/local/bin/cli", |_, _| false),
            Some("CLI_TAMPERED_WRITABLE_SHARED_OBJECT")
        );
    }
}
