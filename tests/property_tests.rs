//! Seeded, shrinking property-based test suite covering every bug fixed and every
//! hot-path optimization implemented in core `rsandbox`.
//!
//! Zero external dev-dependencies (`cargo test --locked` stays offline-compatible).

use rsandbox::config::{
    AppContext, DataMountSpec, NetRule, NetworkPolicy, ResourceLimits, SandboxConfig,
    StorageDriverKind, SyncMode, is_private_or_special_ip,
};
use rsandbox::crypto::{
    Dek, decrypt_bytes, encrypt_bytes, encrypted_framed_size, file_domain_aad,
};
use rsandbox::error::ErrorCode;
use rsandbox::image::unpack_targz_to_dir;
use rsandbox::image::oci::parse_url_origin;
use rsandbox::runtime::SandboxManager;
use rsandbox::runtime::linux::seccomp::{
    BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, TIOCLINUX_CMD, TIOCSTI_CMD, seccomp_ioctl_tty_guard,
    seccomp_prctl_dumpable_guard, seccomp_socket_domain_guard,
};
use rsandbox::runtime::net_gateway::caller_id::is_allowed_cli_exec_mapping;
use rsandbox::runtime::net_gateway::l7::{parse_host_header_value, parse_sni_from_client_hello};
use rsandbox::storage::SandboxLayout;
use rsandbox::storage::encrypted_ws::{
    EncryptedWorkspaceIndex, enc_fs_read, enc_fs_write, flush_tmpfs_to_encrypted_dir_returning_index,
    populate_tmpfs_from_encrypted_dir, recover_flush_paths,
};
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::fs_ops::{fs_cp_in, fs_patch, fs_write};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::volume_write::{
    publish as publish_volume_write, read_volume_fence, volume_fence_key, write_volume_fence,
};
use rsandbox::storage::patch::{
    FsGrepOptions, FsPatchSpec, apply_workspace_patch, compile_grep_regex, grep_text_bytes,
};
use rsandbox::storage::sqlite::{db_exec, db_query};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

// ---------------- Minimal Deterministic PRNG + Shrinker ----------------

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }

    fn ascii_ident(&mut self, min_len: usize, max_len: usize) -> String {
        const ALPHA: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_-";
        let len = min_len + self.range(max_len - min_len + 1);
        (0..len)
            .map(|_| ALPHA[self.range(ALPHA.len())] as char)
            .collect()
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.range(max_len + 1);
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }
}

fn shrink_string<F: Fn(&str) -> bool>(mut failing: String, still_fails: F) -> String {
    loop {
        let mut shrunk = false;
        let chars: Vec<char> = failing.chars().collect();
        if chars.len() <= 1 {
            break;
        }
        for i in 0..chars.len() {
            let cand: String = chars[..i].iter().chain(&chars[i + 1..]).collect();
            if still_fails(&cand) {
                failing = cand;
                shrunk = true;
                break;
            }
        }
        if !shrunk {
            break;
        }
    }
    failing
}

fn make_ctx(home: std::path::PathBuf, sync_mode: SyncMode) -> AppContext {
    AppContext {
        home_dir: home,
        sync_mode,
        object_store_cfg: None,
        master_kek: None,
    }
}

fn make_test_cfg(id: &str) -> SandboxConfig {
    SandboxConfig {
        id: id.to_string(),
        name: None,
        image: "tiny".to_string(),
        image_digest: None,
        created_at: chrono::Utc::now(),
        writable_rootfs: true,
        sync_rootfs_upper: true,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Vfs,
        allow_cmds: None,
        env: BTreeMap::new(),
        limits: ResourceLimits::default(),
        network_policy: NetworkPolicy::Isolated,
        cli_net_bindings: BTreeMap::new(),
        encryption: None,
        keychain_encryption: None,
        keychain_db: Some(String::new()),
    }
}

fn import_tiny_image(ctx: &AppContext, tmp: &Path) {
    let rootfs = tmp.join("tiny_rootfs");
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();
    rsandbox::image::import::import_image(ctx, "tiny", &rootfs, false, None).unwrap();
}

// =========================================================================
// Property 1: CORE-BUG-17 — `encrypted_framed_size` never overflows & exact
// =========================================================================
#[test]
fn prop_encrypted_framed_size_no_overflow_and_exact_wire_len() {
    let mut rng = Rng::new(0xC001_0001);
    let dek = Dek::generate().unwrap();
    let aad = file_domain_aad("sbx_prop", "f.bin");

    // Extreme boundary values must never panic/wrap around.
    for edge in [
        0u64,
        1,
        65535,
        65536,
        65537,
        u64::MAX - 100,
        u64::MAX - 1,
        u64::MAX,
    ] {
        let framed = encrypted_framed_size(edge);
        assert!(framed >= edge, "framed size {framed} < plaintext {edge}");
    }
    for _ in 0..500 {
        let n = rng.next_u64();
        let framed = encrypted_framed_size(n);
        assert!(framed >= n, "overflow detected for n={n}: framed={framed}");
    }
    // Exact byte-length equivalence across 0..200 KiB (covering 0, 1, 2, 3+ chunks).
    for _ in 0..80 {
        let len = match rng.range(4) {
            0 => 0,
            1 => rng.range(1024),
            2 => 65530 + rng.range(20),
            _ => rng.range(180_000),
        };
        let pt: Vec<u8> = (0..len).map(|i| ((i * 31) ^ len) as u8).collect();
        let ct = encrypt_bytes(&dek, &aad, &pt).unwrap();
        assert_eq!(
            ct.len() as u64,
            encrypted_framed_size(pt.len() as u64),
            "wire size mismatch for len={len}"
        );
    }
}

// =========================================================================
// Property 2: AEAD fast-path roundtrip, cached key, tamper & AAD-swap defense
// =========================================================================
#[test]
fn prop_aead_roundtrip_tamper_and_aad_swap_defense() {
    let mut rng = Rng::new(0xC001_0002);
    let dek = Dek::generate().unwrap();
    let other_dek = Dek::generate().unwrap();

    for i in 0..250 {
        let len = if i % 10 == 0 {
            65536 + rng.range(8192)
        } else {
            rng.range(4096)
        };
        let pt: Vec<u8> = (0..len).map(|_| (rng.next_u64() & 0xff) as u8).collect();
        let rel = format!("dir/{}.bin", rng.ascii_ident(1, 10));
        let aad = file_domain_aad("sbx_a", &rel);
        let ct = encrypt_bytes(&dek, &aad, &pt).unwrap();
        let dec = decrypt_bytes(&dek, &aad, &ct).unwrap();
        assert_eq!(dec, pt);

        // Wrong AAD (cross-file or cross-sandbox swap) must ALWAYS fail authentication.
        let wrong_aad = file_domain_aad("sbx_b", &rel);
        assert!(decrypt_bytes(&dek, &wrong_aad, &ct).is_err());

        // Wrong DEK must ALWAYS fail.
        assert!(decrypt_bytes(&other_dek, &aad, &ct).is_err());

        // Single-bit flip anywhere in ciphertext/header/tag must ALWAYS fail.
        let mut flipped = ct.clone();
        let pos = rng.range(flipped.len());
        flipped[pos] ^= 1u8 << rng.range(8);
        assert!(decrypt_bytes(&dek, &aad, &flipped).is_err());

        // Truncation or trailing garbage must ALWAYS fail.
        let trunc = &ct[..ct.len() - 1];
        assert!(decrypt_bytes(&dek, &aad, trunc).is_err());
        let mut extended = ct;
        extended.push(0x42);
        assert!(decrypt_bytes(&dek, &aad, &extended).is_err());
    }
}

// =========================================================================
// Property 3: CORE-BUG-3 — Seccomp prctl(PR_SET_DUMPABLE) BPF VM proof
// =========================================================================
#[test]
fn prop_seccomp_prctl_dumpable_blocks_high_bits_and_non_one_arg1() {
    // Minimal faithful Linux seccomp-BPF interpreter over `struct seccomp_data`:
    //   offset 0:  nr (u32)
    //   offset 16: args[0].lo (u32), offset 20: args[0].hi (u32)
    //   offset 24: args[1].lo (u32), offset 28: args[1].hi (u32)
    fn eval_bpf(prog: &[(u16, u8, u8, u32)], nr: u32, arg0: u64, arg1: u64) -> Option<u32> {
        let mut pc: usize = 0;
        let mut acc: u32 = nr;
        let mut steps = 0;
        while pc < prog.len() {
            steps += 1;
            assert!(steps < 64, "BPF loop detected");
            let (code, jt, jf, k) = prog[pc];
            if code == (BPF_LD | BPF_W | BPF_ABS) {
                acc = match k {
                    0 => nr,
                    16 => arg0 as u32,
                    20 => (arg0 >> 32) as u32,
                    24 => arg1 as u32,
                    28 => (arg1 >> 32) as u32,
                    other => panic!("unexpected seccomp_data offset {other}"),
                };
                pc += 1;
            } else if code == (BPF_JMP | BPF_JEQ | BPF_K) {
                pc += 1 + if acc == k { jt as usize } else { jf as usize };
            } else if code == (BPF_RET | BPF_K) {
                return Some(k);
            } else {
                panic!("unsupported BPF opcode 0x{code:x}");
            }
        }
        None // fell through to next rule in filter
    }

    const SYS_PRCTL: u32 = 157;
    const PR_SET_DUMPABLE: u32 = 4;
    const DENY: u32 = SECCOMP_RET_ERRNO | 1;
    let prog = seccomp_prctl_dumpable_guard(SYS_PRCTL, PR_SET_DUMPABLE, DENY);

    let mut rng = Rng::new(0xC001_0003);
    // Exhaustive adversarial edges + 2,000 randomized 64-bit register pairs.
    let hi_samples = [0u64, 1, 2, 0x0001_0000, 0xdead_beef, u32::MAX as u64];
    let arg1_samples = [0u64, 1, 2, 1 | (1u64 << 32), u32::MAX as u64, u64::MAX];
    for &hi in &hi_samples {
        let arg0 = (hi << 32) | (PR_SET_DUMPABLE as u64);
        for &arg1 in &arg1_samples {
            let out = eval_bpf(&prog, SYS_PRCTL, arg0, arg1);
            if arg1 == 1 {
                assert_eq!(out, Some(SECCOMP_RET_ALLOW), "hi={hi:#x} arg1={arg1:#x}");
            } else {
                assert_eq!(out, Some(DENY), "MUST DENY hi={hi:#x} arg1={arg1:#x}");
            }
        }
    }
    for _ in 0..2_000 {
        let is_prctl = rng.range(4) != 0;
        let nr = if is_prctl {
            SYS_PRCTL
        } else {
            let x = rng.next_u64() as u32;
            if x == SYS_PRCTL { x + 1 } else { x }
        };
        let arg0_lo = if rng.bool() {
            PR_SET_DUMPABLE
        } else {
            rng.next_u64() as u32
        };
        let arg0_hi = rng.next_u64() as u32;
        let arg0 = ((arg0_hi as u64) << 32) | (arg0_lo as u64);
        let arg1 = match rng.range(5) {
            0 => 0,
            1 => 1,
            2 => 1 | ((rng.next_u64() | 1) << 32),
            3 => 2,
            _ => rng.next_u64(),
        };
        let out = eval_bpf(&prog, nr, arg0, arg1);
        if nr != SYS_PRCTL {
            assert_eq!(out, None, "non-prctl syscall must fall through");
        } else if (arg0 as u32) == PR_SET_DUMPABLE && arg1 != 1 {
            assert_eq!(
                out,
                Some(DENY),
                "bypass detected for arg0={arg0:#x} arg1={arg1:#x}"
            );
        } else {
            assert_eq!(out, Some(SECCOMP_RET_ALLOW));
        }
    }
}

// =========================================================================
// Property 3b: RT-08 — Seccomp-BPF `ioctl` TTY & `socket`/`socketpair` domain
//              guards (64-bit register truncation, structural safety & A preservation)
// =========================================================================
#[test]
fn prop_seccomp_ioctl_tty_and_socket_domain_guards_64bit_non_bypass() {
    fn eval_bpf_checked(
        prog: &[(u16, u8, u8, u32)],
        nr: u32,
        arg0: u64,
        arg1: u64,
    ) -> (Option<u32>, u32) {
        for (idx, &(code, jt, jf, _)) in prog.iter().enumerate() {
            if code == (BPF_JMP | BPF_JEQ | BPF_K) {
                assert!(
                    idx + 1 + (jt as usize) <= prog.len() && idx + 1 + (jf as usize) <= prog.len(),
                    "BPF jump out of bounds at pc={idx} (jt={jt}, jf={jf}, len={})",
                    prog.len()
                );
            }
        }
        let mut pc: usize = 0;
        let mut acc: u32 = nr;
        let mut steps = 0usize;
        while pc < prog.len() {
            steps += 1;
            assert!(steps < 64, "BPF loop detected");
            let (code, jt, jf, k) = prog[pc];
            if code == (BPF_LD | BPF_W | BPF_ABS) {
                acc = match k {
                    0 => nr,
                    16 => arg0 as u32,
                    20 => (arg0 >> 32) as u32,
                    24 => arg1 as u32,
                    28 => (arg1 >> 32) as u32,
                    other => panic!("unexpected seccomp_data offset {other}"),
                };
                pc += 1;
            } else if code == (BPF_JMP | BPF_JEQ | BPF_K) {
                pc += 1 + if acc == k { jt as usize } else { jf as usize };
            } else if code == (BPF_RET | BPF_K) {
                return (Some(k), acc);
            } else {
                panic!("unsupported BPF opcode 0x{code:x}");
            }
        }
        (None, acc)
    }

    const SYS_IOCTL: u32 = 16;
    const SYS_SOCKET: u32 = 41;
    const SYS_SOCKETPAIR: u32 = 53;
    const DENY: u32 = SECCOMP_RET_ERRNO | 1;
    const ALLOWED_FAMILIES: [u32; 4] = [1, 2, 10, 16]; // AF_UNIX, AF_INET, AF_INET6, AF_NETLINK

    let ioctl_prog = seccomp_ioctl_tty_guard(SYS_IOCTL, DENY);
    let sock_prog = seccomp_socket_domain_guard(SYS_SOCKET, DENY);
    let sockpair_prog = seccomp_socket_domain_guard(SYS_SOCKETPAIR, DENY);

    let mut rng = Rng::new(0xC001_0308);
    let hi_samples = [0u64, 1, 2, 0x0001_0000, 0xdead_beef, u32::MAX as u64];

    // 1) Exhaustive high-bit bypass check for `ioctl(fd, TIOCSTI | TIOCLINUX)`
    for &hi in &hi_samples {
        for cmd in [TIOCSTI_CMD, TIOCLINUX_CMD] {
            let arg1 = (hi << 32) | (cmd as u64);
            let (out, _) = eval_bpf_checked(&ioctl_prog, SYS_IOCTL, rng.next_u64(), arg1);
            assert_eq!(out, Some(DENY), "ioctl cmd={cmd:#x} hi={hi:#x} must be denied");
        }
        for benign in [0x5401u32, 0x5413, 0x541B, 0] {
            let arg1 = (hi << 32) | (benign as u64);
            let (out, _) = eval_bpf_checked(&ioctl_prog, SYS_IOCTL, 0, arg1);
            assert_eq!(
                out,
                Some(SECCOMP_RET_ALLOW),
                "benign ioctl cmd={benign:#x} hi={hi:#x} must be allowed"
            );
        }
    }
    for _ in 0..2_000 {
        let is_ioctl = rng.range(4) != 0;
        let nr = if is_ioctl {
            SYS_IOCTL
        } else {
            let x = rng.next_u64() as u32;
            if x == SYS_IOCTL { x.wrapping_add(1) } else { x }
        };
        let cmd_lo = match rng.range(5) {
            0 => TIOCSTI_CMD,
            1 => TIOCLINUX_CMD,
            2 => 0x5401,
            3 => 0x5413,
            _ => rng.next_u64() as u32,
        };
        let arg1 = ((rng.next_u64() & 0xffff_ffff) << 32) | (cmd_lo as u64);
        let (out, acc) = eval_bpf_checked(&ioctl_prog, nr, rng.next_u64(), arg1);
        if nr != SYS_IOCTL {
            assert_eq!(out, None);
            assert_eq!(acc, nr, "ioctl guard fallthrough must preserve A == nr");
        } else if matches!(cmd_lo, TIOCSTI_CMD | TIOCLINUX_CMD) {
            assert_eq!(out, Some(DENY), "bypass on ioctl arg1={arg1:#x}");
        } else {
            assert_eq!(out, Some(SECCOMP_RET_ALLOW));
        }
    }

    // 2) Exhaustive + randomized 64-bit checks for `socket` and `socketpair` domain allowlist
    for (sys_nr, prog) in [(SYS_SOCKET, &sock_prog[..]), (SYS_SOCKETPAIR, &sockpair_prog[..])] {
        for &hi in &hi_samples {
            for dom in [0u32, 1, 2, 10, 16, 17, 29, 31, 38, 40, 44, u32::MAX] {
                let arg0 = (hi << 32) | (dom as u64);
                let (out, _) = eval_bpf_checked(prog, sys_nr, arg0, rng.next_u64());
                let expected = if ALLOWED_FAMILIES.contains(&dom) {
                    Some(SECCOMP_RET_ALLOW)
                } else {
                    Some(DENY)
                };
                assert_eq!(out, expected, "sys={sys_nr} dom={dom} hi={hi:#x}");
            }
        }
        for _ in 0..2_000 {
            let is_match = rng.range(4) != 0;
            let nr = if is_match {
                sys_nr
            } else {
                let x = rng.next_u64() as u32;
                if x == sys_nr { x.wrapping_add(1) } else { x }
            };
            let dom_lo = match rng.range(6) {
                0 => *rng.pick(&ALLOWED_FAMILIES),
                1 => 40, // AF_VSOCK
                2 => 17, // AF_PACKET
                3 => 38, // AF_ALG
                4 => 0,  // AF_UNSPEC
                _ => rng.next_u64() as u32,
            };
            let arg0 = ((rng.next_u64() & 0xffff_ffff) << 32) | (dom_lo as u64);
            let (out, acc) = eval_bpf_checked(prog, nr, arg0, rng.next_u64());
            if nr != sys_nr {
                assert_eq!(out, None);
                assert_eq!(acc, nr, "socket guard fallthrough must preserve A == nr");
            } else if ALLOWED_FAMILIES.contains(&dom_lo) {
                assert_eq!(out, Some(SECCOMP_RET_ALLOW));
            } else {
                assert_eq!(out, Some(DENY), "disallowed domain {dom_lo} bypassed guard");
            }
        }
    }
}

// =========================================================================
// Property 4: CORE-BUG-4 — Rootless CLI executable mapping strict allowlist
// =========================================================================
#[test]
fn prop_caller_id_exec_mapping_allowlist_blocks_writable_paths() {
    let mut rng = Rng::new(0xC001_0004);
    let bound = "/usr/bin/curl";
    let bad_prefixes = [
        "/opt",
        "/root",
        "/home/user",
        "/etc",
        "/var/lib",
        "/tmp",
        "/workspace",
        "/data",
        "/dev/shm",
        "/var/tmp",
        "/memfd:jit",
    ];
    let ro_prefixes = [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/usr/local/lib64",
    ];

    assert!(is_allowed_cli_exec_mapping(bound, bound));
    assert!(is_allowed_cli_exec_mapping("[vdso]", bound));
    assert!(is_allowed_cli_exec_mapping("[vsyscall]", bound));

    for _ in 0..600 {
        let seg = rng.ascii_ident(1, 12);
        let bad = format!("{}/{seg}.so", rng.pick(&bad_prefixes));
        assert!(
            !is_allowed_cli_exec_mapping(&bad, bound),
            "writable path '{bad}' must be rejected"
        );

        let ro = format!("{}/{seg}.so", rng.pick(&ro_prefixes));
        assert!(is_allowed_cli_exec_mapping(&ro, bound));

        // Any traversal, deleted suffix, or nested `/workspace/` / `/upper/` must be rejected!
        let trav = format!("{}/../opt/{seg}.so", rng.pick(&ro_prefixes));
        assert!(!is_allowed_cli_exec_mapping(&trav, bound));
        let deleted = format!("{ro} (deleted)");
        assert!(!is_allowed_cli_exec_mapping(&deleted, bound));
        let upper = format!("{}/upper/{seg}.so", rng.pick(&ro_prefixes));
        assert!(!is_allowed_cli_exec_mapping(&upper, bound));
        // Prefix boundary attack: `/lib64evil/x.so` must NEVER match `/lib64`!
        let boundary = format!("{}evil/{seg}.so", rng.pick(&ro_prefixes));
        assert!(!is_allowed_cli_exec_mapping(&boundary, bound));
    }
}

// =========================================================================
// Property 5: CORE-BUG-5 — OCI `parse_url_origin` rejects authority confusion
// =========================================================================
#[test]
fn prop_oci_url_origin_rejects_backslash_userinfo_and_malformed_authority() {
    let mut rng = Rng::new(0xC001_0005);
    let evil_urls = [
        "https://registry.io\\@evil.com/v2/",
        "https://evil.com\\registry.io/v2/",
        "https://user:pass@registry.io/v2/",
        "https://registry.io@evil.com/v2/",
        "https://registry.io:99999/v2/",
        "https://registry.io:abc/v2/",
        "https://[::1]garbage/v2/",
        "https://registry.io\r\nHost: evil.com/v2/",
        "https://registry.io /v2/",
        "http:///v2/",
        "ftp://registry.io/v2/",
    ];
    for u in evil_urls {
        assert!(
            parse_url_origin(u).is_err(),
            "malicious URL '{u}' must be rejected"
        );
    }

    for _ in 0..500 {
        let host = format!("{}.example.com", rng.ascii_ident(1, 10));
        let scheme = if rng.bool() { "https" } else { "http" };
        let port = if rng.bool() {
            Some(1 + (rng.next_u64() % 65534) as u16)
        } else {
            None
        };
        let valid = match port {
            Some(p) => format!("{scheme}://{host}:{p}/v2/blobs/sha256:abc"),
            None => format!("{scheme}://{host}/v2/blobs/sha256:abc"),
        };
        let origin = parse_url_origin(&valid).expect("valid URL must parse");
        assert_eq!(origin.scheme, scheme);
        assert_eq!(origin.host, host);
        assert_eq!(
            origin.port,
            port.unwrap_or(if scheme == "https" { 443 } else { 80 })
        );

        // Injecting `\`, `@`, control chars, or whitespace in authority must always fail.
        let poison = *rng.pick(&["\\", "@evil.com", "\t", " ", "\r", "\n"]);
        let bad = format!("{scheme}://{host}{poison}/v2/blobs");
        if parse_url_origin(&bad).is_ok() {
            let min = shrink_string(bad, |s| parse_url_origin(s).is_ok());
            panic!("poisoned URL accepted (shrunk): {min:?}");
        }
    }
}

// =========================================================================
// Property 6: CORE-BUG-6 — `fs_cp_in` symlink confinement with chained links
// =========================================================================
#[test]
fn prop_fs_cp_in_symlink_confinement_never_escapes_workspace() {
    let mut rng = Rng::new(0xC001_0006);
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), SyncMode::Off);
    let layout = SandboxLayout::new(&ctx, "sbx_cpin");
    layout.ensure_dirs().unwrap();
    layout.save_config(&make_test_cfg("sbx_cpin")).unwrap();

    // Create nested chain `a/b/c` and in-workspace symlink `a/b/c/link -> ../../..` (points to ws root)
    // AND a shallow symlink `short -> a/b/c` (points deep inside ws).
    fs::create_dir_all(layout.workspace_dir().join("a/b/c")).unwrap();
    symlink("a/b/c", layout.workspace_dir().join("short")).unwrap();
    symlink("../..", layout.workspace_dir().join("a/b/c/up2")).unwrap();

    // Host source tree containing an escaping symlink `escape -> ../../outside`
    let host_outside = tmp.path().join("host_secret.txt");
    fs::write(&host_outside, b"TOP_SECRET_HOST").unwrap();

    for i in 0..40 {
        let src_dir = tmp.path().join(format!("src_{i}"));
        fs::create_dir_all(&src_dir).unwrap();
        let depth = 2 + rng.range(4);
        let ups = "../".repeat(depth);
        let target = format!("{ups}host_secret.txt");
        symlink(&target, src_dir.join("pwn")).unwrap();

        // Copying into `/workspace/a/b/c/up2/sub` resolves canonically to `/workspace/a/sub` (depth 2).
        // `depth` ups from `/workspace/a/sub/pwn` escapes `/workspace` whenever depth >= 3!
        let dst = format!("/workspace/a/b/c/up2/sub_{i}");
        let res = fs_cp_in(&layout, &src_dir, &dst, 64 * 1024 * 1024);
        if depth >= 3 {
            assert!(
                res.is_err(),
                "escaping symlink '{target}' into '{dst}' (canonical depth 2) must be rejected"
            );
        }
    }
    // Host file must remain untouched.
    assert_eq!(fs::read(&host_outside).unwrap(), b"TOP_SECRET_HOST");
}

// =========================================================================
// Property 7: CORE-BUG-7 — `fs_write` & `fs_patch` preserve in-ws symlinks
// =========================================================================
#[test]
fn prop_fs_write_and_patch_preserve_in_workspace_symlinks() {
    let mut rng = Rng::new(0xC001_0007);
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), SyncMode::Off);
    let layout = SandboxLayout::new(&ctx, "sbx_symwr");
    layout.ensure_dirs().unwrap();
    layout.save_config(&make_test_cfg("sbx_symwr")).unwrap();

    for i in 0..40 {
        let real_name = format!("real_{i}.txt");
        let link_name = format!("link_{i}.txt");
        let initial = format!("init-{}", rng.ascii_ident(4, 16));
        fs::write(layout.workspace_dir().join(&real_name), &initial).unwrap();
        symlink(&real_name, layout.workspace_dir().join(&link_name)).unwrap();

        // Overwrite via symlink path -> target file updates AND symlink remains a symlink!
        let updated = format!("updated-{}", rng.ascii_ident(4, 16));
        fs_write(
            &layout,
            &format!("/workspace/{link_name}"),
            updated.as_bytes(),
            false,
            false,
            None,
            64 * 1024 * 1024,
        )
        .unwrap();
        assert!(
            fs::symlink_metadata(layout.workspace_dir().join(&link_name))
                .unwrap()
                .file_type()
                .is_symlink(),
            "fs_write must NOT replace symlink '{link_name}' with a regular file"
        );
        assert_eq!(
            fs::read_to_string(layout.workspace_dir().join(&real_name)).unwrap(),
            updated
        );

        // Patch via symlink path -> target file updates AND symlink remains a symlink!
        let patched = format!("patched-{}", rng.ascii_ident(4, 16));
        fs_patch(
            &layout,
            &format!("/workspace/{link_name}"),
            &FsPatchSpec::SearchReplace {
                edits: vec![rsandbox::storage::patch::SearchReplaceEdit {
                    old_string: updated.clone(),
                    new_string: patched.clone(),
                    replace_all: false,
                    expected_occurrences: Some(1),
                }],
            },
            false,
            64 * 1024 * 1024,
        )
        .unwrap();
        assert!(
            fs::symlink_metadata(layout.workspace_dir().join(&link_name))
                .unwrap()
                .file_type()
                .is_symlink(),
            "fs_patch must NOT replace symlink '{link_name}' with a regular file"
        );
        assert_eq!(
            fs::read_to_string(layout.workspace_dir().join(&real_name)).unwrap(),
            patched
        );
    }
}

// =========================================================================
// Property 8: CORE-BUG-8 — Sync rejects sandbox_id mismatch & enc downgrade
// =========================================================================
#[test]
fn prop_sync_rejects_sandbox_id_mismatch_and_encryption_downgrade() {
    let mut rng = Rng::new(0xC001_0008);
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store = Arc::new(LocalBucketStore::new(bucket, String::new()).unwrap());
    let home = tmp.path().join("home");
    let kek = rsandbox::crypto::Kek::from_raw_material(b"test-master-kek-material-32bytes").unwrap();
    let mut ctx = make_ctx(home, SyncMode::Manual);
    ctx.master_kek = Some(kek);
    import_tiny_image(&ctx, tmp.path());

    let mgr = SandboxManager::with_store(ctx.clone(), Some(store.clone()));
    let mut cargs = rsandbox::cli::CreateArgs {
        name: None,
        image: "tiny".into(),
        writable_rootfs: false,
        sync_rootfs_upper: false,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Vfs,
        allow_cmds: None,
        net: None,
        bind_cli_net: Vec::new(),
        max_net_mb: 64,
        allow_private_net: false,
        limits_json: None,
        quota_mb: 64,
        timeout_ms: 5000,
        memory_mb: None,
        memory_high_mb: None,
        memory_swap_mb: None,
        address_space_mb: None,
        cpu_cores: None,
        cpu_weight: None,
        pids_max: None,
        cgroup_mode: rsandbox::config::CgroupMode::Auto,
        encrypted: true,
        env: Vec::new(),
    };
    let (enc_cfg, _) = mgr.create(&cargs).unwrap();
    mgr.sync_push(&enc_cfg.id, false).unwrap();

    cargs.encrypted = false;
    let (plain_cfg, _) = mgr.create(&cargs).unwrap();
    mgr.sync_push(&plain_cfg.id, false).unwrap();

    // 1) Copying plain_cfg's manifest under enc_cfg's key triggers sandbox_id mismatch!
    let plain_manifest_raw = store
        .get(&format!("sandboxes/{}/_meta/workspace_manifest.json", plain_cfg.id))
        .unwrap()
        .unwrap();
    for _ in 0..20 {
        let spoof_id = format!("sbx_{}", rng.ascii_ident(12, 12));
        store
            .put(
                &format!("sandboxes/{spoof_id}/_meta/workspace_manifest.json"),
                &plain_manifest_raw,
                Some("application/json"),
            )
            .unwrap();
        let err = SyncEngine::fetch_remote_manifest(&spoof_id, store.as_ref()).unwrap_err();
        assert_eq!(err.code, ErrorCode::ObjectStoreError);
    }

    // 2) Rewriting manifest with matching `sandbox_id` + `encrypted: false` + bumping revision
    //    must be rejected as encryption downgrade when pulling into local encrypted sandbox!
    let mut forged_cfg = plain_cfg.clone();
    forged_cfg.id = enc_cfg.id.clone();
    let forged_cfg_bytes = serde_json::to_vec(&forged_cfg).unwrap();
    use sha2::{Digest, Sha256};
    let forged_cfg_sha = hex::encode(Sha256::digest(&forged_cfg_bytes));
    store
        .put(
            &format!("sandboxes/{}/_objects/config/{forged_cfg_sha}", enc_cfg.id),
            &forged_cfg_bytes,
            Some("application/json"),
        )
        .unwrap();
    let mut forged_manifest: serde_json::Value = serde_json::from_slice(&plain_manifest_raw).unwrap();
    forged_manifest["sandbox_id"] = serde_json::json!(enc_cfg.id);
    forged_manifest["revision"] = serde_json::json!(99);
    forged_manifest["encrypted"] = serde_json::json!(false);
    forged_manifest["config_sha256"] = serde_json::json!(forged_cfg_sha);
    store
        .put(
            &format!("sandboxes/{}/_meta/workspace_manifest.json", enc_cfg.id),
            &serde_json::to_vec(&forged_manifest).unwrap(),
            Some("application/json"),
        )
        .unwrap();
    let err = mgr.sync_pull(&enc_cfg.id, true).unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::CryptoAuthFailed,
        "downgrade from encrypted local sandbox to plaintext remote manifest must fail closed"
    );
}

// =========================================================================
// Property 9: CORE-BUG-9 — Encrypted `.rsbx_*` filenames survive full sync
// =========================================================================
#[test]
fn prop_encrypted_ws_rsbx_prefixed_filenames_survive_sync() {
    let mut rng = Rng::new(0xC001_0009);
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store = Arc::new(LocalBucketStore::new(bucket, String::new()).unwrap());
    let kek = rsandbox::crypto::Kek::from_raw_material(b"test-master-kek-material-32bytes").unwrap();

    let mut ctx1 = make_ctx(tmp.path().join("home1"), SyncMode::Manual);
    ctx1.master_kek = Some(kek.clone());
    import_tiny_image(&ctx1, tmp.path());
    let mgr1 = SandboxManager::with_store(ctx1, Some(store.clone()));

    let mut ctx2 = make_ctx(tmp.path().join("home2"), SyncMode::Manual);
    ctx2.master_kek = Some(kek);
    import_tiny_image(&ctx2, tmp.path());
    let mgr2 = SandboxManager::with_store(ctx2, Some(store));

    let (cfg, _) = mgr1
        .create(&rsandbox::cli::CreateArgs {
            name: None,
            image: "tiny".into(),
            writable_rootfs: false,
            sync_rootfs_upper: false,
            sync_sealed_bins: false,
            storage_driver: StorageDriverKind::Vfs,
            allow_cmds: None,
            net: None,
            bind_cli_net: Vec::new(),
            max_net_mb: 64,
            allow_private_net: false,
            limits_json: None,
            quota_mb: 64,
            timeout_ms: 5000,
            memory_mb: None,
            memory_high_mb: None,
            memory_swap_mb: None,
            address_space_mb: None,
            cpu_cores: None,
            cpu_weight: None,
            pids_max: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
            encrypted: true,
            env: Vec::new(),
        })
        .unwrap();

    let prefixes = [".rsbx_enc_", ".rsbx_pull_", ".rsbx_tmp_"];
    let mut expected = Vec::new();
    for _ in 0..15 {
        let name = format!("{}{}", rng.pick(&prefixes), rng.ascii_ident(3, 8));
        let path = format!("/workspace/{name}");
        let body = format!("payload-{}", rng.ascii_ident(8, 24));
        mgr1.fs_write(&cfg.id, &path, body.as_bytes(), false, true, None)
            .unwrap();
        expected.push((path, body));
    }

    mgr1.sync_push(&cfg.id, false).unwrap();
    mgr2.sync_pull(&cfg.id, false).unwrap();

    for (path, body) in &expected {
        let (_, read_out, _) = mgr2.fs_read(&cfg.id, path, 4096, None, None).unwrap();
        assert_eq!(&read_out.content, body, "failed roundtrip for {path}");
    }
}

// =========================================================================
// Property 10: CORE-BUG-11 + self-hardlink — Tar bomb & self-hardlink safety
// =========================================================================
#[test]
fn prop_tar_unpack_handles_self_hardlink_without_deleting_file() {
    let mut rng = Rng::new(0xC001_0010);
    for case in 0..20 {
        let tmp = TempDir::new().unwrap();
        let tar_path = tmp.path().join("test.tar.gz");
        let fname = format!("file_{}.txt", rng.ascii_ident(2, 8));
        let payload = format!("keep-me-{case}-{}", rng.ascii_ident(6, 20));
        {
            let file = fs::File::create(&tar_path).unwrap();
            let enc = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(enc);

            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, &fname, payload.as_bytes()).unwrap();

            // Self-hardlink entry pointing to itself must NOT unlink the just-extracted file!
            let mut lh = tar::Header::new_gnu();
            lh.set_entry_type(tar::EntryType::Link);
            lh.set_size(0);
            lh.set_mode(0o644);
            lh.set_link_name(&fname).unwrap();
            lh.set_cksum();
            builder.append_data(&mut lh, &fname, &[][..]).unwrap();

            builder.into_inner().unwrap().finish().unwrap();
        }
        let out_dir = tmp.path().join("out");
        fs::create_dir_all(&out_dir).unwrap();
        unpack_targz_to_dir(&tar_path, &out_dir).unwrap();
        assert_eq!(
            fs::read_to_string(out_dir.join(&fname)).unwrap(),
            payload,
            "self-hardlink deleted or corrupted '{fname}'"
        );
    }
}

// =========================================================================
// Property 11: CORE-BUG-12 / ORCH-BUG-8 — No post-delete resurrection on push
// =========================================================================
#[test]
fn prop_sync_check_fence_blocks_post_delete_resurrection() {
    let mut rng = Rng::new(0xC001_0011);
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store = Arc::new(LocalBucketStore::new(bucket, String::new()).unwrap());
    let ctx = make_ctx(tmp.path().join("home"), SyncMode::Manual);
    import_tiny_image(&ctx, tmp.path());

    for _ in 0..10 {
        let epoch = 1 + (rng.next_u64() % 50);
        let mgr = SandboxManager::with_store(ctx.clone(), Some(store.clone()))
            .with_owner_epoch(Some(epoch));
        let (cfg, _) = mgr
            .create(&rsandbox::cli::CreateArgs {
                name: None,
                image: "tiny".into(),
                writable_rootfs: false,
                sync_rootfs_upper: false,
                sync_sealed_bins: false,
                storage_driver: StorageDriverKind::Vfs,
                allow_cmds: None,
                net: None,
                bind_cli_net: Vec::new(),
                max_net_mb: 64,
                allow_private_net: false,
                limits_json: None,
                quota_mb: 64,
                timeout_ms: 5000,
                memory_mb: None,
                memory_high_mb: None,
                memory_swap_mb: None,
                address_space_mb: None,
                cpu_cores: None,
                cpu_weight: None,
                pids_max: None,
                cgroup_mode: rsandbox::config::CgroupMode::Auto,
                encrypted: false,
                env: Vec::new(),
            })
            .unwrap();
        SyncEngine::write_fence(&cfg.id, "worker-a", epoch, store.as_ref()).unwrap();
        mgr.sync_push_with_fence(&cfg.id, false, Some(epoch))
            .unwrap();

        // Simulate controller destroying remote sandbox completely.
        SyncEngine::delete_remote_sandbox(&cfg.id, None, store.as_ref()).unwrap();

        // Partitioned stale worker writes locally and tries to push with its old epoch -> MUST be fenced!
        mgr.fs_write(&cfg.id, "/workspace/zombie.txt", b"zombie", false, true, None)
            .unwrap();
        let err = mgr
            .sync_push_with_fence(&cfg.id, true, Some(epoch))
            .unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::LeaseFenced,
            "deleted sandbox resurrected at epoch {epoch}!"
        );
        assert!(
            SyncEngine::fetch_remote_manifest(&cfg.id, store.as_ref())
                .unwrap()
                .is_none(),
            "remote manifest must remain absent after fenced push"
        );

        // FM-03 / ST-05: First-push-before-sync-state (`local_state == None`) MUST ALSO fail
        // closed with LeaseFenced when the remote sandbox + fence were deleted!
        let (cfg_unpushed, _) = mgr
            .create(&rsandbox::cli::CreateArgs {
                name: None,
                image: "tiny".into(),
                writable_rootfs: false,
                sync_rootfs_upper: false,
                sync_sealed_bins: false,
                storage_driver: StorageDriverKind::Vfs,
                allow_cmds: None,
                net: None,
                bind_cli_net: Vec::new(),
                max_net_mb: 64,
                allow_private_net: false,
                limits_json: None,
                quota_mb: 64,
                timeout_ms: 5000,
                memory_mb: None,
                memory_high_mb: None,
                memory_swap_mb: None,
                address_space_mb: None,
                cpu_cores: None,
                cpu_weight: None,
                pids_max: None,
                cgroup_mode: rsandbox::config::CgroupMode::Auto,
                encrypted: false,
                env: Vec::new(),
            })
            .unwrap();
        assert!(
            !SandboxLayout::new(&ctx, &cfg_unpushed.id).sync_state_path().exists(),
            "fresh sandbox must have local_state == None before initial push"
        );
        SyncEngine::write_fence(&cfg_unpushed.id, "worker-a", epoch, store.as_ref()).unwrap();
        SyncEngine::delete_remote_sandbox(&cfg_unpushed.id, None, store.as_ref()).unwrap();
        mgr.fs_write(&cfg_unpushed.id, "/workspace/zombie_first.txt", b"zombie", false, true, None)
            .unwrap();
        let err_first = mgr
            .sync_push_with_fence(&cfg_unpushed.id, true, Some(epoch))
            .unwrap_err();
        assert_eq!(
            err_first.code,
            ErrorCode::LeaseFenced,
            "FM-03: deleted unpushed sandbox (local_state == None) resurrected at epoch {epoch}!"
        );
        assert!(
            SyncEngine::fetch_remote_manifest(&cfg_unpushed.id, store.as_ref())
                .unwrap()
                .is_none(),
            "remote manifest must remain absent after fenced first push"
        );
    }
}

// =========================================================================
// Property 12: CORE-BUG-13 — Fork from snapshot never leaks post-snap vfs_rootfs
// =========================================================================
#[test]
fn prop_fork_from_snapshot_never_leaks_post_snapshot_vfs_rootfs() {
    let mut rng = Rng::new(0xC001_0012);
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), SyncMode::Off);
    import_tiny_image(&ctx, tmp.path());
    let mgr = SandboxManager::new(ctx.clone()).unwrap();

    let (parent_cfg, _) = mgr
        .create(&rsandbox::cli::CreateArgs {
            name: None,
            image: "tiny".into(),
            writable_rootfs: true,
            sync_rootfs_upper: true,
            sync_sealed_bins: false,
            storage_driver: StorageDriverKind::Vfs,
            allow_cmds: None,
            net: None,
            bind_cli_net: Vec::new(),
            max_net_mb: 64,
            allow_private_net: false,
            limits_json: None,
            quota_mb: 64,
            timeout_ms: 5000,
            memory_mb: None,
            memory_high_mb: None,
            memory_swap_mb: None,
            address_space_mb: None,
            cpu_cores: None,
            cpu_weight: None,
            pids_max: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
            encrypted: false,
            env: Vec::new(),
        })
        .unwrap();
    mgr.fs_write(&parent_cfg.id, "/workspace/state.txt", b"v1", false, false, None)
        .unwrap();
    mgr.snapshot_create(&parent_cfg.id, "snap1").unwrap();

    // Mutate parent's live `vfs_rootfs` AFTER snapshot!
    let parent_layout = SandboxLayout::new(&ctx, &parent_cfg.id);
    fs::create_dir_all(parent_layout.vfs_rootfs_dir().join("etc")).unwrap();
    for i in 0..10 {
        let secret = format!("post-snap-secret-{}", rng.ascii_ident(6, 12));
        fs::write(
            parent_layout
                .vfs_rootfs_dir()
                .join(format!("etc/leak_{i}.conf")),
            &secret,
        )
        .unwrap();
        let (child_cfg, _) = mgr
            .fork(
                &parent_cfg.id,
                &ForkOptions {
                    from_snapshot: Some("snap1".to_string()),
                    ..Default::default()
                },
            )
            .unwrap();
        let child_layout = SandboxLayout::new(&ctx, &child_cfg.id);
        assert!(
            !child_layout
                .vfs_rootfs_dir()
                .join(format!("etc/leak_{i}.conf"))
                .exists(),
            "post-snapshot parent vfs_rootfs leaked into snapshot fork!"
        );
    }
}

// =========================================================================
// Property 13: CORE-BUG-14 & 15 — SQLite temp quota, PRAGMA TVF & view catalog
// =========================================================================
#[test]
fn prop_sqlite_blocks_pragma_tvf_view_catalog_and_temp_quota() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), SyncMode::Off);
    let layout = SandboxLayout::new(&ctx, "sbx_sql");
    layout.ensure_dirs().unwrap();
    layout.save_config(&make_test_cfg("sbx_sql")).unwrap();

    let quota = 512 * 1024; // 512 KiB
    db_exec(
        &layout,
        None,
        "/workspace/data.db",
        Some("CREATE TABLE items(id INTEGER PRIMARY KEY, val TEXT); INSERT INTO items VALUES (1, 'ok');"),
        &serde_json::Value::Null,
        &[],
        None,
        quota,
    )
    .unwrap();

    // 1) Parameterized PRAGMA table-valued functions (`pragma_table_info(?1)`, etc.) MUST be denied!
    for sql in [
        "SELECT * FROM pragma_table_info(?1)",
        "SELECT * FROM pragma_index_list(?1)",
        "SELECT * FROM pragma_foreign_key_list(?1)",
        "SELECT * FROM pragma_table_xinfo(?1)",
    ] {
        let res = db_query(
            &layout,
            None,
            "/workspace/data.db",
            sql,
            &serde_json::json!(["__rsandbox_keychain"]),
            100,
            None,
        );
        assert!(res.is_err(), "parameterized PRAGMA TVF '{sql}' must be blocked");
    }

    // 2) Creating a VIEW reading `sqlite_master`/`sqlite_schema` and querying it must be blocked!
    for catalog in ["sqlite_master", "sqlite_schema"] {
        let vname = format!("v_{catalog}");
        let create_res = db_exec(
            &layout,
            None,
            "/workspace/data.db",
            Some(&format!("CREATE VIEW {vname} AS SELECT name FROM {catalog};")),
            &serde_json::Value::Null,
            &[],
            None,
            quota,
        );
        if create_res.is_ok() {
            let sel_res = db_query(
                &layout,
                None,
                "/workspace/data.db",
                &format!("SELECT * FROM {vname}"),
                &serde_json::Value::Null,
                100,
                None,
            );
            assert!(
                sel_res.is_err(),
                "VIEW querying '{catalog}' must be denied by authorizer context check!"
            );
        }
    }

    // 3) Temp table exceeding `temp.max_page_count` quota MUST fail with SQL/quota error!
    let temp_bomb = db_exec(
        &layout,
        None,
        "/workspace/data.db",
        Some("CREATE TEMP TABLE t(b BLOB); WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 200) INSERT INTO t SELECT zeroblob(16384) FROM c;"),
        &serde_json::Value::Null,
        &[],
        None,
        quota,
    );
    assert!(
        temp_bomb.is_err(),
        "unbounded TEMP table allocation must be bounded by temp.max_page_count"
    );
}

// =========================================================================
// Property 14: DataMountSpec strict `enc=` prefix (no `trim_start_matches`)
// =========================================================================
#[test]
fn prop_data_mount_parse_strict_enc_prefix() {
    let mut rng = Rng::new(0xC001_0014);
    for _ in 0..300 {
        // Scope names starting with 'e', 'n', 'c', '=' must NOT be corrupted by trim_start_matches!
        let lead = *rng.pick(&["env", "enc_data", "config", "cache", "n1", "c_vol"]);
        let suffix = rng.ascii_ident(1, 8);
        let scope = format!("{lead}_{suffix}");
        let spec_str = format!("/tmp/host:/data/mnt:rw,enc={scope}");
        let parsed = DataMountSpec::parse(&spec_str).unwrap();
        assert!(parsed.encrypted);
        assert_eq!(
            parsed.volume_id.as_deref(),
            Some(scope.as_str()),
            "enc scope corrupted for '{spec_str}'"
        );

        // `enc=` with empty scope must fail cleanly.
        assert!(DataMountSpec::parse("/tmp/host:/data/mnt:rw,enc=").is_err());
    }
}

// =========================================================================
// Property 15: L7/DNS/SSRF — Multi-dot rejection, ECH variants, IPv6 ranges
// =========================================================================
#[test]
fn prop_net_rule_l7_and_ssrf_reject_multidot_ech_and_special_ipv6() {
    let mut rng = Rng::new(0xC001_0015);
    let rule = NetRule::parse("api.example.com:443").unwrap();
    assert!(rule.matches_domain("api.example.com", 443));
    assert!(rule.matches_domain("api.example.com.", 443));

    for dots in 2..=6 {
        let multi = format!("api.example.com{}", ".".repeat(dots));
        assert!(
            !rule.matches_domain(&multi, 443),
            "multi-dot '{multi}' must not match"
        );
        assert!(
            NetRule::parse(&format!("{multi}:443")).is_err(),
            "multi-dot rule '{multi}' must be rejected"
        );
        assert!(
            parse_host_header_value(&multi).is_none(),
            "HTTP Host '{multi}' must be rejected"
        );
    }

    // Build minimal TLS ClientHello with any of ECH (0xfe0d), draft ECH (0xfe0c), ESNI (0xffce)
    // and assert `parse_sni_from_client_hello` blocks all three!
    for ext_type in [0xfe0du16, 0xfe0cu16, 0xffceu16] {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        let mut exts = Vec::new();
        exts.extend_from_slice(&ext_type.to_be_bytes());
        exts.extend_from_slice(&[0x00, 0x02, 0xAA, 0xBB]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let res = parse_sni_from_client_hello(&body);
        assert!(
            res.is_err(),
            "TLS extension 0x{ext_type:04x} (ECH/ESNI) must be blocked"
        );
    }

    // Special IPv6 ranges (Discard 100::/64, Benchmarking 2001:2::/48, Doc 2001:db8::/32,
    // IPv4-translated ::ffff:0:0:0/96) must ALWAYS be classified as private/special!
    for _ in 0..400 {
        let r0 = (rng.next_u64() & 0xffff) as u16;
        let r1 = (rng.next_u64() & 0xffff) as u16;
        let r2 = (rng.next_u64() & 0xffff) as u16;
        let r3 = (rng.next_u64() & 0xffff) as u16;
        let addrs = [
            Ipv6Addr::new(0x0100, 0, 0, 0, r0, r1, r2, r3),
            Ipv6Addr::new(0x2001, 0x0002, 0, r0, r1, r2, r3, 1),
            Ipv6Addr::new(0x2001, 0x0db8, r0, r1, r2, r3, 0, 1),
            Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, r0, r1),
        ];
        for ip in addrs {
            assert!(
                is_private_or_special_ip(IpAddr::V6(ip)),
                "special IPv6 {ip} must be blocked by SSRF filter"
            );
        }
    }
}

// =========================================================================
// Property 16: `patch.rs` EOF newline + fast grep ≡ naive line-by-line oracle
// =========================================================================
#[test]
fn prop_unified_diff_eof_newline_and_grep_fast_path_equivalence() {
    let mut rng = Rng::new(0xC001_0016);

    // 1) Pure insertion at EOF of a no-trailing-newline file produces clean newline separation.
    for _ in 0..60 {
        let a = rng.ascii_ident(3, 12);
        let b = rng.ascii_ident(3, 12);
        let diff = format!("--- a/f\n+++ b/f\n@@ -1,1 +1,2 @@\n {a}\n\\ No newline at end of file\n+{b}\n");
        let res = apply_workspace_patch(&a, &FsPatchSpec::UnifiedDiff { diff }).unwrap();
        assert_eq!(res.updated, format!("{a}\n{b}\n"));
    }

    // 2) Fast whole-buffer SIMD prefilter + zero-context offset scanner ≡ naive line-by-line oracle!
    let words = ["alpha", "beta", "gamma", "needle", "foo_bar", "1234", "αβγ"];
    let patterns = ["needle", "alpha.*beta", "^foo_bar$", "NO_MATCH_XYZ", "αβγ", "1234"];
    for _ in 0..250 {
        let line_count = rng.range(40);
        let use_crlf = rng.bool();
        let eol = if use_crlf { "\r\n" } else { "\n" };
        let mut text = String::new();
        for li in 0..line_count {
            let nwords = 1 + rng.range(4);
            for wi in 0..nwords {
                if wi > 0 {
                    text.push(' ');
                }
                text.push_str(rng.pick::<&str>(&words));
            }
            if li + 1 < line_count || rng.bool() {
                text.push_str(eol);
            }
        }
        let pat = (*rng.pick(&patterns)).to_string();
        let case_insensitive = rng.bool();
        let ctx_b = if rng.bool() { 0 } else { rng.range(3) };
        let ctx_a = if rng.bool() { 0 } else { rng.range(3) };
        let max_matches = 1 + rng.range(10);
        let opts = FsGrepOptions {
            pattern: pat.clone(),
            base_path: None,
            glob: None,
            fixed_strings: false,
            case_insensitive,
            context_before: ctx_b,
            context_after: ctx_a,
            max_matches,
            max_file_bytes: 1024 * 1024,
        };
        let re = compile_grep_regex(&opts).unwrap();
        let mut got = Vec::new();
        let truncated = grep_text_bytes(
            "/workspace/f.txt",
            text.as_bytes(),
            &re,
            ctx_b,
            ctx_a,
            max_matches,
            &mut got,
        );

        // Naive reference oracle (strictly line-by-line regex matching)
        let naive_re = regex::RegexBuilder::new(&pat)
            .case_insensitive(case_insensitive)
            .build()
            .unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let mut expected = Vec::new();
        let mut exp_trunc = false;
        for (idx, line) in lines.iter().enumerate() {
            if naive_re.is_match(line) {
                if expected.len() >= max_matches {
                    exp_trunc = true;
                    break;
                }
                let before_start = idx.saturating_sub(ctx_b);
                let after_end = (idx + 1 + ctx_a).min(lines.len());
                expected.push((
                    idx + 1,
                    (*line).to_string(),
                    lines[before_start..idx]
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect::<Vec<_>>(),
                    lines[idx + 1..after_end]
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect::<Vec<_>>(),
                ));
            }
        }

        assert_eq!(truncated, exp_trunc, "truncation mismatch for pat={pat:?}");
        assert_eq!(got.len(), expected.len(), "match count mismatch for pat={pat:?}");
        for (g, (ln, ltxt, cb, ca)) in got.iter().zip(expected.iter()) {
            assert_eq!(g.line, *ln);
            assert_eq!(&g.text, ltxt);
            assert_eq!(&g.context_before, cb);
            assert_eq!(&g.context_after, ca);
        }
    }
}

// =========================================================================
// Property 17: Encrypted delta in-place flush ≡ full model + crash rollback
// =========================================================================
#[test]
fn prop_enc_delta_flush_equivalence_and_crash_recovery() {
    let mut rng = Rng::new(0xC001_0017);
    let tmp = TempDir::new().unwrap();
    let ct_root = tmp.path().join("ct");
    let idx_path = tmp.path().join(".encrypted_index.json");
    let tmpfs = tmp.path().join("tmpfs");
    fs::create_dir_all(&ct_root).unwrap();
    fs::create_dir_all(&tmpfs).unwrap();
    let dek = Dek::generate().unwrap();
    let mut prev_idx = EncryptedWorkspaceIndex::default();

    // Model state: relative path -> bytes
    let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let names: Vec<String> = (0..12)
        .map(|i| {
            if i < 6 {
                format!("f_{i}.txt")
            } else {
                format!("sub/f_{i}.txt")
            }
        })
        .collect();

    for step in 0..35 {
        // Apply random create / update / delete mutations in tmpfs
        let ops = 1 + rng.range(4);
        for _ in 0..ops {
            let rel = rng.pick(&names).clone();
            let p = tmpfs.join(&rel);
            if rng.range(3) == 0 && model.contains_key(&rel) {
                let _ = fs::remove_file(&p);
                model.remove(&rel);
            } else {
                if let Some(par) = p.parent() {
                    fs::create_dir_all(par).unwrap();
                }
                let data = rng.bytes(2048);
                fs::write(&p, &data).unwrap();
                model.insert(rel, data);
            }
        }
        // Flush (uses O(M) delta in-place path when no dir/file swap occurred!)
        prev_idx = flush_tmpfs_to_encrypted_dir_returning_index(
            "sbx_delta",
            &ct_root,
            &idx_path,
            &dek,
            &tmpfs,
            &prev_idx,
        )
        .unwrap();

        // Populate a fresh clean tmpfs from ciphertext and verify 100% byte-for-byte equality!
        let verify_dir = tmp.path().join(format!("verify_{step}"));
        populate_tmpfs_from_encrypted_dir("sbx_delta", &ct_root, &idx_path, &dek, &verify_dir)
            .unwrap();
        for (rel, expected_bytes) in &model {
            let got = fs::read(verify_dir.join(rel)).expect("file must exist after flush");
            assert_eq!(&got, expected_bytes, "step={step} rel={rel} mismatch");
        }
        for rel in &names {
            if !model.contains_key(rel) {
                assert!(
                    !verify_dir.join(rel).exists(),
                    "step={step} deleted file '{rel}' resurrected!"
                );
            }
        }
    }

    // Simulate interrupted delta flush crash BEFORE index commit (`.pending`, `ct.delta_bak`, AND
    // `ct.delta_added.json`), including a double-crash partway through `recover_flush_paths`,
    // and assert recovery is idempotent and cleanly restores the committed state!
    for ensure_rel in ["ensure_a.txt", "sub/ensure_b.txt"] {
        if !model.contains_key(ensure_rel) {
            let p = tmpfs.join(ensure_rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            let data = format!("committed-{ensure_rel}").into_bytes();
            fs::write(&p, &data).unwrap();
            model.insert(ensure_rel.to_string(), data);
        }
    }
    let _ = flush_tmpfs_to_encrypted_dir_returning_index(
        "sbx_delta",
        &ct_root,
        &idx_path,
        &dek,
        &tmpfs,
        &prev_idx,
    )
    .unwrap();

    let snap_model = model.clone();
    let delta_bak = ct_root.with_file_name("ct.delta_bak");
    let delta_added = ct_root.with_file_name("ct.delta_added.json");
    let pending_marker = idx_path.with_file_name(".encrypted_index.json.pending");
    fs::create_dir_all(&delta_bak).unwrap();
    fs::write(&pending_marker, b"1").unwrap();

    let mut snap_iter = snap_model.iter();
    let (rel_a, _) = snap_iter.next().unwrap();
    let (rel_b, _) = snap_iter.next().unwrap();
    for rel in [rel_a, rel_b] {
        let orig_ct = ct_root.join(rel);
        let bak_file = delta_bak.join(rel);
        if let Some(par) = bak_file.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::copy(&orig_ct, &bak_file).unwrap();
        fs::write(&orig_ct, b"CORRUPTED_PARTIAL_WRITE").unwrap();
    }
    // Two newly-added uncommitted ciphertext files recorded in `.delta_added.json`
    let uncommitted = ["uncommitted_1.txt", "sub/uncommitted_2.txt"];
    for rel in uncommitted {
        let p = ct_root.join(rel);
        if let Some(par) = p.parent() {
            fs::create_dir_all(par).unwrap();
        }
        fs::write(&p, b"UNCOMMITTED_NEW_CIPHERTEXT").unwrap();
    }
    fs::write(&delta_added, serde_json::to_vec(&uncommitted).unwrap()).unwrap();

    // Simulate a crash partway through recovery: first uncommitted file removed & first backup
    // already moved back, while second uncommitted file, second backup, journal & `.pending` remain.
    fs::remove_file(ct_root.join(uncommitted[0])).unwrap();
    fs::rename(delta_bak.join(rel_a), ct_root.join(rel_a)).unwrap();

    // Second recovery pass MUST complete idempotently and restore exact committed state!
    recover_flush_paths(&ct_root, &idx_path).unwrap();
    assert!(!delta_bak.exists());
    assert!(!delta_added.exists());
    assert!(!pending_marker.exists());
    for rel in uncommitted {
        assert!(!ct_root.join(rel).exists(), "uncommitted file '{rel}' survived crash rollback");
    }
    // Repeated recovery on clean state is a safe no-op.
    recover_flush_paths(&ct_root, &idx_path).unwrap();

    let check_dir = tmp.path().join("after_crash");
    populate_tmpfs_from_encrypted_dir("sbx_delta", &ct_root, &idx_path, &dek, &check_dir)
        .unwrap();
    for (rel, expected_bytes) in &snap_model {
        assert_eq!(
            fs::read(check_dir.join(rel)).unwrap(),
            *expected_bytes,
            "committed file '{rel}' corrupted after double-crash recovery"
        );
    }

    // Also verify `enc_fs_write` + `enc_fs_read` work cleanly with cached DEK.
    let ctx = make_ctx(tmp.path().join("home_enc"), SyncMode::Off);
    let layout = SandboxLayout::new(&ctx, "sbx_enc_rw");
    layout.ensure_dirs().unwrap();
    enc_fs_write(&layout, &dek, "/workspace/k.txt", b"hello", false, true, None, 1024 * 1024)
        .unwrap();
    let ro = enc_fs_read(&layout, &dek, "/workspace/k.txt", 4096, None, None).unwrap();
    assert_eq!(ro.content, "hello");
}

// =========================================================================
// Property 18: `LocalBucketStore::list` prefix pruning ≡ naive full-scan filter
// =========================================================================
#[test]
fn prop_local_bucket_prefix_pruning_matches_full_scan() {
    let mut rng = Rng::new(0xC001_0018);
    let tmp = TempDir::new().unwrap();
    let store = LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap();

    let mut all_keys = BTreeSet::new();
    let dirs = ["sandboxes/sbx_1", "sandboxes/sbx_10", "sandboxes/sbx_2", "a/b", "a/bc", "x"];
    for _ in 0..80 {
        let dir = *rng.pick(&dirs);
        let sub = if rng.bool() {
            format!("{}/{}", rng.ascii_ident(1, 3), rng.ascii_ident(1, 4))
        } else {
            rng.ascii_ident(1, 5)
        };
        let key = format!("{dir}/{sub}");
        store.put(&key, b"v", None).unwrap();
        all_keys.insert(key);
    }

    let query_prefixes = [
        "",
        "sandboxes/",
        "sandboxes/sbx_1",
        "sandboxes/sbx_1/",
        "sandboxes/sbx_10",
        "sandboxes/sbx_10/",
        "sandboxes/sbx_2/",
        "sandboxes/sbx_999/",
        "a/",
        "a/b",
        "a/b/",
        "a/bc",
        "a/bc/",
        "x/",
        "nonexistent/",
    ];
    for pref in query_prefixes {
        let got: Vec<String> = store.list(pref).unwrap().into_iter().map(|m| m.key).collect();
        let expected: Vec<String> = all_keys
            .iter()
            .filter(|k| k.starts_with(pref))
            .cloned()
            .collect();
        assert_eq!(got, expected, "prefix pruning mismatch for prefix={pref:?}");
    }
    // Random prefix substrings of existing keys
    let key_vec: Vec<String> = all_keys.iter().cloned().collect();
    for _ in 0..100 {
        let k = rng.pick(&key_vec);
        let cut = 1 + rng.range(k.len());
        let pref = &k[..cut];
        let got: Vec<String> = store.list(pref).unwrap().into_iter().map(|m| m.key).collect();
        let expected: Vec<String> = all_keys
            .iter()
            .filter(|x| x.starts_with(pref))
            .cloned()
            .collect();
        assert_eq!(got, expected, "random prefix mismatch for prefix={pref:?}");
    }
}

// =========================================================================
// Property 19: FM-04 / I-22 — Storage-level RW volume fencing (`_volumes/`)
//              cross-sandbox exclusion, nested prefix coverage & epoch monotonicity
// =========================================================================
#[test]
fn prop_volume_write_fence_cross_sandbox_exclusion_and_epoch_monotonicity() {
    let mut rng = Rng::new(0xC001_0019);
    let tmp = TempDir::new().unwrap();
    let store = LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap();

    let put_manifest = |id: &str, epoch: u64| {
        SyncEngine::write_fence(id, "worker-a", epoch, &store).unwrap();
    };

    for i in 0..40 {
        let team = format!("team_{}", rng.ascii_ident(2, 5));
        let vol = format!("vol_{i}_{}", rng.ascii_ident(2, 5));
        let prefix = format!("{team}/{vol}");
        // Key canonicalization equivalence for volume fence keys
        assert_eq!(volume_fence_key(&prefix), volume_fence_key(&format!("/{prefix}/")));
        assert_eq!(volume_fence_key(&prefix), volume_fence_key(&format!("{team}//{vol}")));

        let sbx_a = format!("sbx_a_{i}");
        let sbx_b = format!("sbx_b_{i}");
        let epoch_a = 2 + (rng.next_u64() % 50);
        let epoch_b = 1 + (rng.next_u64() % 50);

        put_manifest(&sbx_a, epoch_a);
        put_manifest(&sbx_b, epoch_b);

        // 1) Write initial volume fence for sbx_a and verify round-trip + epoch monotonicity
        write_volume_fence(&store, &prefix, &sbx_a, epoch_a).unwrap();
        let rec = read_volume_fence(&store, &prefix).unwrap().expect("fence must exist");
        assert_eq!(rec.prefix, prefix);
        assert_eq!(rec.owner_sandbox_id, sbx_a);
        assert_eq!(rec.owner_lease_epoch, epoch_a);

        // Same-sandbox epoch regression MUST fail closed with LeaseFenced
        let reg_err = write_volume_fence(&store, &prefix, &sbx_a, epoch_a - 1).unwrap_err();
        assert_eq!(reg_err.code, ErrorCode::LeaseFenced);
        // Same-sandbox idempotent write at identical epoch succeeds
        write_volume_fence(&store, &prefix, &sbx_a, epoch_a).unwrap();

        // 2) Active owner sbx_a can publish under `{prefix}/{file}`
        let file_a = tmp.path().join(format!("a_{i}.bin"));
        let data_a = format!("from-a-{i}").into_bytes();
        fs::write(&file_a, &data_a).unwrap();
        let obj_key = format!("{prefix}/item.txt");
        publish_volume_write(&sbx_a, epoch_a, &[(obj_key.clone(), file_a.clone())], &[], &store)
            .unwrap();
        assert_eq!(store.get(&obj_key).unwrap().unwrap(), data_a);

        // 3) Cross-sandbox handoff to sbx_b (either exact prefix OR child -> parent handoff)
        let fence_target = if rng.bool() { prefix.clone() } else { team.clone() };
        write_volume_fence(&store, &fence_target, &sbx_b, epoch_b).unwrap();
        if fence_target != prefix {
            // Child -> parent handoff automatically cleans up superseded descendant fence!
            assert!(
                read_volume_fence(&store, &prefix).unwrap().is_none(),
                "superseded child fence '{prefix}' must be removed on parent handoff"
            );
        }

        // Partitioned prior owner sbx_a attempts to publish directly AND into a nested child key:
        // BOTH MUST fail closed with LeaseFenced without mutating remote object!
        let stale_file = tmp.path().join(format!("stale_{i}.bin"));
        fs::write(&stale_file, b"STALE_ZOMBIE_WRITE").unwrap();
        let err_direct = publish_volume_write(
            &sbx_a,
            epoch_a,
            &[(obj_key.clone(), stale_file.clone())],
            &[],
            &store,
        )
        .unwrap_err();
        assert_eq!(err_direct.code, ErrorCode::LeaseFenced);

        let nested_key = format!("{prefix}/deep/nested/file.txt");
        let err_nested = publish_volume_write(
            &sbx_a,
            epoch_a,
            &[(nested_key.clone(), stale_file.clone())],
            &[],
            &store,
        )
        .unwrap_err();
        assert_eq!(err_nested.code, ErrorCode::LeaseFenced);
        assert_eq!(store.get(&obj_key).unwrap().unwrap(), data_a);
        assert!(store.get(&nested_key).unwrap().is_none());

        // 4) New owner sbx_b publishes directly under the handed-off prefix (no manual double-fence!)
        let file_b = tmp.path().join(format!("b_{i}.bin"));
        let data_b = format!("from-b-{i}").into_bytes();
        fs::write(&file_b, &data_b).unwrap();
        publish_volume_write(&sbx_b, epoch_b, &[(obj_key.clone(), file_b)], &[], &store).unwrap();
        assert_eq!(store.get(&obj_key).unwrap().unwrap(), data_b);

        // 5) Parent -> child & concurrent siblings natural handoff:
        //    sbx_c1 claims `{prefix}/sub1`, sbx_c2 claims sibling `{prefix}/sub2`.
        //    Superseded parent fence (`fence_target`) is removed, sbx_b is fenced on both subtrees,
        //    and siblings publish independently while mutually fencing each other!
        let sbx_c1 = format!("sbx_c1_{i}");
        let sbx_c2 = format!("sbx_c2_{i}");
        let (ep_c1, ep_c2) = (1 + (rng.next_u64() % 20), 1 + (rng.next_u64() % 20));
        put_manifest(&sbx_c1, ep_c1);
        put_manifest(&sbx_c2, ep_c2);
        let sub1 = format!("{prefix}/sub1");
        let sub2 = format!("{prefix}/sub2");
        write_volume_fence(&store, &sub1, &sbx_c1, ep_c1).unwrap();
        write_volume_fence(&store, &sub2, &sbx_c2, ep_c2).unwrap();
        assert!(
            read_volume_fence(&store, &fence_target).unwrap().is_none(),
            "superseded parent fence '{fence_target}' must be removed on child handoff"
        );
        // Prior parent owner sbx_b is now fenced across both child subtrees
        assert_eq!(
            publish_volume_write(
                &sbx_b,
                epoch_b,
                &[(format!("{sub1}/stale.txt"), stale_file.clone())],
                &[],
                &store,
            )
            .unwrap_err()
            .code,
            ErrorCode::LeaseFenced
        );
        // Siblings publish cleanly into their own prefixes and cannot cross-write each other
        let file_c1 = tmp.path().join(format!("c1_{i}.bin"));
        let file_c2 = tmp.path().join(format!("c2_{i}.bin"));
        fs::write(&file_c1, b"sib1").unwrap();
        fs::write(&file_c2, b"sib2").unwrap();
        publish_volume_write(&sbx_c1, ep_c1, &[(format!("{sub1}/ok.txt"), file_c1.clone())], &[], &store).unwrap();
        publish_volume_write(&sbx_c2, ep_c2, &[(format!("{sub2}/ok.txt"), file_c2)], &[], &store).unwrap();
        assert_eq!(
            publish_volume_write(&sbx_c1, ep_c1, &[(format!("{sub2}/cross.txt"), file_c1)], &[], &store)
                .unwrap_err()
                .code,
            ErrorCode::LeaseFenced
        );
    }
}
