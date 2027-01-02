//! Regression tests for Phase 2 Runtime / Isolation / Network Gateway / Image / Crypto fixes (RT-01 .. RT-10).

use rsandbox::cli::{CreateArgs, ExecArgs};
use rsandbox::config::{AppContext, NetworkPolicy, SandboxConfig, StorageDriverKind, SyncMode};
use rsandbox::crypto::Kek;
use rsandbox::error::ErrorCode;
use rsandbox::image::bootstrap::bootstrap_image;
use rsandbox::image::oci::{OciPullOptions, pull_oci_image, resolve_public_socket_addrs, validate_public_remote_url};
use rsandbox::image::{pack_dir_targz_to_writer, pack_dir_targz_with_sha256};
use rsandbox::runtime::SandboxManager;
use rsandbox::runtime::is_forbidden_cli_bound_env_key;
use rsandbox::runtime::linux::{
    allow_cmds_trusted_bin_dirs, default_ld_mask_files_for_arch, format_encrypted_tmpfs_opts,
    is_locked_etc_entry, unescape_mountinfo_path,
};
use rsandbox::runtime::net_gateway::caller_id::{
    SocketProto, check_smaps_exec_mappings_reader, is_allowed_cli_exec_mapping,
    is_mountinfo_path_readonly, parse_proc_net_matching_inodes, rank_candidate_socket_inodes,
};
use rsandbox::runtime::net_gateway::normalize_gateway_hostname;
use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::net::Ipv4Addr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::TempDir;

// =========================================================================
// RT-01: Dirfd-anchored `pack_dir_targz` defends against symlink-swap TOCTOU
// =========================================================================
#[cfg(target_os = "linux")]
#[test]
fn rt01_pack_dir_targz_resists_concurrent_symlink_swap_and_preserves_host_modes() {
    let tmp = TempDir::new().unwrap();
    let host_secret_dir = tmp.path().join("host_secrets");
    fs::create_dir_all(&host_secret_dir).unwrap();
    let host_readable = host_secret_dir.join("id_rsa");
    fs::write(&host_readable, b"HOST_PRIVATE_KEY_DO_NOT_EXFILTRATE").unwrap();
    let host_zero_mode = host_secret_dir.join("locked.key");
    fs::write(&host_zero_mode, b"HOST_LOCKED_SECRET_000").unwrap();
    fs::set_permissions(&host_zero_mode, fs::Permissions::from_mode(0o000)).unwrap();

    let src = tmp.path().join("upper");
    let real_d = src.join("d");
    let backup_d = src.join("d_real");
    fs::create_dir_all(&real_d).unwrap();
    fs::write(real_d.join("safe.txt"), b"sandbox-content").unwrap();
    // Add sibling files so packing does real work while the race thread swaps `d`.
    for i in 0..32 {
        fs::write(src.join(format!("pad_{i:02}.bin")), vec![b'A'; 4096]).unwrap();
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let d_bg = real_d.clone();
    let bak_bg = backup_d.clone();
    let target_bg = host_secret_dir.clone();
    let racer = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            if fs::rename(&d_bg, &bak_bg).is_ok() {
                let _ = symlink(&target_bg, &d_bg);
                std::thread::yield_now();
                let _ = fs::remove_file(&d_bg);
                let _ = fs::rename(&bak_bg, &d_bg);
            }
        }
    });

    for round in 0..40 {
        let mut tar_gz = Vec::new();
        pack_dir_targz_to_writer(&src, &mut tar_gz).unwrap();
        // Inspect the raw tar archive entries directly (do NOT unpack and follow archived symlinks
        // onto the host filesystem!): verify no host secret file or payload ever entered the tar.
        let mut archive =
            tar::Archive::new(flate2::read::MultiGzDecoder::new(Cursor::new(&tar_gz)));
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path_str = entry.path().unwrap().to_string_lossy().to_string();
            let etype = entry.header().entry_type();
            assert!(
                !path_str.ends_with("id_rsa") && !path_str.ends_with("locked.key"),
                "round {round}: host secret path '{path_str}' ({etype:?}) exfiltrated into archive!"
            );
            if etype.is_file() {
                let mut payload = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut payload).unwrap();
                assert!(
                    !payload
                        .windows(b"HOST_PRIVATE_KEY".len())
                        .any(|w| w == b"HOST_PRIVATE_KEY")
                        && !payload
                            .windows(b"HOST_LOCKED_SECRET".len())
                            .any(|w| w == b"HOST_LOCKED_SECRET"),
                    "round {round}: host secret payload exfiltrated inside '{path_str}'!"
                );
            }
        }
    }

    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();

    // Host file permissions must never have been altered by ModeRestoreGuard.
    let mode = fs::symlink_metadata(&host_zero_mode).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&host_zero_mode, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(mode, 0o000, "host 0000 file mode was modified outside archive root");

    // Static tree with 0000 file/dir packs deterministically and restores modes.
    let static_tree = tmp.path().join("static_tree");
    let locked_sub = static_tree.join("sub");
    fs::create_dir_all(&locked_sub).unwrap();
    let locked_f = locked_sub.join("secret.txt");
    fs::write(&locked_f, b"hello-0000").unwrap();
    fs::set_permissions(&locked_f, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();
    let sha1 = pack_dir_targz_with_sha256(&static_tree, &tmp.path().join("s1.tar.gz")).unwrap();
    let sha2 = pack_dir_targz_with_sha256(&static_tree, &tmp.path().join("s2.tar.gz")).unwrap();
    assert_eq!(sha1, sha2, "deterministic dirfd pack must yield identical SHA-256");
    // Verify the archived 0000 file payload was actually captured with preserved 0000 mode.
    let s1_bytes = fs::read(tmp.path().join("s1.tar.gz")).unwrap();
    let mut s1_ar = tar::Archive::new(flate2::read::MultiGzDecoder::new(Cursor::new(s1_bytes)));
    let mut found_secret = false;
    for entry in s1_ar.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.path().unwrap().to_string_lossy() == "sub/secret.txt" {
            let mut body = Vec::new();
            std::io::Read::read_to_end(&mut entry, &mut body).unwrap();
            assert_eq!(body, b"hello-0000");
            assert_eq!(entry.header().mode().unwrap() & 0o7777, 0o000);
            found_secret = true;
        }
    }
    assert!(found_secret, "sub/secret.txt missing from deterministic 0000 archive");
    let sub_mode = fs::symlink_metadata(&locked_sub).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o700)).unwrap();
    let file_mode = fs::symlink_metadata(&locked_f).unwrap().permissions().mode() & 0o7777;
    fs::set_permissions(&locked_f, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(sub_mode, 0o000, "dir mode must be restored via fchmod");
    assert_eq!(file_mode, 0o000, "file mode must be restored via fchmod");
}

// =========================================================================
// RT-02: OCI & Bootstrap unified RFC 6890 SSRF, initial URL & resolver checks
// =========================================================================
#[test]
fn rt02_oci_and_bootstrap_ssrf_blocks_rfc6890_and_initial_urls() {
    for bad_url in [
        "https://[64:ff9b::169.254.169.254]/v2/",
        "https://[64:ff9b:1::1]/v2/",
        "https://[2002:a9fe:a9fe::1]/v2/",
        "https://[2001:0000::1]/v2/",
        "https://[::ffff:0:169.254.169.254]/v2/",
        "https://[fec0::1]/v2/",
        "https://[100::1]/v2/",
        "https://[2001:2::1]/v2/",
        "https://[2001:db8::1]/v2/",
        "https://198.18.0.1/v2/",
        "https://240.0.0.1/v2/",
    ] {
        assert!(
            validate_public_remote_url(bad_url, false).is_err(),
            "RFC 6890 special URL '{bad_url}' must be rejected"
        );
    }

    for bad_netloc in [
        "localhost:443",
        "api.localhost:443",
        "127.0.0.1:443",
        "169.254.169.254:443",
        "[::1]:443",
        "[64:ff9b::127.0.0.1]:443",
        "[2002:7f00:0001::1]:443",
    ] {
        assert!(
            resolve_public_socket_addrs(bad_netloc).is_err(),
            "PublicOnlyResolver must reject '{bad_netloc}'"
        );
    }
    assert!(resolve_public_socket_addrs("1.1.1.1:443").is_ok());

    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().join("home"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    // Initial OCI registry URL pointing to cloud metadata or NAT64 loopback must fail immediately.
    for evil_ref in ["169.254.169.254/app:v1", "[64:ff9b::127.0.0.1]:443/app:v1"] {
        let err = pull_oci_image(
            &ctx,
            &OciPullOptions {
                reference: evil_ref.into(),
                insecure_http: false,
                use_docker_config: false,
                ..Default::default()
            },
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::RegistryError, "unexpected error for {evil_ref}: {err}");
    }

    // Bootstrap initial HTTPS URL pointing to non-public IP must fail immediately.
    let err = bootstrap_image(
        &ctx,
        "evil-boot",
        None,
        Some("https://169.254.169.254/rootfs.tar.gz"),
        false,
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RegistryError);
}

// =========================================================================
// RT-04: Multi-dot hostname rejection, UDP specificity ranking, bounded smaps
// =========================================================================
#[test]
fn rt04_multidot_hostname_udp_specificity_and_bounded_smaps() {
    assert_eq!(normalize_gateway_hostname("Example.COM."), Some("example.com".into()));
    assert_eq!(normalize_gateway_hostname("example.com"), Some("example.com".into()));
    for bad in ["", ".", "..", "example.com..", "example.com...", "a..b.com"] {
        assert_eq!(normalize_gateway_hostname(bad), None, "must reject '{bad}'");
    }

    // Construct `/proc/net/udp` with wildcard `0.0.0.0:44444` (inode 100) BEFORE exact `127.0.0.1:44444 -> 127.0.0.53:53` (inode 200).
    let lo_hex = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
    let dns_hex = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 53]));
    let p_hex = format!("{:04X}", 44444u16);
    let d_hex = format!("{:04X}", 53u16);
    let udp_tbl = format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 00000000:{p_hex} 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 100\n\
           1: {lo_hex}:{p_hex} 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 150\n\
           2: {lo_hex}:{p_hex} {dns_hex}:{d_hex} 01 00000000:00000000 00:00000000 00000000  1000        0 200\n"
    );
    let matches = parse_proc_net_matching_inodes(
        &udp_tbl,
        false,
        SocketProto::Udp,
        Ipv4Addr::LOCALHOST,
        44444,
        Ipv4Addr::new(127, 0, 0, 53),
        53,
    );
    let ranked = rank_candidate_socket_inodes(matches);
    assert_eq!(ranked, vec![200, 150, 100], "exact tuple must outrank exact-local and wildcard, and all candidates must be retained");

    // Bounded streaming `smaps` reader rejects oversized streams fail-closed.
    let vma_block = "7f000000-7f010000 r-xp 00000000 00:26 100 /usr/lib/libc.so.6\nAnonymous:             0 kB\nSwap:                  0 kB\n";
    assert_eq!(
        check_smaps_exec_mappings_reader(Cursor::new(vma_block.as_bytes()), 1024, "/usr/bin/curl", |_, _| true),
        None
    );
    let oversized = vma_block.repeat(100);
    assert_eq!(
        check_smaps_exec_mappings_reader(Cursor::new(oversized.as_bytes()), 512, "/usr/bin/curl", |_, _| true),
        Some("CLI_PROC_UNREADABLE")
    );
    // Single huge line without newlines is also strictly capped.
    let no_newline_bomb = vec![b'A'; 4096];
    assert_eq!(
        check_smaps_exec_mappings_reader(Cursor::new(no_newline_bomb), 512, "/usr/bin/curl", |_, _| true),
        Some("CLI_PROC_UNREADABLE")
    );
}

// =========================================================================
// RT-05: Supervisor `--stream-stdio` burst output without lost-wakeup stall
// =========================================================================
#[cfg(target_os = "linux")]
#[test]
fn rt05_supervisor_stream_stdio_burst_no_lost_wakeup() {
    use nix::fcntl::OFlag;
    use nix::unistd::{ForkResult, dup2, fork, pipe2};
    use rsandbox::runtime::supervisor::supervise_execution;
    use std::os::fd::AsRawFd;

    let (out_r, out_w) = pipe2(OFlag::O_CLOEXEC).unwrap();
    let (err_r, err_w) = pipe2(OFlag::O_CLOEXEC).unwrap();
    let (st_r, st_w) = pipe2(OFlag::O_CLOEXEC).unwrap();

    match unsafe { fork() }.unwrap() {
        ForkResult::Child => {
            drop((out_r, err_r, st_r));
            // Write 64 small chunks rapidly to exercise stream-stdio mirroring and wakeup drain.
            let chunk = [b'.'; 32];
            for _ in 0..64 {
                let mut off = 0;
                while off < chunk.len() {
                    let n = unsafe { libc::write(out_w.as_raw_fd(), chunk[off..].as_ptr().cast(), chunk.len() - off) };
                    if n > 0 { off += n as usize; } else { break; }
                }
            }
            drop((out_w, err_w));
            let report = [0u8; 8];
            unsafe { let _ = libc::write(st_w.as_raw_fd(), report.as_ptr().cast(), 8); }
            drop(st_w);
            unsafe { libc::_exit(0) };
        }
        ForkResult::Parent { child } => {
            drop((out_w, err_w, st_w));
            // Redirect stdout temporarily to /dev/null only if desired, or let cargo test capture it.
            let _ = dup2;
            let started = std::time::Instant::now();
            let outcome = supervise_execution(
                child,
                child,
                None,
                None,
                None,
                None,
                out_r,
                err_r,
                st_r,
                3_000,
                1024 * 1024,
                true,
                false,
            )
            .unwrap();
            let _ = nix::sys::wait::waitpid(child, None);
            assert!(!outcome.timed_out, "must not stall or time out on stream-stdio burst");
            assert_eq!(outcome.exit_code, Some(0));
            assert_eq!(outcome.stdout.len(), 64 * 32);
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }
    }
}

// =========================================================================
// RT-06, RT-07, RT-08: Allow-cmds trusted PATH, unlimited tmpfs, unified locks
// =========================================================================
#[test]
fn rt06_rt07_rt08_trusted_bin_dirs_tmpfs_opts_and_unified_sys_locks() {
    // RT-06: `allow_cmds_trusted_bin_dirs` includes creation-time safe PATH dirs, strips forbidden ones.
    let mut cfg = SandboxConfig {
        id: "sbx_test00000001".into(),
        name: None,
        image: "golang".into(),
        image_digest: None,
        created_at: chrono::Utc::now(),
        writable_rootfs: true,
        sync_rootfs_upper: false,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Auto,
        allow_cmds: Some(vec!["go".into(), "sh".into()]),
        env: BTreeMap::from([(
            "PATH".into(),
            "/usr/local/go/bin:/opt/tools/bin:/tmp/evil:/workspace/bin:/usr/bin".into(),
        )]),
        limits: Default::default(),
        network_policy: NetworkPolicy::Isolated,
        cli_net_bindings: BTreeMap::new(),
        encryption: None,
        keychain_encryption: None,
        keychain_db: None,
    };
    let trusted = allow_cmds_trusted_bin_dirs(&cfg);
    assert_eq!(trusted[0], "/usr/local/go/bin");
    assert_eq!(trusted[1], "/opt/tools/bin");
    assert!(trusted.iter().any(|d| d == "/usr/bin"));
    assert!(!trusted.iter().any(|d| d == "/tmp/evil" || d == "/workspace/bin"));
    #[cfg(target_os = "linux")]
    {
        let extra = rsandbox::runtime::linux::mount::extra_locked_system_paths(&cfg);
        assert!(extra.contains(&"opt".to_string()), "custom /opt/tools/bin parent must be locked");
        assert!(!extra.contains(&"root".to_string()), "runtime paths not in cfg.env must not enter locked/trusted dirs");
    }
    cfg.env.clear();
    assert_eq!(
        allow_cmds_trusted_bin_dirs(&cfg),
        vec!["/usr/local/bin", "/usr/local/sbin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"]
    );

    // RT-07: Unlimited storage quota (0) omits `size=` instead of capping encrypted tmpfs to 1 MiB.
    assert_eq!(format_encrypted_tmpfs_opts(0, 1), "mode=0700");
    assert_eq!(format_encrypted_tmpfs_opts(0, 2), "mode=0700");
    assert_eq!(format_encrypted_tmpfs_opts(512, 1), "size=1048576,mode=0700");
    assert_eq!(format_encrypted_tmpfs_opts(512, 2), "size=2097152,mode=0700");
    assert_eq!(format_encrypted_tmpfs_opts(64 * 1024 * 1024, 1), "size=67108864,mode=0700");

    // RT-08: Unified RO system-lock spec covers `/usr/libexec`, `/etc/pki`, generalized musl arches, and dangerous env vars.
    assert!(is_allowed_cli_exec_mapping("/usr/libexec/git-core/libhelper.so", "/usr/bin/git"));
    assert!(!is_allowed_cli_exec_mapping("/etc/pki/evil.so", "/usr/bin/curl"));
    assert!(is_locked_etc_entry("ssl", &[]));
    assert!(is_locked_etc_entry("pki", &[]));
    assert!(is_locked_etc_entry("ld.so.preload", &[]));
    assert!(is_locked_etc_entry("ld-musl-riscv64.path", &[]));
    assert!(is_locked_etc_entry("custom", &["etc/custom".to_string()]));
    assert!(!is_locked_etc_entry("hosts", &[]));

    let riscv_masks = default_ld_mask_files_for_arch("riscv64");
    assert!(riscv_masks.contains(&"etc/ld.so.preload".to_string()));
    assert!(riscv_masks.contains(&"etc/ld-musl-riscv64.path".to_string()));
    let arm_masks = default_ld_mask_files_for_arch("arm");
    assert!(arm_masks.contains(&"etc/ld-musl-armhf.path".to_string()));

    assert!(is_forbidden_cli_bound_env_key("GLIBC_TUNABLES"));
    assert!(is_forbidden_cli_bound_env_key("OPENSSL_CONF_INCLUDE"));
    assert!(is_forbidden_cli_bound_env_key("LD_PRELOAD"));
    assert!(!is_forbidden_cli_bound_env_key("HOME"));

    assert_eq!(unescape_mountinfo_path(r"/usr/local/my\040lib"), "/usr/local/my lib");
    assert!(is_mountinfo_path_readonly(
        "10 1 0:1 / / ro,relatime - overlay overlay rw\n",
        "/usr/libexec/libhelper.so"
    ));
}

// =========================================================================
// RT-09: Closed / duplicate raw FD arguments rejected before `from_raw_fd`
// =========================================================================
#[test]
fn rt09_raw_fd_validation_rejects_closed_and_duplicate_fds() {
    let err = Kek::load_from_fd(99_999).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    let tmp = TempDir::new().unwrap();
    let mgr = SandboxManager::new(AppContext {
        home_dir: tmp.path().join("home"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    })
    .unwrap();

    // Create a minimal local image + sandbox to reach exec's FD checks.
    let img_src = tmp.path().join("img_src");
    fs::create_dir_all(img_src.join("bin")).unwrap();
    rsandbox::image::import::import_image(&mgr.ctx, "tiny", &img_src, false, None).unwrap();
    let mut cargs = CreateArgs::default_for_test("tiny");
    let (cfg, _) = mgr.create(&cargs).unwrap();
    let _ = &mut cargs;

    let mut eargs = ExecArgs::default_for_test(&cfg.id, vec!["true".into()]);
    eargs.sync_ctrl_fd = Some(99_998);
    eargs.keychain_fd = Some(99_998);
    let dup_err = mgr.exec(&eargs).unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::InvalidArgument);
    assert!(dup_err.message.contains("same file descriptor"), "got: {}", dup_err.message);

    eargs.sync_ctrl_fd = None;
    eargs.keychain_fd = Some(99_997);
    let closed_err = mgr.exec(&eargs).unwrap_err();
    assert_eq!(closed_err.code, ErrorCode::InvalidArgument);
    assert!(closed_err.message.contains("open file descriptor"), "got: {}", closed_err.message);
}

// =========================================================================
// Live Linux Sandbox E2E regressions: RT-06, RT-07, RT-08, RT-03
// =========================================================================
#[cfg(target_os = "linux")]
mod linux_e2e {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;
    use std::process::Command;

    fn install_elf_with_libs(host_bin: &Path, dst_in_rootfs: &str, rootfs: &Path) {
        let dst = rootfs.join(dst_in_rootfs.trim_start_matches('/'));
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::copy(host_bin, &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();

        let ldd = Command::new("ldd").arg(host_bin).output().expect("run ldd");
        let text = String::from_utf8_lossy(&ldd.stdout);
        let mut libs = BTreeSet::new();
        for line in text.lines() {
            for tok in line.split_whitespace() {
                if tok.starts_with('/') && Path::new(tok).exists() {
                    libs.insert(tok.to_string());
                }
            }
        }
        for lib in libs {
            let dst_lib = rootfs.join(lib.trim_start_matches('/'));
            if !dst_lib.exists() {
                if let Some(p) = dst_lib.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                fs::copy(&lib, &dst_lib).unwrap();
                fs::set_permissions(&dst_lib, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }

    fn which_host(cmd: &str) -> String {
        for dir in ["/usr/bin", "/bin", "/usr/sbin", "/sbin"] {
            let candidate = Path::new(dir).join(cmd);
            if candidate.is_file() {
                return candidate.to_string_lossy().to_string();
            }
        }
        panic!("missing host external binary for {cmd}");
    }

    fn build_mini_rootfs(dir: &Path) {
        fs::create_dir_all(dir).unwrap();
        for cmd in ["sh", "true", "cp", "dd", "cat", "chmod"] {
            let hp = which_host(cmd);
            install_elf_with_libs(Path::new(&hp), &format!("/bin/{cmd}"), dir);
        }
        // Custom non-standard OCI toolchain binary under `/opt/toolchain/bin/mytool` (RT-06)
        let true_bin = which_host("true");
        install_elf_with_libs(Path::new(&true_bin), "/opt/toolchain/bin/mytool", dir);
        // RHEL/Fedora/Amazon Linux OpenSSL config layout under `/etc/pki/tls/openssl.cnf` (RT-08)
        fs::create_dir_all(dir.join("etc/pki/tls")).unwrap();
        fs::write(dir.join("etc/pki/tls/openssl.cnf"), b"# original rhel openssl.cnf\n").unwrap();
    }

    #[test]
    fn rt06_rt08_live_sandbox_oci_allow_cmds_path_hijack_and_etc_pki_ro() {
        let tmp = TempDir::new().unwrap();
        let rootfs_src = tmp.path().join("rootfs_src");
        build_mini_rootfs(&rootfs_src);

        let mgr = SandboxManager::new(AppContext {
            home_dir: tmp.path().join("home"),
            sync_mode: SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        })
        .unwrap();
        rsandbox::image::import::import_image(&mgr.ctx, "e2e", &rootfs_src, false, None).unwrap();

        // RT-06: `--allow-cmds` with custom OCI PATH `/opt/toolchain/bin` + `--writable-rootfs`.
        let mut cargs = CreateArgs::default_for_test("e2e");
        cargs.writable_rootfs = true;
        cargs.allow_cmds = Some(vec!["sh".into(), "cp".into(), "chmod".into(), "mytool".into()]);
        cargs.env = vec!["PATH=/opt/toolchain/bin:/usr/bin:/bin".into()];
        let (cfg, _) = mgr.create(&cargs).unwrap();

        // Bare `mytool` AND explicit `/opt/toolchain/bin/mytool` must both succeed!
        let (_, r1, _) = mgr.exec(&ExecArgs::default_for_test(&cfg.id, vec!["mytool".into()])).unwrap();
        assert_eq!(r1.exit_code, Some(0), "bare custom-PATH command failed: {}", r1.stderr);
        let (_, r2, _) = mgr.exec(&ExecArgs::default_for_test(&cfg.id, vec!["/opt/toolchain/bin/mytool".into()])).unwrap();
        assert_eq!(r2.exit_code, Some(0), "explicit custom-PATH command failed: {}", r2.stderr);

        // Exec 1 plants a rogue binary `/root/mytool` in writable rootfs.
        let (_, r_plant, _) = mgr
            .exec(&ExecArgs::default_for_test(
                &cfg.id,
                vec!["sh".into(), "-c".into(), "cp /bin/sh /root/mytool && chmod +x /root/mytool".into()],
            ))
            .unwrap();
        assert_eq!(r_plant.exit_code, Some(0), "plant failed: {}", r_plant.stderr);

        // Exec 2 attempts `--env PATH=/root:/bin` -> `/root` must be stripped from PATH and `/root/mytool` denied!
        let mut e_path = ExecArgs::default_for_test(&cfg.id, vec!["sh".into(), "-c".into(), "printf '%s' \"$PATH\"".into()]);
        e_path.env = vec!["PATH=/root:/bin".into()];
        let (_, r_env, _) = mgr.exec(&e_path).unwrap();
        assert_eq!(r_env.exit_code, Some(0));
        assert!(
            !r_env.stdout.split(':').any(|p| p == "/root"),
            "runtime --env PATH=/root leaked into sandbox PATH: {}",
            r_env.stdout
        );
        let mut e_hijack = ExecArgs::default_for_test(&cfg.id, vec!["/root/mytool".into(), "-c".into(), "echo pwned".into()]);
        e_hijack.env = vec!["PATH=/root:/bin".into()];
        let hijack_err = mgr.exec(&e_hijack).unwrap_err();
        assert_eq!(hijack_err.code, ErrorCode::CommandNotAllowed);

        // RT-08: `--writable-rootfs` + `cli_bound` locks `/etc/pki/tls/openssl.cnf` read-only.
        let mut cargs_pki = CreateArgs::default_for_test("e2e");
        cargs_pki.writable_rootfs = true;
        cargs_pki.bind_cli_net = vec!["/bin/true=https://example.com".into()];
        let (cfg_pki, _) = mgr.create(&cargs_pki).unwrap();
        let (_, r_pki, _) = mgr
            .exec(&ExecArgs::default_for_test(
                &cfg_pki.id,
                vec!["sh".into(), "-c".into(), "echo evil >> /etc/pki/tls/openssl.cnf".into()],
            ))
            .unwrap();
        assert_ne!(r_pki.exit_code, Some(0), "/etc/pki/tls/openssl.cnf must be read-only under cli_bound");

        // RT-08: `GLIBC_TUNABLES` and `OPENSSL_CONF_INCLUDE` are rejected when `cli_bound` is active.
        for bad_env in ["GLIBC_TUNABLES=glibc.malloc.check=1", "OPENSSL_CONF_INCLUDE=/workspace"] {
            let mut e_bad = ExecArgs::default_for_test(&cfg_pki.id, vec!["true".into()]);
            e_bad.env = vec![bad_env.into()];
            let err = mgr.exec(&e_bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::CliTampered, "expected CliTampered for {bad_env}");
        }
    }

    #[test]
    fn rt07_live_encrypted_sandbox_unlimited_quota_allows_over_2mb() {
        let tmp = TempDir::new().unwrap();
        let rootfs_src = tmp.path().join("rootfs_src");
        build_mini_rootfs(&rootfs_src);
        let kek = Kek::from_raw_material(b"test-master-key-rt07-unlimited-quota").unwrap();
        let mgr = SandboxManager::new(AppContext {
            home_dir: tmp.path().join("home"),
            sync_mode: SyncMode::Off,
            object_store_cfg: None,
            master_kek: Some(kek),
        })
        .unwrap();
        rsandbox::image::import::import_image(&mgr.ctx, "enc_e2e", &rootfs_src, false, None).unwrap();

        let mut cargs = CreateArgs::default_for_test("enc_e2e");
        cargs.encrypted = true;
        cargs.quota_mb = 0; // Unlimited quota: previously crushed encrypted tmpfs to 1 MiB!
        let (cfg, _) = mgr.create(&cargs).unwrap();
        assert_eq!(cfg.limits.storage_quota_bytes, 0);

        let (_, res, _) = mgr
            .exec(&ExecArgs::default_for_test(
                &cfg.id,
                vec!["dd".into(), "if=/dev/zero".into(), "of=/workspace/big.bin".into(), "bs=1048576".into(), "count=2".into()],
            ))
            .unwrap();
        assert_eq!(res.exit_code, Some(0), "writing 2 MiB to unlimited encrypted sandbox failed: {}", res.stderr);
    }

    #[test]
    fn rt03_anytcp_proxy_tunnel_aborts_if_caller_disappears_before_connect() {
        use rsandbox::config::{CliNetBinding, NetRule, NetworkLimits};
        use rsandbox::runtime::net_gateway::{PerCliNetFirewall, ShutdownSignal};
        use rsandbox::runtime::net_gateway::proxy::run_http_proxy_listener;
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::OwnedFd;
        use std::time::Duration;

        // Bind an upstream server that tracks whether any bytes ever arrived.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_saw_bytes = Arc::new(AtomicBool::new(false));
        let saw_bg = Arc::clone(&upstream_saw_bytes);
        let up_stop = Arc::new(AtomicBool::new(false));
        let up_stop_bg = Arc::clone(&up_stop);
        let _ = upstream_listener.set_nonblocking(true);
        let up_handle = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while !up_stop_bg.load(Ordering::Relaxed) && std::time::Instant::now() < deadline {
                if let Ok((mut s, _)) = upstream_listener.accept() {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
                    let mut buf = [0u8; 64];
                    if matches!(s.read(&mut buf), Ok(n) if n > 0) {
                        saw_bg.store(true, Ordering::Release);
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let shutdown = Arc::new(ShutdownSignal::new().unwrap());
        let (_, helper_fd): (OwnedFd, OwnedFd) = nix::sys::socket::socketpair(
            nix::sys::socket::AddressFamily::Unix,
            nix::sys::socket::SockType::SeqPacket,
            None,
            nix::sys::socket::SockFlag::SOCK_CLOEXEC,
        )
        .unwrap();

        let tmp = TempDir::new().unwrap();
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "/usr/bin/nonexistent-cli".into(),
            CliNetBinding {
                cli_path: "/usr/bin/nonexistent-cli".into(),
                sha256: "0".repeat(64),
                verify_argv0: None,
                rules: vec![NetRule::parse(&format!("tcp://127.0.0.1:{upstream_port}")).unwrap()],
                limits: NetworkLimits { max_connections: 4, max_bytes: 1024 * 1024, connect_timeout_ms: 1000, allow_private_ips: true },
            },
        );
        let fw = Arc::new(
            PerCliNetFirewall::new(std::process::id() as i32, tmp.path().to_path_buf(), bindings, helper_fd, Arc::clone(&shutdown))
                .unwrap(),
        );
        let fw_bg = Arc::clone(&fw);
        let sd_bg = Arc::clone(&shutdown);
        let proxy_handle = std::thread::spawn(move || run_http_proxy_listener(proxy_listener, fw_bg, sd_bg));

        // Unbound caller connecting with `CONNECT` + smuggled leftover payload must receive 403 and never touch upstream.
        let mut client = TcpStream::connect(proxy_addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\nSMUGGLED_PAYLOAD");
        let _ = client.write_all(req.as_bytes());
        let mut resp = Vec::new();
        let _ = client.read_to_end(&mut resp);
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.contains("403 Forbidden"), "expected 403 Forbidden, got: {resp_str}");
        assert!(!upstream_saw_bytes.load(Ordering::Acquire), "upstream must never receive smuggled payload");

        up_stop.store(true, Ordering::Relaxed);
        shutdown.trigger();
        let _ = proxy_handle.join();
        let _ = up_handle.join();
    }
}

trait TestArgsExt {
    fn default_for_test(image: &str) -> Self;
}
impl TestArgsExt for CreateArgs {
    fn default_for_test(image: &str) -> Self {
        Self {
            image: image.into(),
            name: None,
            allow_cmds: None,
            writable_rootfs: false,
            sync_rootfs_upper: false,
            sync_sealed_bins: false,
            storage_driver: StorageDriverKind::Auto,
            env: Vec::new(),
            quota_mb: 64,
            memory_mb: None,
            memory_high_mb: None,
            memory_swap_mb: None,
            address_space_mb: None,
            cpu_cores: None,
            cpu_weight: None,
            pids_max: None,
            cgroup_mode: Default::default(),
            timeout_ms: 10_000,
            limits_json: None,
            net: None,
            bind_cli_net: Vec::new(),
            max_net_mb: 16,
            allow_private_net: false,
            encrypted: false,
        }
    }
}

trait ExecArgsTestExt {
    fn default_for_test(sandbox: &str, command: Vec<String>) -> Self;
}
impl ExecArgsTestExt for ExecArgs {
    fn default_for_test(sandbox: &str, command: Vec<String>) -> Self {
        Self {
            sandbox: sandbox.into(),
            workdir: "/workspace".into(),
            env: Vec::new(),
            timeout_ms: Some(5_000),
            max_output_bytes: None,
            stdin: None,
            stdin_file: None,
            pass_stdin: false,
            mounts: Vec::new(),
            stream_stdio: false,
            tty: false,
            interactive: false,
            sync_ctrl_fd: None,
            keychain_keys_json: None,
            keychain_fd: None,
            cgroup_root: None,
            cgroup_leaf: None,
            cgroup_mode: None,
            command,
        }
    }
}
