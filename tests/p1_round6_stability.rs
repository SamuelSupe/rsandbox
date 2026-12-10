use rsandbox::cli::CreateArgs;
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::{CHUNK_SIZE, Dek, EncryptWriter, Kek};
use rsandbox::error::ErrorCode;
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::patch::{FsGrepOptions, grep_text_bytes};
use rsandbox::storage::{SandboxLayout, SandboxLock};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn make_ctx(home: PathBuf, store_root: Option<PathBuf>, kek: Option<Kek>) -> AppContext {
    AppContext {
        home_dir: home,
        sync_mode: if store_root.is_some() {
            SyncMode::Manual
        } else {
            SyncMode::Off
        },
        object_store_cfg: store_root.map(|root| ObjectStoreBackendConfig::LocalBucket {
            root,
            prefix: String::new(),
        }),
        master_kek: kek,
    }
}

fn import_tiny_image(ctx: &AppContext, tmp: &TempDir, with_store: bool) {
    let rootfs = tmp.path().join("tiny_rootfs");
    if !rootfs.exists() {
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        let sh = rootfs.join("bin/sh");
        fs::write(&sh, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&sh, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(rootfs.join("root_marker.txt"), b"from-base-image\n").unwrap();
    }
    let store = if with_store {
        ctx.object_store_cfg
            .as_ref()
            .map(|cfg| rsandbox::storage::object_store::build_object_store(cfg).unwrap())
    } else {
        None
    };
    import_image(ctx, "tiny", &rootfs, true, store.as_deref()).unwrap();
}

fn default_create_args(name: Option<&str>, encrypted: bool) -> CreateArgs {
    CreateArgs {
        name: name.map(str::to_string),
        image: "tiny".to_string(),
        net: None,
        allow_cmds: None,
        bind_cli_net: Vec::new(),
        max_net_mb: 16,
        allow_private_net: false,
        writable_rootfs: false,
        sync_rootfs_upper: false,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Auto,
        env: Vec::new(),
        quota_mb: 64,
        timeout_ms: 15_000,
        memory_mb: None,
        memory_high_mb: None,
        memory_swap_mb: None,
        address_space_mb: None,
        cpu_cores: None,
        cpu_weight: None,
        pids_max: None,
        cgroup_mode: Default::default(),
        limits_json: Some(serde_json::to_string(&ResourceLimits::default()).unwrap()),
        encrypted,
    }
}

/// R6-1: Once the underlying sink returns an I/O error, `EncryptWriter` must poison itself so
/// subsequent `write()` / `finish()` calls can never reuse an AES-256-GCM chunk nonce or emit
/// corrupted ciphertext.
#[test]
fn r6_encrypt_writer_poisons_after_sink_error() {
    struct FailAfterBytes {
        remaining: usize,
        buf: Vec<u8>,
    }
    impl Write for FailAfterBytes {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "injected sink failure"));
            }
            let take = data.len().min(self.remaining);
            self.buf.extend_from_slice(&data[..take]);
            self.remaining -= take;
            Ok(take)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let dek = Dek::generate().unwrap();
    let sink = FailAfterBytes {
        remaining: 40, // enough for header, fails mid first encrypted chunk
        buf: Vec::new(),
    };
    let mut writer = EncryptWriter::new(&dek, "test-aad", sink).unwrap();
    // Write CHUNK_SIZE + 1 bytes so EncryptWriter flushes the first full chunk and hits sink failure.
    let chunk = vec![0xABu8; CHUNK_SIZE + 1];
    let first_err = writer.write_all(&chunk).unwrap_err();
    assert_eq!(first_err.kind(), io::ErrorKind::WriteZero);

    // Subsequent writes and finish() MUST fail immediately due to poison state.
    let second_err = writer.write(b"more-plaintext").unwrap_err();
    assert_eq!(second_err.kind(), io::ErrorKind::Other);
    let finish_err = writer.finish().err().expect("finish must fail on poisoned EncryptWriter");
    assert_eq!(finish_err.code, ErrorCode::IoError);
}

/// R6-2: `SandboxLock::exclusive_blocking` must reject a symlink at the lock path via
/// `O_NOFOLLOW` (`ErrorCode::PathEscapeDenied`) promptly instead of spinning infinitely.
#[test]
fn r6_sandbox_lock_rejects_symlink_eloop_without_spinning() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("real_target");
    fs::write(&target, b"do-not-touch").unwrap();
    let lock_path = tmp.path().join(".sandbox.lock");
    std::os::unix::fs::symlink(&target, &lock_path).unwrap();

    let started = Instant::now();
    let err = SandboxLock::exclusive_blocking(&lock_path)
        .err()
        .expect("symlink lock path must be rejected");
    assert_eq!(err.code, ErrorCode::PathEscapeDenied);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "symlink rejection should be immediate, took {:?}",
        started.elapsed()
    );
}

/// R6-3: `grep_text_bytes` must cap both per-line display bytes (on UTF-8 char boundaries) and
/// total output bytes so huge matching files cannot exhaust memory.
#[test]
fn r6_fs_grep_bounds_output_bytes_and_long_lines() {
    let huge_line = format!("needle_{}\n", "€".repeat(12_000));
    let mut big_blob = Vec::with_capacity(24 * 1024 * 1024);
    for _ in 0..700 {
        big_blob.extend_from_slice(huge_line.as_bytes());
    }
    let opts = FsGrepOptions {
        pattern: "needle".into(),
        fixed_strings: true,
        case_insensitive: false,
        base_path: None,
        glob: None,
        context_before: 0,
        context_after: 0,
        max_matches: 2_000,
        max_file_bytes: 32 * 1024 * 1024,
    };
    let matcher = rsandbox::storage::patch::compile_grep_regex(&opts).unwrap();
    let mut matches = Vec::new();
    let _truncated = grep_text_bytes("/workspace/huge.txt", &big_blob, &matcher, 0, 0, opts.max_matches, &mut matches);

    assert!(!matches.is_empty());
    for m in &matches {
        assert!(
            m.text.len() <= 8 * 1024 + 32,
            "single match line must be capped near 8 KiB, got {}",
            m.text.len()
        );
    }
    let total_bytes: usize = matches.iter().map(|m| m.text.len()).sum();
    assert!(
        total_bytes <= 16 * 1024 * 1024 + 64 * 1024,
        "total grep match bytes exceeded cap: {total_bytes}"
    );
}

/// R6-4: `fs_write` with `append=true` performs copy-on-write atomic rename, preserving prior
/// bytes and appending cleanly.
#[test]
fn r6_fs_write_append_is_atomic_and_preserves_content() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), None, None);
    import_tiny_image(&ctx, &tmp, false);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("append-test"), false)).unwrap();

    mgr.fs_write(&cfg.id, "/workspace/log.txt", b"line1\n", false, true, None).unwrap();
    mgr.fs_write(&cfg.id, "/workspace/log.txt", b"line2\n", true, false, None).unwrap();

    let (_, read, _) = mgr.fs_read(&cfg.id, "/workspace/log.txt", 64 * 1024, None, None).unwrap();
    assert_eq!(read.content, "line1\nline2\n");
}

/// R6-5: Unencrypted `fs_open_download` caps reads at the snapshot file size so concurrent appends
/// cannot cause Content-Length vs body mismatch.
#[test]
fn r6_unencrypted_fs_download_caps_at_snapshot_size() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), None, None);
    import_tiny_image(&ctx, &tmp, false);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("dl-cap"), false)).unwrap();

    mgr.fs_write(&cfg.id, "/workspace/data.bin", b"0123456789", false, true, None).unwrap();
    let mut handle = mgr.fs_open_download(&cfg.id, "/workspace/data.bin").unwrap();
    assert_eq!(handle.size, 10);

    // Append more bytes on disk after the download handle was opened.
    let host_path = SandboxLayout::new(&ctx, &cfg.id).workspace_dir().join("data.bin");
    let mut f = fs::OpenOptions::new().append(true).open(&host_path).unwrap();
    f.write_all(b"EXTRA_TRAILING_BYTES").unwrap();

    let mut downloaded = Vec::new();
    handle.read_to_end(&mut downloaded).unwrap();
    assert_eq!(downloaded, b"0123456789");
}

/// R6-6: `chmod 000` files and directories inside a workspace must not break quota accounting,
/// `sync push/pull`, or `fork`, and must restore their `000` permissions afterward.
#[test]
fn r6_chmod_000_workspace_quota_sync_and_fork_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("node_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp, true);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("chmod000"), false)).unwrap();
    let layout_a = SandboxLayout::new(&ctx_a, &cfg.id);

    let locked_dir = layout_a.workspace_dir().join("sealed_dir");
    fs::create_dir_all(&locked_dir).unwrap();
    let locked_file = locked_dir.join("secret.dat");
    fs::write(&locked_file, b"hidden-payload-12345").unwrap();
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

    // 1. Quota usage calculation succeeds and includes the 000 file bytes.
    layout_a.invalidate_usage_cache();
    let bytes = layout_a.writable_usage_bytes();
    assert!(bytes >= 20, "expected >=20 bytes in usage calculation, got {bytes}");
    assert_eq!(fs::metadata(&locked_dir).unwrap().permissions().mode() & 0o777, 0o000);

    // 2. Push -> cold node pull succeeds and preserves payload & 000 modes.
    mgr_a.sync_push(&cfg.id, false).unwrap();
    assert_eq!(fs::metadata(&locked_dir).unwrap().permissions().mode() & 0o777, 0o000);

    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&cfg.id, false).unwrap();
    let b_dir = SandboxLayout::new(&ctx_b, &cfg.id).workspace_dir().join("sealed_dir");
    let b_file = b_dir.join("secret.dat");
    assert_eq!(fs::metadata(&b_dir).unwrap().permissions().mode() & 0o777, 0o000);
    fs::set_permissions(&b_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::metadata(&b_file).unwrap().permissions().mode() & 0o777, 0o000);
    fs::set_permissions(&b_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read(&b_file).unwrap(), b"hidden-payload-12345");

    // 3. Fork from source containing 000 dir/file also succeeds and restores source modes.
    let fork_opts = rsandbox::storage::fork::ForkOptions {
        name: Some("chmod000-fork".into()),
        from_snapshot: None,
        copy_keychain: true,
        quota_bytes_override: None,
    };
    let (forked, _) = mgr_a.fork(&cfg.id, &fork_opts).unwrap();
    assert_eq!(fs::metadata(&locked_dir).unwrap().permissions().mode() & 0o777, 0o000);
    let f_dir = SandboxLayout::new(&ctx_a, &forked.id).workspace_dir().join("sealed_dir");
    fs::set_permissions(&f_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let f_file = f_dir.join("secret.dat");
    fs::set_permissions(&f_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read(&f_file).unwrap(), b"hidden-payload-12345");

    // Restore source permissions so TempDir cleanup succeeds cleanly.
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o600)).unwrap();
}

/// R6-7: An image imported offline (no remote store configured at import time) must be
/// auto-packed and published on `sync_push` so a cold node can `sync_pull` the sandbox cleanly.
#[test]
fn r6_offline_image_auto_published_on_push_for_remote_pull() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    // Node A imports "tiny" WITHOUT publishing to bucket, then creates a sandbox and pushes WITH bucket.
    let ctx_a_offline = make_ctx(tmp.path().join("node_a"), None, None);
    import_tiny_image(&ctx_a_offline, &tmp, false);

    let ctx_a = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("offline-img"), false)).unwrap();
    mgr_a
        .fs_write(&cfg.id, "/workspace/hello.txt", b"offline-image-ok", false, true, None)
        .unwrap();
    mgr_a.sync_push(&cfg.id, false).unwrap();

    // Cold Node B has no local image cache at all; pull must auto-fetch the published image generation.
    let ctx_b = make_ctx(tmp.path().join("node_b"), Some(bucket), None);
    let mgr_b = SandboxManager::new(ctx_b).unwrap();
    mgr_b.sync_pull(&cfg.id, false).unwrap();
    let (_, read, _) = mgr_b
        .fs_read(&cfg.id, "/workspace/hello.txt", 64 * 1024, None, None)
        .unwrap();
    assert_eq!(read.content, "offline-image-ok");
}

/// R6-8: Rootless VFS must persist root-level deletions via `.rsbx_root_whiteouts.json`, and
/// `sync_pull(..., force=true)` must rebuild VFS state cleanly without resurrecting stale upper data.
#[test]
fn r6_vfs_root_whiteout_persisted_and_force_pull_resyncs() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx = make_ctx(tmp.path().join("node_a"), Some(bucket), None);
    import_tiny_image(&ctx, &tmp, true);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();

    let mut args = default_create_args(Some("vfs-whiteout"), false);
    args.writable_rootfs = true;
    args.sync_rootfs_upper = true;
    args.storage_driver = StorageDriverKind::Vfs;
    let (cfg, _) = mgr.create(&args).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);

    // Prepare VFS, remove root-level file `/root_marker.txt`, and sync back to upper.
    let (_, base_rootfs) = rsandbox::image::ImageManager::resolve_generation(
        &ctx,
        &cfg.image,
        cfg.image_digest.as_deref(),
        None,
    )
    .unwrap();
    rsandbox::storage::vfs::prepare_vfs_rootfs(&layout, &base_rootfs, true).unwrap();
    let vfs_root = layout.vfs_rootfs_dir();
    assert!(vfs_root.join("root_marker.txt").exists());
    fs::remove_file(vfs_root.join("root_marker.txt")).unwrap();
    rsandbox::storage::vfs::sync_vfs_changes_to_upper(&layout).unwrap();

    // Force a clean rebuild of VFS from base + upper and verify `/root_marker.txt` stays deleted!
    rsandbox::storage::vfs::remove_vfs_rootfs(&layout).unwrap();
    rsandbox::storage::vfs::prepare_vfs_rootfs(&layout, &base_rootfs, true).unwrap();
    assert!(
        !vfs_root.join("root_marker.txt").exists(),
        "root-level deletion must persist across VFS rebuild"
    );

    // Push rev 1 with `/workspace/v.txt = "v1"`, mutate local VFS + workspace, then `sync_pull(force=true)`.
    mgr.fs_write(&cfg.id, "/workspace/v.txt", b"v1", false, true, None).unwrap();
    mgr.sync_push(&cfg.id, false).unwrap();

    mgr.fs_write(&cfg.id, "/workspace/v.txt", b"dirty-local", false, true, None).unwrap();
    fs::write(vfs_root.join("stale_vfs_only.txt"), b"must-be-cleared").unwrap();
    mgr.sync_pull(&cfg.id, true).unwrap();

    let (_, read, _) = mgr.fs_read(&cfg.id, "/workspace/v.txt", 64 * 1024, None, None).unwrap();
    assert_eq!(read.content, "v1");
    rsandbox::storage::vfs::prepare_vfs_rootfs(&layout, &base_rootfs, true).unwrap();
    assert!(
        !vfs_root.join("stale_vfs_only.txt").exists(),
        "pull --force must invalidate stale local VFS cache"
    );
}
