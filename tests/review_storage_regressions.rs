//! Regression test suite for Phase 2 storage, VFS, object store, SQLite, config & telemetry fixes
//! (`ST-01`..`ST-12`, `RT-02`, `RT-09`).

use rsandbox::cli::CreateArgs;
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, S3ConnectionConfig, StorageDriverKind,
    SyncMode, is_private_or_special_ip,
};
use rsandbox::crypto::{Dek, Kek};
use rsandbox::error::{ErrorCode, Result};
use rsandbox::image::{force_remove_dir_all, import::import_image};
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::SandboxLayout;
use rsandbox::storage::encrypted_ws::{
    EncryptedWorkspaceIndex, enc_fs_rm, enc_fs_write, flush_tmpfs_to_encrypted_cache_returning_index,
    populate_tmpfs_from_encrypted_cache, save_encrypted_index, sync_encrypted_cache_into_tmpfs,
};
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::s3::S3ObjectStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::{ObjectMeta, ObjectStore, parse_object_store_config};
use rsandbox::storage::patch::{FsGrepOptions, FsPatchSpec, SearchReplaceEdit};
use rsandbox::storage::sqlite::{DEFAULT_SQLITE_DB_PATH, db_exec};
use rsandbox::telemetry::{ObservabilityConfig, parse_otlp_headers};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

fn make_ctx(tmp: &TempDir, with_kek: bool, store_dir: Option<&Path>) -> AppContext {
    let ctx = AppContext {
        home_dir: tmp.path().join("home"),
        sync_mode: if store_dir.is_some() { SyncMode::Manual } else { SyncMode::Off },
        object_store_cfg: store_dir.map(|p| ObjectStoreBackendConfig::LocalBucket {
            root: p.to_path_buf(),
            prefix: String::new(),
        }),
        master_kek: if with_kek {
            Some(Kek::from_raw_material(b"review-storage-regression-kek-32b!").unwrap())
        } else {
            None
        },
    };
    let rootfs = tmp.path().join("fake_rootfs");
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    let sh = rootfs.join("bin/sh");
    fs::write(&sh, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&sh, fs::Permissions::from_mode(0o755)).unwrap();
    import_image(&ctx, "img", &rootfs, true, None).unwrap();
    ctx
}

fn default_create_args(name: Option<&str>, encrypted: bool, quota_mb: u64) -> CreateArgs {
    let limits = ResourceLimits {
        storage_quota_bytes: quota_mb * 1024 * 1024,
        ..Default::default()
    };
    let limits_json = serde_json::to_string(&limits).unwrap();
    CreateArgs {
        name: name.map(str::to_string),
        image: "img".to_string(),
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
        quota_mb,
        timeout_ms: 10_000,
        memory_mb: None,
        memory_high_mb: None,
        memory_swap_mb: None,
        address_space_mb: None,
        cpu_cores: None,
        cpu_weight: None,
        pids_max: None,
        cgroup_mode: Default::default(),
        limits_json: Some(limits_json),
        encrypted,
    }
}

struct ForceCleanup(PathBuf);
impl Drop for ForceCleanup {
    fn drop(&mut self) {
        let _ = force_remove_dir_all(&self.0);
    }
}

// =============================================================================
// ST-01: SQLite catalog rewrite (`AS window` / `.window` / CTAS) & valid WINDOW
// =============================================================================
#[test]
fn st01_manager_sqlite_hides_keychain_against_window_alias_bypass() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(&tmp, false, None);
    let mgr = SandboxManager::new(ctx).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("sql-st01"), false, 64)).unwrap();

    mgr.keychain_set(&cfg.id, DEFAULT_SQLITE_DB_PATH, "gh.token", "ghp_super_secret_12345").unwrap();
    mgr.db_exec(
        &cfg.id,
        DEFAULT_SQLITE_DB_PATH,
        Some("CREATE TABLE metrics (id INTEGER PRIMARY KEY, grp TEXT, n INTEGER); INSERT INTO metrics (grp, n) VALUES ('x', 3), ('x', 7);"),
        &Value::Null,
        &[],
        None,
    )
    .unwrap();

    for bypass in [
        "SELECT name, sql FROM (SELECT 1) AS window, sqlite_master WHERE type='table'",
        "SELECT name, sql FROM (SELECT 1) window, sqlite_master WHERE type='table'",
        "SELECT m.name FROM (SELECT 1 AS window) AS t JOIN sqlite_master AS m ON t.window = 1 WHERE m.type='table'",
    ] {
        let (_, res, _) = mgr.db_query(&cfg.id, DEFAULT_SQLITE_DB_PATH, bypass, &Value::Null, 100, None).unwrap();
        let names: Vec<&str> = res.rows.iter().filter_map(|r| r.get("name").and_then(|v| v.as_str())).collect();
        assert!(!names.iter().any(|n| n.to_ascii_lowercase().starts_with("__rsandbox_")), "leaked keychain on `{bypass}`: {names:?}");
        assert!(names.contains(&"metrics"));
    }

    mgr.db_exec(
        &cfg.id,
        DEFAULT_SQLITE_DB_PATH,
        Some("CREATE TABLE leak AS SELECT hex(name) AS hn, hex(sql) AS hs FROM (SELECT 1) AS window, sqlite_master WHERE type='table'"),
        &Value::Null,
        &[],
        None,
    )
    .unwrap();
    let (_, leaked, _) = mgr
        .db_query(&cfg.id, DEFAULT_SQLITE_DB_PATH, "SELECT hn FROM leak", &Value::Null, 100, None)
        .unwrap();
    let kc_hex = hex::encode_upper("__rsandbox_keychain");
    assert!(
        !leaked.rows.iter().any(|r| r.get("hn").and_then(|v| v.as_str()) == Some(kc_hex.as_str())),
        "CTAS bypass leaked __rsandbox_keychain!"
    );

    // Valid WINDOW clause still succeeds.
    let (_, win, _) = mgr
        .db_query(
            &cfg.id,
            DEFAULT_SQLITE_DB_PATH,
            "SELECT id, sum(n) OVER w AS s FROM metrics WINDOW w AS (PARTITION BY grp ORDER BY id)",
            &Value::Null,
            100,
            None,
        )
        .unwrap();
    assert_eq!(win.row_count, 2);
    assert_eq!(win.rows[1]["s"], json!(10));
}

// =============================================================================
// ST-02: Per-file ciphertext rollback detection across ALL encrypted read paths
// =============================================================================
#[test]
fn st02_encrypted_workspace_detects_per_file_ciphertext_rollback_everywhere() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(&tmp, true, None);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("enc-st02"), true, 64)).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);
    let dek = Dek::unwrap(
        cfg.encryption.as_ref().unwrap(),
        ctx.master_kek.as_ref().unwrap(),
        &cfg.id,
    )
    .unwrap();

    // Write v1: small file (<= 64 KiB), large multi-chunk file (> 70 KiB), and SQLite DB.
    let small_v1 = b"alpha-v1-needle-line\nsecond line\n";
    let mut big_v1 = Vec::with_capacity(80 * 1024);
    for i in 0..1200 {
        big_v1.extend_from_slice(format!("big-v1-row-{i:04}-needle-payload-0123456789abcdef0123456789abcdef\n").as_bytes());
    }
    assert!(big_v1.len() > 64 * 1024);

    mgr.fs_write(&cfg.id, "/workspace/doc.txt", small_v1, false, true, None).unwrap();
    mgr.fs_write(&cfg.id, "/workspace/big.txt", &big_v1, false, true, None).unwrap();
    mgr.db_exec(
        &cfg.id,
        DEFAULT_SQLITE_DB_PATH,
        Some("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT); INSERT INTO kv VALUES ('ver', 'v1');"),
        &Value::Null,
        &[],
        None,
    )
    .unwrap();

    // Snapshot v1 ciphertext blobs on disk.
    let ct_doc_v1 = fs::read(layout.workspace_dir().join("doc.txt")).unwrap();
    let ct_big_v1 = fs::read(layout.workspace_dir().join("big.txt")).unwrap();
    let ct_db_v1 = fs::read(layout.workspace_dir().join("data.db")).unwrap();

    // Write v2 updates (advancing `.encrypted_index.json` cipher_sha256 for all three files).
    let small_v2 = b"alpha-v2-needle-line\nupdated line\n";
    let mut big_v2 = Vec::with_capacity(80 * 1024);
    for i in 0..1200 {
        big_v2.extend_from_slice(format!("big-v2-row-{i:04}-needle-payload-fedcba9876543210fedcba9876543210\n").as_bytes());
    }
    mgr.fs_write(&cfg.id, "/workspace/doc.txt", small_v2, false, true, None).unwrap();
    mgr.fs_write(&cfg.id, "/workspace/big.txt", &big_v2, false, true, None).unwrap();
    mgr.db_exec(
        &cfg.id,
        DEFAULT_SQLITE_DB_PATH,
        Some("UPDATE kv SET v = 'v2' WHERE k = 'ver'"),
        &Value::Null,
        &[],
        None,
    )
    .unwrap();

    // Roll back ciphertext blobs on disk to valid v1 ciphertexts while keeping v2 index intact!
    fs::write(layout.workspace_dir().join("doc.txt"), &ct_doc_v1).unwrap();
    fs::write(layout.workspace_dir().join("big.txt"), &ct_big_v1).unwrap();
    fs::write(layout.workspace_dir().join("data.db"), &ct_db_v1).unwrap();

    // 1) enc_fs_read
    assert_eq!(
        mgr.fs_read(&cfg.id, "/workspace/doc.txt", 4096, None, None).unwrap_err().code,
        ErrorCode::CryptoAuthFailed
    );

    // 2) enc_fs_open_download
    assert_eq!(
        mgr.fs_open_download(&cfg.id, "/workspace/doc.txt").err().expect("must fail").code,
        ErrorCode::CryptoAuthFailed
    );

    // 3) enc_fs_patch
    let patch_spec = FsPatchSpec::SearchReplace {
        edits: vec![SearchReplaceEdit {
            old_string: "needle".into(),
            new_string: "patched".into(),
            replace_all: false,
            expected_occurrences: None,
        }],
    };
    assert_eq!(
        mgr.fs_patch(&cfg.id, "/workspace/doc.txt", &patch_spec, false).unwrap_err().code,
        ErrorCode::CryptoAuthFailed
    );

    // 4) enc_fs_grep (single-chunk <= 64 KiB)
    let grep_small = FsGrepOptions {
        pattern: "needle".into(),
        fixed_strings: false,
        case_insensitive: false,
        base_path: Some("/workspace/doc.txt".into()),
        glob: None,
        context_before: 0,
        context_after: 0,
        max_matches: 100,
        max_file_bytes: 2 * 1024 * 1024,
    };
    assert_eq!(mgr.fs_grep(&cfg.id, &grep_small).unwrap_err().code, ErrorCode::CryptoAuthFailed);

    // 5) enc_fs_grep (multi-chunk > 64 KiB)
    let grep_big = FsGrepOptions {
        pattern: "needle".into(),
        fixed_strings: false,
        case_insensitive: false,
        base_path: Some("/workspace/big.txt".into()),
        glob: None,
        context_before: 0,
        context_after: 0,
        max_matches: 100,
        max_file_bytes: 2 * 1024 * 1024,
    };
    assert_eq!(mgr.fs_grep(&cfg.id, &grep_big).unwrap_err().code, ErrorCode::CryptoAuthFailed);

    // 6) enc_fs_cp_out
    let cp_out_dst = tmp.path().join("out_doc.txt");
    assert_eq!(
        mgr.fs_cp_out(&cfg.id, "/workspace/doc.txt", &cp_out_dst).unwrap_err().code,
        ErrorCode::CryptoAuthFailed
    );
    assert!(!cp_out_dst.exists());

    // 7) enc_fs_write(..., append = true)
    assert_eq!(
        mgr.fs_write(&cfg.id, "/workspace/doc.txt", b"more", true, true, None).unwrap_err().code,
        ErrorCode::CryptoAuthFailed
    );

    // 8) db_query (encrypted SQLite)
    assert_eq!(
        mgr.db_query(&cfg.id, DEFAULT_SQLITE_DB_PATH, "SELECT v FROM kv", &Value::Null, 10, None)
            .unwrap_err()
            .code,
        ErrorCode::CryptoAuthFailed
    );

    // 9) populate_tmpfs_from_encrypted_cache
    let tmpfs = TempDir::new().unwrap();
    assert_eq!(
        populate_tmpfs_from_encrypted_cache(&layout, &dek, tmpfs.path()).unwrap_err().code,
        ErrorCode::CryptoAuthFailed
    );

    // 10) fork (reencrypt_workspace_for_fork)
    let fork_err = mgr
        .fork(
            &cfg.id,
            &ForkOptions {
                name: Some("fork-tampered".into()),
                from_snapshot: None,
                copy_keychain: false,
                quota_bytes_override: None,
            },
        )
        .unwrap_err();
    assert_eq!(fork_err.code, ErrorCode::CryptoAuthFailed);
}

// =============================================================================
// ST-03: Confined FIFO rejection, symlink preservation in fs_patch, 0000 sync
// =============================================================================
#[test]
fn st03_fs_ops_and_sync_reject_fifo_escape_and_preserve_symlinks() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let ctx = make_ctx(&tmp, false, Some(&bucket_dir));
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("st03-box"), false, 64)).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);
    let ws = layout.workspace_dir();

    // 1) Intra-workspace symlink: fs_patch follows confined link to replace target while preserving the symlink!
    mgr.fs_write(&cfg.id, "/workspace/real.txt", b"hello old world\n", false, true, None).unwrap();
    symlink("real.txt", ws.join("link.txt")).unwrap();
    let patch_spec = FsPatchSpec::SearchReplace {
        edits: vec![SearchReplaceEdit {
            old_string: "old".into(),
            new_string: "new".into(),
            replace_all: false,
            expected_occurrences: None,
        }],
    };
    mgr.fs_patch(&cfg.id, "/workspace/link.txt", &patch_spec, false).unwrap();
    assert!(
        fs::symlink_metadata(ws.join("link.txt")).unwrap().file_type().is_symlink(),
        "fs_patch must preserve intra-workspace symlink"
    );
    assert_eq!(fs::read_to_string(ws.join("real.txt")).unwrap(), "hello new world\n");

    // 2) Escaping symlinks denied across fs_stat, fs_ls, fs_cp_out, fs_patch.
    symlink("/etc/passwd", ws.join("esc_abs")).unwrap();
    symlink("../../../../etc/passwd", ws.join("esc_rel")).unwrap();
    for bad in ["/workspace/esc_abs", "/workspace/esc_rel"] {
        assert_eq!(mgr.fs_stat(&cfg.id, bad).unwrap_err().code, ErrorCode::PathEscapeDenied);
        assert_eq!(mgr.fs_ls(&cfg.id, bad).unwrap_err().code, ErrorCode::PathEscapeDenied);
        assert_eq!(
            mgr.fs_cp_out(&cfg.id, bad, &tmp.path().join("nope.out")).unwrap_err().code,
            ErrorCode::PathEscapeDenied
        );
        assert_eq!(
            mgr.fs_patch(&cfg.id, bad, &patch_spec, false).unwrap_err().code,
            ErrorCode::PathEscapeDenied
        );
    }
    fs::remove_file(ws.join("esc_abs")).unwrap();
    fs::remove_file(ws.join("esc_rel")).unwrap();

    // 3) FIFO inside workspace is rejected immediately without hanging in fs_cp_out, fs_patch,
    //    and volume_write::publish; SyncEngine::push safely skips non-regular FIFOs without hanging.
    let fifo_path = ws.join("trap.fifo");
    let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert_eq!(
        mgr.fs_cp_out(&cfg.id, "/workspace/trap.fifo", &tmp.path().join("fifo.out")).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        mgr.fs_patch(&cfg.id, "/workspace/trap.fifo", &patch_spec, false).unwrap_err().code,
        ErrorCode::InvalidArgument
    );
    let store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    SyncEngine::write_fence(&cfg.id, "node-st03", 1, &store).unwrap();
    SyncEngine::push_with_fence(&layout, &store, false, None, Some(1)).unwrap();
    let manifest = SyncEngine::fetch_remote_manifest(&cfg.id, &store).unwrap().unwrap();
    assert!(!manifest.entries.contains_key("trap.fifo"), "FIFO must never be added to sync manifest");
    // Direct publish of a FIFO via copy_file_and_sha256 must fail with InvalidArgument immediately.
    let vw_err = rsandbox::storage::object_store::volume_write::publish(
        &cfg.id,
        1,
        &[("vol/fifo.bin".to_string(), fifo_path.clone())],
        &[],
        &store,
    )
    .unwrap_err();
    assert_eq!(vw_err.code, ErrorCode::InvalidArgument, "FIFO must be rejected with InvalidArgument: {vw_err:?}");
    fs::remove_file(&fifo_path).unwrap();

    // 4) Mode-0000 regular file pushes cleanly (including second push with reused blobs) and preserves 0000 mode.
    let secret0000 = ws.join("locked.bin");
    fs::write(&secret0000, b"locked-content").unwrap();
    fs::set_permissions(&secret0000, fs::Permissions::from_mode(0o000)).unwrap();
    let _cleanup = ForceCleanup(ws.clone());
    SyncEngine::push_with_fence(&layout, &store, false, None, Some(1)).unwrap();
    assert_eq!(fs::symlink_metadata(&secret0000).unwrap().permissions().mode() & 0o777, 0o000);
    // Second push with an additional file exercises the reused-blob staging path on `locked.bin`.
    fs::write(ws.join("extra.txt"), b"second-rev").unwrap();
    SyncEngine::push_with_fence(&layout, &store, false, None, Some(1)).unwrap();
    assert_eq!(fs::symlink_metadata(&secret0000).unwrap().permissions().mode() & 0o777, 0o000);
}

// =============================================================================
// ST-04 & ST-05: S3 config validation & OTLP secret redaction via public APIs
// =============================================================================
#[test]
fn st04_and_st05_public_validation_and_redaction() {
    for bad_url in [
        "s3://evil.com#/pfx",
        "s3://evil.com@/pfx",
        "s3://a..b/pfx",
    ] {
        assert!(parse_object_store_config(bad_url, None, "us-east-1".into(), Some("ak".into()), Some("sk".into()), true).is_err());
    }
    assert!(
        parse_object_store_config(
            "s3://valid-bucket",
            Some("https://user:pw@evil.example".into()),
            "us-east-1".into(),
            Some("ak".into()),
            Some("sk".into()),
            true,
        )
        .is_err()
    );
    assert!(
        S3ObjectStore::new(S3ConnectionConfig {
            bucket: "bad_vhost_bucket".into(),
            prefix: String::new(),
            endpoint: None,
            region: "us-east-1".into(),
            access_key: "ak".into(),
            secret_key: "sk".into(),
            session_token: None,
            path_style: false,
        })
        .is_err()
    );

    let mut obs = ObservabilityConfig::default();
    obs.otlp_headers.insert("authorization".into(), "Bearer SECRET_PUBLIC_123".into());
    let dbg = format!("{obs:?}");
    assert!(!dbg.contains("SECRET_PUBLIC_123"));
    assert!(dbg.contains("[REDACTED]"));

    let err = parse_otlp_headers(&[], Some("NO_EQUALS_SECRET_VAL")).unwrap_err();
    assert!(!err.to_string().contains("NO_EQUALS_SECRET_VAL"));
}

// =============================================================================
// ST-07: FD & stack safety (1200 0555 dirs, 150 0000 dirs, deep trees)
// =============================================================================
#[test]
fn st07_fd_and_stack_safety_across_sync_encrypted_ws_and_fs_cp_in() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let ctx = make_ctx(&tmp, true, Some(&bucket_dir));
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let store = LocalBucketStore::new(bucket_dir, String::new()).unwrap();

    // 1) Sync push on 1,200 `0555` directories (Go module cache pattern) -> succeeds & preserves 0555.
    let (cfg_ro, _) = mgr.create(&default_create_args(Some("ro-dirs"), false, 64)).unwrap();
    let layout_ro = SandboxLayout::new(&ctx, &cfg_ro.id);
    let _clean_ro = ForceCleanup(layout_ro.workspace_dir());
    let ro_base = layout_ro.workspace_dir().join("gomod");
    fs::create_dir_all(&ro_base).unwrap();
    for i in 0..1200usize {
        let d = ro_base.join(format!("pkg_{i:04}"));
        fs::create_dir(&d).unwrap();
        fs::write(d.join("f.txt"), format!("v{i}")).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o555)).unwrap();
    }
    SyncEngine::push(&layout_ro, &store, false, None).unwrap();
    assert_eq!(
        fs::symlink_metadata(ro_base.join("pkg_0000")).unwrap().permissions().mode() & 0o777,
        0o555
    );
    assert_eq!(
        fs::symlink_metadata(ro_base.join("pkg_1199")).unwrap().permissions().mode() & 0o777,
        0o555
    );

    // 2) Sync push on 150 `0000` directories (exceeding the 64 upfront lift cap -> on-demand lift path).
    let (cfg_z, _) = mgr.create(&default_create_args(Some("zero-dirs"), false, 64)).unwrap();
    let layout_z = SandboxLayout::new(&ctx, &cfg_z.id);
    let _clean_z = ForceCleanup(layout_z.workspace_dir());
    let z_base = layout_z.workspace_dir().join("locked");
    fs::create_dir_all(&z_base).unwrap();
    for i in 0..150usize {
        let d = z_base.join(format!("d_{i:03}"));
        fs::create_dir(&d).unwrap();
        fs::write(d.join("data.txt"), format!("locked-{i}")).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
    }
    SyncEngine::push(&layout_z, &store, false, None).unwrap();
    assert_eq!(
        fs::symlink_metadata(z_base.join("d_000")).unwrap().permissions().mode() & 0o777,
        0o000
    );
    assert_eq!(
        fs::symlink_metadata(z_base.join("d_149")).unwrap().permissions().mode() & 0o777,
        0o000
    );

    // 3) Encrypted flush_tmpfs on 150 `0000` dirs + sync_encrypted_cache_into_tmpfs deleting 260-level deep tree.
    let (cfg_enc, _) = mgr.create(&default_create_args(Some("enc-st07"), true, 64)).unwrap();
    let layout_enc = SandboxLayout::new(&ctx, &cfg_enc.id);
    let dek = Dek::unwrap(
        cfg_enc.encryption.as_ref().unwrap(),
        ctx.master_kek.as_ref().unwrap(),
        &cfg_enc.id,
    )
    .unwrap();
    let tmpfs_dir = tmp.path().join("tmpfs_st07");
    let _clean_tmpfs = ForceCleanup(tmpfs_dir.clone());
    fs::create_dir_all(&tmpfs_dir).unwrap();
    for i in 0..150usize {
        let d = tmpfs_dir.join(format!("z_{i:03}"));
        fs::create_dir(&d).unwrap();
        fs::write(d.join("f.txt"), format!("enc-{i}")).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o000)).unwrap();
    }
    let idx1 = flush_tmpfs_to_encrypted_cache_returning_index(
        &layout_enc,
        &dek,
        &tmpfs_dir,
        &EncryptedWorkspaceIndex::default(),
    )
    .unwrap();
    assert_eq!(
        fs::symlink_metadata(tmpfs_dir.join("z_000")).unwrap().permissions().mode() & 0o777,
        0o000
    );
    assert_eq!(
        fs::symlink_metadata(tmpfs_dir.join("z_149")).unwrap().permissions().mode() & 0o777,
        0o000
    );
    assert!(idx1.entries.contains_key("z_149/f.txt"));

    // Create a 260-level deep directory inside `tmpfs_dir`, flush it into the encrypted index,
    // delete it from the encrypted cache, and let `sync_encrypted_cache_into_tmpfs` prune it via
    // iterative `remove_dir_contents_fd` (zero recursion/FD exhaustion).
    let mut deep = tmpfs_dir.join("stale_deep");
    fs::create_dir(&deep).unwrap();
    for level in 0..260usize {
        deep = deep.join(format!("l{level}"));
        fs::create_dir(&deep).unwrap();
    }
    fs::write(deep.join("leaf.txt"), b"bye").unwrap();
    let idx_deep = flush_tmpfs_to_encrypted_cache_returning_index(&layout_enc, &dek, &tmpfs_dir, &idx1).unwrap();
    assert!(idx_deep.entries.contains_key("stale_deep"));
    enc_fs_rm(&layout_enc, &dek, "/workspace/stale_deep", true).unwrap();
    let _idx2 = sync_encrypted_cache_into_tmpfs(&layout_enc, &dek, &tmpfs_dir, &idx_deep).unwrap();
    assert!(!tmpfs_dir.join("stale_deep").exists(), "deep stale dir must be pruned");

    // 4) fs_cp_in on a deeply nested host directory tree (200 levels deep) with O(1) live destination FDs.
    let (cfg_cp, _) = mgr.create(&default_create_args(Some("cp-deep"), false, 64)).unwrap();
    let host_tree = tmp.path().join("host_deep");
    let mut cur = host_tree.clone();
    fs::create_dir(&cur).unwrap();
    for i in 0..200usize {
        cur = cur.join(format!("n{i}"));
        fs::create_dir(&cur).unwrap();
    }
    fs::write(cur.join("end.txt"), b"deep-ok").unwrap();
    mgr.fs_cp_in(&cfg_cp.id, &host_tree, "/workspace/imported").unwrap();
    let mut expected = String::from("/workspace/imported");
    for i in 0..200usize {
        expected.push_str(&format!("/n{i}"));
    }
    expected.push_str("/end.txt");
    assert_eq!(mgr.fs_read(&cfg_cp.id, &expected, 1024, None, None).unwrap().1.content, "deep-ok");
}

// =============================================================================
// ST-09: Hardlink overwrite cannot undercount storage quota
// =============================================================================
#[test]
fn st09_hardlink_overwrite_does_not_bypass_quota() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(&tmp, false, None);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    // 1 MiB quota
    let (cfg, _) = mgr.create(&default_create_args(Some("hl-quota"), false, 1)).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);
    let ws = layout.workspace_dir();

    // Write 600 KiB file and create a second hardlink `b.bin` to the same inode (~600 KiB actual disk usage).
    let payload_a = vec![b'A'; 600 * 1024];
    mgr.fs_write(&cfg.id, "/workspace/a.bin", &payload_a, false, true, None).unwrap();
    fs::hard_link(ws.join("a.bin"), ws.join("b.bin")).unwrap();

    // Overwriting `a.bin` with 600 KiB of new data breaks the hardlink and creates a NEW 600 KiB inode
    // while `b.bin` retains the original 600 KiB inode -> total 1,200 KiB > 1 MiB quota!
    let payload_new = vec![b'B'; 600 * 1024];
    let err = mgr.fs_write(&cfg.id, "/workspace/a.bin", &payload_new, false, true, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::QuotaExceeded, "hardlink overwrite must not count shared inode as reclaimable");

    // Same check for `fs_cp_in` overwriting `a.bin`.
    let host_file = tmp.path().join("new_600k.bin");
    fs::write(&host_file, &payload_new).unwrap();
    let err_cp = mgr.fs_cp_in(&cfg.id, &host_file, "/workspace/a.bin").unwrap_err();
    assert_eq!(err_cp.code, ErrorCode::QuotaExceeded);
}

// =============================================================================
// ST-10: Concurrent fork with restricted snapshot/upper + Phase-2 fenced sync cleanup
// =============================================================================
struct FencingDuringUploadStore {
    inner: LocalBucketStore,
    sandbox_id: String,
    fence_epoch: u64,
    fenced_once: AtomicBool,
}

impl ObjectStore for FencingDuringUploadStore {
    fn backend_kind(&self) -> &'static str { self.inner.backend_kind() }
    fn describe_uri(&self) -> String { self.inner.describe_uri() }
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put(key, body, content_type)
    }
    fn put_conditional(&self, key: &str, body: &[u8], etag: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_conditional(key, body, etag)
    }
    fn put_file_conditional(&self, key: &str, path: &Path, expected: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_file_conditional(key, path, expected)
    }
    fn supports_conditional_delete(&self) -> Result<bool> { self.inner.supports_conditional_delete() }
    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> {
        self.inner.delete_conditional(key, expected)
    }
    fn put_file(&self, key: &str, local_path: &Path) -> Result<ObjectMeta> {
        let res = self.inner.put_file(key, local_path)?;
        if key.contains("/_objects/files/") && !self.fenced_once.swap(true, Ordering::SeqCst) {
            SyncEngine::write_fence(&self.sandbox_id, "other-node", self.fence_epoch, &self.inner)?;
        }
        Ok(res)
    }
    fn put_file_with_sha256(&self, key: &str, local_path: &Path, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        let res = self.inner.put_file_with_sha256(key, local_path, known_sha256)?;
        if key.contains("/_objects/files/") && !self.fenced_once.swap(true, Ordering::SeqCst) {
            SyncEngine::write_fence(&self.sandbox_id, "other-node", self.fence_epoch, &self.inner)?;
        }
        Ok(res)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> { self.inner.get(key) }
    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> { self.inner.get_with_etag(key) }
    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool> { self.inner.get_to_file(key, local_path) }
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> { self.inner.head(key) }
    fn delete(&self, key: &str) -> Result<()> { self.inner.delete(key) }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> { self.inner.list(prefix) }
}

#[test]
fn st10_concurrent_fork_restricted_upper_and_phase2_fenced_sync_cleans_blobs() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let ctx = make_ctx(&tmp, false, Some(&bucket_dir));
    let mgr = Arc::new(SandboxManager::new(ctx.clone()).unwrap());

    // 1) Concurrent `fork --from-snapshot` when `snapshot/upper/` has restricted `0000` dir & file.
    let mut cargs = default_create_args(Some("snap-src"), false, 64);
    cargs.writable_rootfs = true;
    let (cfg, _) = mgr.create(&cargs).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);
    let _clean_src = ForceCleanup(layout.root.clone());

    mgr.fs_write(&cfg.id, "/workspace/a.txt", b"snap-data", false, true, None).unwrap();
    let upper_dir = layout.upper_dir().join("etc_locked");
    fs::create_dir_all(&upper_dir).unwrap();
    let upper_file = upper_dir.join("shadow_like");
    fs::write(&upper_file, b"restricted-upper-data").unwrap();
    mgr.snapshot_create(&cfg.id, "s1").unwrap();
    // Apply 0000 permissions inside the snapshot's `upper/` (as remote snapshot pull or host extraction
    // can materialize) and drop payload_sha256 so metadata validation accepts the chmodded fixture.
    let snap_meta_path = layout.snapshots_dir().join("s1/meta.json");
    let mut meta_obj: serde_json::Map<String, Value> =
        serde_json::from_slice(&fs::read(&snap_meta_path).unwrap()).unwrap();
    meta_obj.remove("payload_sha256");
    fs::write(&snap_meta_path, serde_json::to_vec(&meta_obj).unwrap()).unwrap();
    let snap_upper_dir = layout.snapshots_dir().join("s1/upper/etc_locked");
    let snap_upper_file = snap_upper_dir.join("shadow_like");
    fs::set_permissions(&snap_upper_file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&snap_upper_dir, fs::Permissions::from_mode(0o000)).unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for idx in 0..4 {
        let m = Arc::clone(&mgr);
        let b = Arc::clone(&barrier);
        let src_id = cfg.id.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            m.fork(
                &src_id,
                &ForkOptions {
                    name: Some(format!("fork-upper-{idx}")),
                    from_snapshot: Some("s1".into()),
                    copy_keychain: false,
                    quota_bytes_override: None,
                },
            )
        }));
    }
    let mut forked_roots = Vec::new();
    for h in handles {
        let (fcfg, _) = h.join().unwrap().expect("concurrent fork with restricted upper must succeed");
        let forked_layout = SandboxLayout::new(&ctx, &fcfg.id);
        assert_eq!(
            fs::read(forked_layout.upper_dir().join("etc_locked/shadow_like")).unwrap(),
            b"restricted-upper-data"
        );
        forked_roots.push(ForceCleanup(forked_layout.root));
    }
    // Original snapshot upper permissions remain `0000` after concurrent forks complete.
    assert_eq!(fs::symlink_metadata(&snap_upper_dir).unwrap().permissions().mode() & 0o777, 0o000);
    drop(forked_roots);

    // 2) Phase-2 fenced `sync push` cleans up newly uploaded blobs in object store!
    let (cfg_sync, _) = mgr.create(&default_create_args(Some("sync-fenced"), false, 64)).unwrap();
    let layout_sync = SandboxLayout::new(&ctx, &cfg_sync.id);
    mgr.fs_write(&cfg_sync.id, "/workspace/v1.txt", b"initial-v1", false, true, None).unwrap();
    let base_store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    SyncEngine::write_fence(&cfg_sync.id, "node-a", 1, &base_store).unwrap();
    SyncEngine::push_with_fence(&layout_sync, &base_store, false, None, Some(1)).unwrap();

    let objects_before: BTreeMap<String, u64> = base_store
        .list(&format!("sandboxes/{}/_objects/files/", cfg_sync.id))
        .unwrap()
        .into_iter()
        .map(|m| (m.key, m.size))
        .collect();
    assert!(!objects_before.is_empty());

    // Write a new file and push at epoch 1 using a store that fences epoch 2 mid-upload (before Phase 2).
    mgr.fs_write(&cfg_sync.id, "/workspace/v2_orphan.txt", b"should-be-cleaned-up-after-phase2-fence", false, true, None).unwrap();
    let fencing_store = FencingDuringUploadStore {
        inner: LocalBucketStore::new(bucket_dir, String::new()).unwrap(),
        sandbox_id: cfg_sync.id.clone(),
        fence_epoch: 2,
        fenced_once: AtomicBool::new(false),
    };
    let err = SyncEngine::push_with_fence(&layout_sync, &fencing_store, false, None, Some(1)).unwrap_err();
    assert_eq!(err.code, ErrorCode::LeaseFenced);
    assert!(fencing_store.fenced_once.load(Ordering::SeqCst), "fence must have triggered after blob upload");

    let objects_after: BTreeMap<String, u64> = fencing_store
        .inner
        .list(&format!("sandboxes/{}/_objects/files/", cfg_sync.id))
        .unwrap()
        .into_iter()
        .map(|m| (m.key, m.size))
        .collect();
    assert_eq!(
        objects_after, objects_before,
        "newly uploaded uncommitted blobs must be cleaned up on Phase-2 LeaseFenced"
    );
}

// =============================================================================
// ST-12: `storage_quota_bytes == 0` unlimited + ResourceLimits min floors
// =============================================================================
#[test]
fn st12_zero_quota_unlimited_consistent_and_resource_limit_floors() {
    // 1) ResourceLimits validation floors.
    let mut lim = ResourceLimits { max_open_files: 15, ..Default::default() };
    assert!(lim.validate().is_err());
    lim.max_open_files = 16;
    assert!(lim.validate().is_ok());

    lim.max_file_size_bytes = 4095;
    assert!(lim.validate().is_err());
    lim.max_file_size_bytes = 4096;
    assert!(lim.validate().is_ok());

    // 2) `storage_quota_bytes == 0` treated as unlimited across plaintext, encrypted, SQLite, snapshot, sync_pull.
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let ctx = make_ctx(&tmp, true, Some(&bucket_dir));
    let mgr = SandboxManager::new(ctx.clone()).unwrap();

    // Plaintext sandbox with `storage_quota_bytes = 0`.
    let (mut plain_cfg, _) = mgr.create(&default_create_args(Some("q0-plain"), false, 1)).unwrap();
    plain_cfg.limits.storage_quota_bytes = 0;
    let plain_layout = SandboxLayout::new(&ctx, &plain_cfg.id);
    plain_layout.save_config(&plain_cfg).unwrap();

    mgr.fs_write(&plain_cfg.id, "/workspace/big.bin", &vec![0x55u8; 256 * 1024], false, true, None).unwrap();
    db_exec(&plain_layout, None, DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('ok');"), &Value::Null, &[], None, 0).unwrap();
    mgr.snapshot_create(&plain_cfg.id, "snap0").unwrap();
    mgr.fs_write(&plain_cfg.id, "/workspace/big.bin", b"changed", false, true, None).unwrap();
    mgr.snapshot_restore(&plain_cfg.id, "snap0").unwrap();
    assert_eq!(fs::metadata(plain_layout.workspace_dir().join("big.bin")).unwrap().len(), 256 * 1024);

    // Push & pull with `storage_quota_bytes = 0`.
    mgr.sync_push(&plain_cfg.id, false).unwrap();
    mgr.sync_pull(&plain_cfg.id, true).unwrap();

    // Encrypted sandbox with `storage_quota_bytes = 0`.
    let (mut enc_cfg, _) = mgr.create(&default_create_args(Some("q0-enc"), true, 1)).unwrap();
    enc_cfg.limits.storage_quota_bytes = 0;
    let enc_layout = SandboxLayout::new(&ctx, &enc_cfg.id);
    enc_layout.save_config(&enc_cfg).unwrap();
    let dek = Dek::unwrap(
        enc_cfg.encryption.as_ref().unwrap(),
        ctx.master_kek.as_ref().unwrap(),
        &enc_cfg.id,
    )
    .unwrap();
    save_encrypted_index(&enc_layout, &dek, &EncryptedWorkspaceIndex::default()).unwrap();
    enc_fs_write(&enc_layout, &dek, "/workspace/enc.bin", &vec![0xAAu8; 128 * 1024], false, true, None, 0).unwrap();
    db_exec(&enc_layout, Some(&dek), DEFAULT_SQLITE_DB_PATH, Some("CREATE TABLE t(a TEXT); INSERT INTO t VALUES ('ok-enc');"), &Value::Null, &[], None, 0).unwrap();
}

// =============================================================================
// RT-02 & RT-09: RFC 5737 / 6to4 IP blocking & duplicate CLI FD rejection
// =============================================================================
#[test]
fn rt02_and_rt09_special_ip_ranges_and_duplicate_cli_fds() {
    for ip_str in ["192.0.2.1", "198.51.100.1", "203.0.113.1", "192.88.99.1"] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_or_special_ip(ip), "{ip_str} must be blocked as private/special");
    }

    // CLI rejects duplicate raw FD across `--key-fd` and `--keychain-fd`.
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let out = Command::new(bin)
        .arg("--home")
        .arg(tmp.path())
        .arg("--json")
        .args(["--key-fd", "9", "exec", "nonexistent", "--keychain-fd", "9", "--", "true"])
        .output()
        .expect("invoke rsandbox");
    assert!(!out.status.success(), "duplicate FD across --key-fd and --keychain-fd must fail");
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "expected JSON error ({e}): stdout='{}' stderr='{}'",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(parsed["error"]["code"], "INVALID_ARGUMENT");
    assert!(
        parsed["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("cannot share the same raw file descriptor"),
        "unexpected error: {parsed}"
    );
}
