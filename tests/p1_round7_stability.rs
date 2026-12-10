use rsandbox::cli::{CreateArgs, ExecArgs};
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::Kek;
use rsandbox::error::ErrorCode;
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::secret::{
    ResolverConfig, SecretResolver, VaultAuthConfig, VaultClientConfig, VaultKvVersion,
    VaultTlsConfig,
};
use rsandbox::storage::SandboxLayout;
use rsandbox::storage::encrypted_ws::{
    flush_tmpfs_to_encrypted_cache, load_encrypted_index, populate_tmpfs_from_encrypted_dir,
    sync_encrypted_cache_into_tmpfs,
};
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::object_store::{build_object_store, volume_write};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use zeroize::Zeroizing;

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
            .map(|cfg| build_object_store(cfg).unwrap())
    } else {
        None
    };
    import_image(ctx, "tiny", &rootfs, true, store.as_deref()).unwrap();
}

#[cfg(target_os = "linux")]
fn import_exec_image(ctx: &AppContext, tmp: &TempDir, name: &str) {
    let rootfs = tmp.path().join(format!("{name}_rootfs"));
    if !rootfs.exists() {
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        fs::create_dir_all(rootfs.join("usr/local/sbin")).unwrap();
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        fs::create_dir_all(rootfs.join("tmp")).unwrap();
        fs::create_dir_all(rootfs.join("opt")).unwrap();
        let busybox = ["/bin/busybox", "/usr/bin/busybox"]
            .iter()
            .map(Path::new)
            .find(|p| p.is_file());
        if let Some(bb) = busybox {
            fs::copy(bb, rootfs.join("bin/busybox")).unwrap();
            fs::set_permissions(rootfs.join("bin/busybox"), fs::Permissions::from_mode(0o755))
                .unwrap();
            for applet in ["sh", "mkdir", "touch", "echo", "sleep", "ls", "cat", "rm", "test"] {
                let _ = std::os::unix::fs::symlink("busybox", rootfs.join("bin").join(applet));
            }
        } else {
            let sh_src = Path::new("/bin/sh");
            fs::copy(sh_src, rootfs.join("bin/sh")).unwrap();
            fs::set_permissions(rootfs.join("bin/sh"), fs::Permissions::from_mode(0o755)).unwrap();
            for extra in ["/bin/mkdir", "/bin/sleep", "/usr/bin/test", "/bin/cat", "/bin/rm"] {
                let p = Path::new(extra);
                if p.is_file() {
                    let dst = rootfs.join("bin").join(p.file_name().unwrap());
                    let _ = fs::copy(p, &dst);
                    let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
                    if let Ok(ldd) = std::process::Command::new("ldd").arg(p).output() {
                        for line in String::from_utf8_lossy(&ldd.stdout).lines() {
                            for tok in line.split_whitespace() {
                                if tok.starts_with('/') && Path::new(tok).is_file() {
                                    let rel = tok.trim_start_matches('/');
                                    let ldst = rootfs.join(rel);
                                    if let Some(par) = ldst.parent() {
                                        let _ = fs::create_dir_all(par);
                                    }
                                    if !ldst.exists() {
                                        let _ = fs::copy(tok, &ldst);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            let ldd = std::process::Command::new("ldd").arg(sh_src).output().unwrap();
            for line in String::from_utf8_lossy(&ldd.stdout).lines() {
                for tok in line.split_whitespace() {
                    if tok.starts_with('/') && Path::new(tok).is_file() {
                        let rel = tok.trim_start_matches('/');
                        let dst = rootfs.join(rel);
                        if let Some(p) = dst.parent() {
                            let _ = fs::create_dir_all(p);
                        }
                        if !dst.exists() {
                            let _ = fs::copy(tok, &dst);
                        }
                    }
                }
            }
        }
        fs::write(rootfs.join("usr/local/sbin/admin_tool"), b"trusted-sbin\n").unwrap();
        fs::set_permissions(
            rootfs.join("usr/local/sbin/admin_tool"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    import_image(ctx, name, &rootfs, true, None).unwrap();
}

fn default_create_args(image: &str, name: Option<&str>, encrypted: bool) -> CreateArgs {
    CreateArgs {
        name: name.map(str::to_string),
        image: image.to_string(),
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

#[cfg(target_os = "linux")]
fn make_exec_args(sandbox: &str, cmd: Vec<String>, timeout_ms: Option<u64>) -> ExecArgs {
    ExecArgs {
        keychain_keys_json: None,
        sandbox: sandbox.to_string(),
        workdir: "/workspace".to_string(),
        env: Vec::new(),
        timeout_ms,
        max_output_bytes: None,
        stdin: None,
        stdin_file: None,
        pass_stdin: false,
        mounts: Vec::new(),
        stream_stdio: false,
        tty: false,
        interactive: false,
        sync_ctrl_fd: None,
        keychain_fd: None,
        cgroup_root: None,
        cgroup_leaf: None,
        cgroup_mode: None,
        command: cmd,
    }
}

/// R7-1: Cleanly-closed WAL-mode SQLite DBs in encrypted workspaces must open via `db_query` /
/// `db_schema` / `db_exec` (header bytes 18..20 normalized for `memdb` deserialize), while
/// unrecoverable non-empty `-wal`/`-journal` sidecars must fail closed instead of silently
/// serving stale pre-recovery pages.
#[test]
fn r7_encrypted_sqlite_clean_wal_opens_and_unrecovered_sidecar_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let kek = Kek::from_raw_material(&[0x51u8; 32]).unwrap();
    let ctx = make_ctx(tmp.path().join("home"), None, Some(kek));
    import_tiny_image(&ctx, &tmp, false);
    let mgr = SandboxManager::new(ctx).unwrap();

    let (cfg, _) = mgr
        .create(&default_create_args("tiny", Some("r7-wal-enc"), true))
        .unwrap();

    // Build a real WAL-mode SQLite database on disk and close it cleanly so header bytes [18..20] are [2, 2]
    // and there is no -wal sidecar file left.
    let raw_db_path = tmp.path().join("clean_wal.db");
    {
        let conn = rusqlite::Connection::open(&raw_db_path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL);
             INSERT INTO items (id, val) VALUES (1, 'clean-wal-row');",
        )
        .unwrap();
    }
    let db_bytes = fs::read(&raw_db_path).unwrap();
    assert_eq!(db_bytes[18], 2, "expected WAL format read version 2");
    assert_eq!(db_bytes[19], 2, "expected WAL format write version 2");
    assert!(!tmp.path().join("clean_wal.db-wal").exists());

    mgr.fs_write(&cfg.id, "/workspace/wal.db", &db_bytes, false, true, None)
        .unwrap();

    // Read-only schema + query must succeed on the cleanly-closed WAL DB in encrypted storage.
    let (_, schema, _) = mgr.db_schema(&cfg.id, "/workspace/wal.db").unwrap();
    assert!(
        schema.tables.iter().any(|t| t.name == "items"),
        "expected items table in schema: {schema:?}"
    );
    let empty_params = serde_json::json!([]);
    let (_, q, _) = mgr
        .db_query(
            &cfg.id,
            "/workspace/wal.db",
            "SELECT val FROM items ORDER BY id",
            &empty_params,
            10,
            None,
        )
        .unwrap();
    assert_eq!(q.rows.len(), 1);
    assert_eq!(q.rows[0]["val"], serde_json::json!("clean-wal-row"));

    // Read-write db_exec must also succeed and persist changes.
    mgr.db_exec(
        &cfg.id,
        "/workspace/wal.db",
        Some("INSERT INTO items (id, val) VALUES (2, 'second-row')"),
        &empty_params,
        &[],
        None,
    )
    .unwrap();
    let (_, q2, _) = mgr
        .db_query(
            &cfg.id,
            "/workspace/wal.db",
            "SELECT val FROM items ORDER BY id",
            &empty_params,
            10,
            None,
        )
        .unwrap();
    assert_eq!(q2.rows.len(), 2);
    assert_eq!(q2.rows[1]["val"], serde_json::json!("second-row"));

    // Live uncheckpointed `-wal` recovery + fail-closed on corrupt DB with `-wal` sidecar:
    let live_wal_db_path = tmp.path().join("live_wal.db");
    let (live_db_bytes, live_wal_bytes) = {
        let conn = rusqlite::Connection::open(&live_wal_db_path).unwrap();
        conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        conn.execute_batch("CREATE TABLE t(x INT); PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        conn.execute_batch("INSERT INTO t VALUES (42);").unwrap();
        let db_b = fs::read(&live_wal_db_path).unwrap();
        let wal_b = fs::read(tmp.path().join("live_wal.db-wal")).unwrap();
        assert!(!wal_b.is_empty(), "expected non-empty live -wal sidecar");
        (db_b, wal_b)
    };
    // 1) Valid DB + live `-wal` recovers row 42 cleanly on `db_query`!
    mgr.fs_write(&cfg.id, "/workspace/live.db", &live_db_bytes, false, true, None)
        .unwrap();
    mgr.fs_write(&cfg.id, "/workspace/live.db-wal", &live_wal_bytes, false, true, None)
        .unwrap();
    let (_, q_live, _) = mgr
        .db_query(&cfg.id, "/workspace/live.db", "SELECT x FROM t", &empty_params, 10, None)
        .unwrap();
    assert_eq!(q_live.rows.len(), 1);
    assert_eq!(q_live.rows[0]["x"], serde_json::json!(42));

    // 2) Corrupt page 1 B-tree header + live `-wal` MUST fail closed during recovery instead of
    // silently returning stale/corrupt pre-recovery DB bytes!
    let mut corrupt_db_bytes = live_db_bytes;
    corrupt_db_bytes[100..120].fill(0xFF);
    mgr.fs_write(&cfg.id, "/workspace/unrecovered.db", &corrupt_db_bytes, false, true, None)
        .unwrap();
    mgr.fs_write(
        &cfg.id,
        "/workspace/unrecovered.db-wal",
        &live_wal_bytes,
        false,
        true,
        None,
    )
    .unwrap();
    let err = mgr
        .db_query(&cfg.id, "/workspace/unrecovered.db", "SELECT 1", &empty_params, 10, None)
        .unwrap_err();
    assert!(
        err.message.contains("recover sqlite sidecar"),
        "expected fail-closed recovery error, got: {err:?}"
    );
}

/// R7-2: Readable-but-non-searchable directories (`chmod 0444`), `chmod 0000` directories, and
/// `chmod 0000` files must not break `sync_push`/`sync_pull`, `fork`, `snapshot`, or encrypted
/// tmpfs flush/sync-in.
#[test]
fn r7_non_searchable_dirs_and_zero_mode_files_survive_sync_fork_snapshot_and_encrypted() {
    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&store_root).unwrap();

    // 1) Plaintext workspace with 0444 dir, 0000 dir, and 0000 file
    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(store_root.clone()), None);
    import_tiny_image(&ctx_a, &tmp, true);
    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a
        .create(&default_create_args("tiny", Some("r7-perms"), false))
        .unwrap();

    let ws = SandboxLayout::new(&ctx_a, &cfg.id).workspace_dir();
    let ro_dir = ws.join("ro_dir");
    let locked_dir = ws.join("locked_dir");
    let zero_file = ws.join("zero.txt");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&locked_dir).unwrap();
    fs::write(ro_dir.join("inside.txt"), b"inside-0444").unwrap();
    fs::write(locked_dir.join("hidden.txt"), b"inside-0000").unwrap();
    fs::write(&zero_file, b"secret-zero-mode").unwrap();
    fs::set_permissions(&zero_file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

    // sync_push + snapshot_create + fork must all succeed!
    mgr_a.sync_push(&cfg.id, false).unwrap();
    mgr_a.snapshot_create(&cfg.id, "s1").unwrap();
    let (forked_cfg, _) = mgr_a
        .fork(
            &cfg.id,
            &ForkOptions {
                name: Some("r7-perms-fork".into()),
                from_snapshot: None,
                copy_keychain: true,
                quota_bytes_override: None,
            },
        )
        .unwrap();

    // Restore permissions before checking forked workspace
    let forked_ws = SandboxLayout::new(&ctx_a, &forked_cfg.id).workspace_dir();
    fs::set_permissions(forked_ws.join("ro_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(forked_ws.join("locked_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(forked_ws.join("zero.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(fs::read(forked_ws.join("ro_dir/inside.txt")).unwrap(), b"inside-0444");
    assert_eq!(fs::read(forked_ws.join("locked_dir/hidden.txt")).unwrap(), b"inside-0000");
    assert_eq!(fs::read(forked_ws.join("zero.txt")).unwrap(), b"secret-zero-mode");

    // Cold node sync_pull (exercises finish_mirror + materialize_entries with 0000 file & 0444/0000 dirs)
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(store_root.clone()), None);
    import_tiny_image(&ctx_b, &tmp, false);
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&cfg.id, true).unwrap();
    let ws_b = SandboxLayout::new(&ctx_b, &cfg.id).workspace_dir();
    assert_eq!(
        fs::symlink_metadata(ws_b.join("ro_dir")).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert_eq!(
        fs::symlink_metadata(ws_b.join("locked_dir")).unwrap().permissions().mode() & 0o777,
        0o000
    );
    assert_eq!(
        fs::symlink_metadata(ws_b.join("zero.txt")).unwrap().permissions().mode() & 0o777,
        0o000
    );
    fs::set_permissions(ws_b.join("ro_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(ws_b.join("locked_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(ws_b.join("zero.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(fs::read(ws_b.join("ro_dir/inside.txt")).unwrap(), b"inside-0444");
    assert_eq!(fs::read(ws_b.join("locked_dir/hidden.txt")).unwrap(), b"inside-0000");
    assert_eq!(fs::read(ws_b.join("zero.txt")).unwrap(), b"secret-zero-mode");

    // Mutate sibling file, re-push, then snapshot_restore back to s1 (exercises materialize_entries
    // copying existing 0000 file from prior workspace).
    fs::write(ws.join("extra.txt"), b"v2").unwrap();
    mgr_a.sync_push(&cfg.id, false).unwrap();
    mgr_a.snapshot_restore(&cfg.id, "s1").unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&zero_file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!ws.join("extra.txt").exists(), "snapshot restore should roll back extra.txt");
    assert_eq!(fs::read(ro_dir.join("inside.txt")).unwrap(), b"inside-0444");

    // 2) Encrypted workspace: flush_tmpfs_to_encrypted_cache + sync_encrypted_cache_into_tmpfs with 0444 & 0000 dirs
    let kek = Kek::from_raw_material(&[0x62u8; 32]).unwrap();
    let ctx_e = make_ctx(tmp.path().join("home_enc"), None, Some(kek.clone()));
    import_tiny_image(&ctx_e, &tmp, false);
    let mgr_e = SandboxManager::new(ctx_e.clone()).unwrap();
    let (ecfg, _) = mgr_e
        .create(&default_create_args("tiny", Some("r7-enc-perms"), true))
        .unwrap();
    let elayout = SandboxLayout::new(&ctx_e, &ecfg.id);
    let dek = rsandbox::crypto::Dek::unwrap(ecfg.encryption.as_ref().unwrap(), &kek, &ecfg.id).unwrap();

    let tmpfs1 = tmp.path().join("tmpfs1");
    fs::create_dir_all(&tmpfs1).unwrap();
    let prev_idx = populate_tmpfs_from_encrypted_dir(
        &elayout.id,
        &elayout.workspace_dir(),
        &elayout.encrypted_index_path(),
        &dek,
        &tmpfs1,
    )
    .unwrap();
    fs::create_dir_all(tmpfs1.join("ro_dir")).unwrap();
    fs::create_dir_all(tmpfs1.join("locked_dir")).unwrap();
    fs::write(tmpfs1.join("ro_dir/f.txt"), b"enc-0444").unwrap();
    fs::write(tmpfs1.join("locked_dir/g.txt"), b"enc-0000").unwrap();
    fs::set_permissions(tmpfs1.join("ro_dir"), fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(tmpfs1.join("locked_dir"), fs::Permissions::from_mode(0o000)).unwrap();

    flush_tmpfs_to_encrypted_cache(&elayout, &dek, &tmpfs1, &prev_idx).unwrap();
    let after_flush_idx = load_encrypted_index(&elayout, &dek).unwrap();

    // Now delete locked_dir in encrypted store (via fs_rm) and sync_encrypted_cache_into_tmpfs
    // while tmpfs1 still has locked_dir at mode 0000 — must cleanly remove it without EACCES!
    mgr_e.fs_rm(&ecfg.id, "/workspace/locked_dir", true).unwrap();
    sync_encrypted_cache_into_tmpfs(&elayout, &dek, &tmpfs1, &after_flush_idx).unwrap();
    assert!(
        !tmpfs1.join("locked_dir").exists(),
        "0000 dir deleted in cache must be removed from tmpfs"
    );

    fs::set_permissions(tmpfs1.join("ro_dir"), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(fs::read(tmpfs1.join("ro_dir/f.txt")).unwrap(), b"enc-0444");
}

/// R7-3: `volume_write::publish` must normalize object keys before duplicate/conflict detection
/// and storage so `"vol/a"` vs `"/vol/a"` or `"vol/a/"` cannot bypass deduplication.
#[test]
fn r7_volume_write_publish_rejects_unnormalized_duplicate_keys() {
    let tmp = TempDir::new().unwrap();
    let store_root = tmp.path().join("store");
    fs::create_dir_all(&store_root).unwrap();
    let ctx = make_ctx(tmp.path().join("home"), Some(store_root.clone()), None);
    import_tiny_image(&ctx, &tmp, true);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr
        .create(&default_create_args("tiny", Some("r7-vol-keys"), false))
        .unwrap();
    let store = build_object_store(&ObjectStoreBackendConfig::LocalBucket {
        root: store_root,
        prefix: String::new(),
    })
    .unwrap();
    rsandbox::storage::object_store::sync::SyncEngine::write_fence(&cfg.id, "node-r7", 1, store.as_ref()).unwrap();
    mgr.sync_push_with_fence(&cfg.id, false, Some(1)).unwrap();
    let f1 = tmp.path().join("f1.bin");
    let f2 = tmp.path().join("f2.bin");
    fs::write(&f1, b"one").unwrap();
    fs::write(&f2, b"two").unwrap();

    // Duplicate upload keys differing only by leading slash must be rejected.
    let dup_err = volume_write::publish(
        &cfg.id,
        1,
        &[("vol/a".into(), f1.clone()), ("/vol/a".into(), f2.clone())],
        &[],
        store.as_ref(),
    )
    .unwrap_err();
    assert_eq!(dup_err.code, ErrorCode::InvalidArgument, "dup_err={dup_err:?}");

    // Upload + delete conflict differing by trailing slash must be rejected.
    let conflict_err = volume_write::publish(
        &cfg.id,
        1,
        &[("vol/b".into(), f1.clone())],
        &["/vol/b/".into()],
        store.as_ref(),
    )
    .unwrap_err();
    assert_eq!(conflict_err.code, ErrorCode::InvalidArgument, "conflict_err={conflict_err:?}");

    // Valid upload with leading slash normalizes cleanly to "vol/ok".
    volume_write::publish(&cfg.id, 1, &[("/vol/ok".into(), f1)], &[], store.as_ref()).unwrap();
    assert_eq!(store.get("vol/ok").unwrap().as_deref(), Some(b"one".as_slice()));
}

/// R7-4: `SecretResolver::invalidate_cache()` must prevent post-invalidation callers from
/// coalescing onto a pre-invalidation in-flight fetch or allowing that stale flight to poison
/// `uri_cache`.
#[test]
fn r7_secret_resolver_invalidate_cache_prevents_stale_inflight_coalescing() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let req_count = Arc::new(AtomicUsize::new(0));
    let gate_srv = Arc::clone(&gate);
    let req_count_srv = Arc::clone(&req_count);

    let srv_handle = std::thread::spawn(move || {
        loop {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let nbytes = stream.read(&mut buf).unwrap_or(0);
            let req_line = String::from_utf8_lossy(&buf[..nbytes]);
            if req_line.contains("/__stop") {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                break;
            }
            if req_line.contains("/v1/auth/token/lookup-self") {
                let body = r#"{"data":{"ttl":3600,"renewable":false}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
            let n = req_count_srv.fetch_add(1, Ordering::SeqCst) + 1;
            let gate_c = Arc::clone(&gate_srv);
            std::thread::spawn(move || {
                if n == 1 {
                    let (lock, cv) = &*gate_c;
                    let mut st = lock.lock().unwrap();
                    st.0 = true;
                    cv.notify_all();
                    while !st.1 {
                        st = cv.wait(st).unwrap();
                    }
                    let body = r#"{"data":{"data":{"token":"stale-v1"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                } else {
                    let body = r#"{"data":{"data":{"token":"fresh-v2"}}}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
            });
        }
    });

    let resolver = Arc::new(
        SecretResolver::from_config(ResolverConfig {
            vault_client_cfg: Some(VaultClientConfig {
                addr: format!("http://{addr}"),
                namespace: None,
                auth: VaultAuthConfig::Token {
                    token: Zeroizing::new("test-tok".into()),
                },
                tls: VaultTlsConfig::default(),
                default_kv_version: VaultKvVersion::V2,
                explicit_kv_mount: None,
                timeout: Duration::from_secs(5),
            }),
            vault_config_error: None,
            secret_path: None,
            secret_file: None,
            cache_ttl: Duration::from_secs(300),
            keychain_allowed_prefixes: Vec::new(),
        })
        .unwrap(),
    );

    // Start Flight 1 (blocks on server).
    let r1 = Arc::clone(&resolver);
    let t1 = std::thread::spawn(move || r1.resolve_str("vault://secret/app#token").unwrap());

    // Wait until Flight 1 is definitely in-flight inside the mock Vault server.
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        while !st.0 {
            st = cv.wait(st).unwrap();
        }
    }

    // Invalidate cache while Flight 1 is still running!
    resolver.invalidate_cache();

    // Launch Flight 2: MUST NOT coalesce onto Flight 1; must immediately fetch "fresh-v2"!
    let v2 = resolver.resolve_str("vault://secret/app#token").unwrap();
    assert_eq!(v2.as_str(), "fresh-v2");

    // Now unblock Flight 1 so it finishes AFTER Flight 2 with "stale-v1".
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cv.notify_all();
    }
    let v1 = t1.join().unwrap();
    assert_eq!(v1.as_str(), "stale-v1");
    if let Ok(mut s) = std::net::TcpStream::connect(addr) {
        let _ = s.write_all(b"GET /__stop HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }
    srv_handle.join().unwrap();
    assert_eq!(
        req_count.load(Ordering::SeqCst),
        2,
        "expected 2 independent Vault HTTP fetches"
    );

    // Subsequent resolve must still return cached "fresh-v2" (not poisoned by Flight 1!).
    let v3 = resolver.resolve_str("vault://secret/app#token").unwrap();
    assert_eq!(v3.as_str(), "fresh-v2");
}

/// R7-5 (Linux): `--stream-stdio` with a blocked/unread inherited stdout pipe must NOT wedge the
/// supervisor poll loop or defeat `timeout_ms`.
#[cfg(target_os = "linux")]
#[test]
fn r7_linux_supervisor_blocked_stream_stdio_enforces_timeout() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ctx = make_ctx(home.clone(), None, None);
    import_exec_image(&ctx, &tmp, "execimg");
    let mgr = SandboxManager::new(ctx).unwrap();
    let (cfg, _) = mgr
        .create(&default_create_args("execimg", Some("r7-stream-timeout"), false))
        .unwrap();

    let rsandbox_bin = env!("CARGO_BIN_EXE_rsandbox");
    let start = Instant::now();
    let mut child = std::process::Command::new(rsandbox_bin)
        .arg("--home")
        .arg(&home)
        .arg("--sync-mode")
        .arg("off")
        .arg("exec")
        .arg("--stream-stdio")
        .arg("--timeout-ms")
        .arg("600")
        .arg(&cfg.id)
        .arg("--")
        .arg("/bin/sh")
        .arg("-c")
        .arg("i=0; while [ $i -lt 5000 ]; do echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; i=$((i+1)); done; sleep 20")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Hold stdout/stderr unread so the OS pipe buffer fills completely!
    let _unread_out = child.stdout.take();
    let _unread_err = child.stderr.take();

    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "rsandbox --stream-stdio hung past 8s with unread stdout pipe (timeout_ms=600 defeated!)"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let elapsed = start.elapsed();
    assert!(!status.success(), "timed-out command should exit non-zero, got {status:?}");
    assert!(
        elapsed < Duration::from_secs(6),
        "expected prompt timeout enforcement (<6s), took {elapsed:?}"
    );
}

/// R7-6 (Linux):
/// (a) Encrypted `--writable-rootfs` with >1100 sibling directories must not exhaust open FDs
///     (`EMFILE`) in `scan_upper_baseline`.
/// (b) `--allow-cmds` with `--writable-rootfs` must lock `/usr/local/sbin` read-only.
#[cfg(target_os = "linux")]
#[test]
fn r7_linux_writable_rootfs_wide_tree_and_allow_cmds_sbin_lock() {
    let tmp = TempDir::new().unwrap();
    let kek = Kek::from_raw_material(&[0x73u8; 32]).unwrap();
    let ctx = make_ctx(tmp.path().join("home"), None, Some(kek));
    import_exec_image(&ctx, &tmp, "execimg2");
    let mgr = SandboxManager::new(ctx).unwrap();

    // (a) Encrypted + writable-rootfs with 1200 sibling directories under /opt/wide
    let mut args = default_create_args("execimg2", Some("r7-wide-upper"), true);
    args.writable_rootfs = true;
    let (cfg, _) = mgr.create(&args).unwrap();

    let (_, res1, _) = mgr
        .exec(&make_exec_args(
            &cfg.id,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "mkdir -p /opt/wide && i=0; while [ $i -lt 1200 ]; do mkdir /opt/wide/d_$i; i=$((i+1)); done && echo MADE_1200".into(),
            ],
            Some(30_000),
        ))
        .unwrap();
    assert_eq!(res1.exit_code, Some(0), "stderr={}", res1.stderr);
    assert!(res1.stdout.contains("MADE_1200"));

    // Second exec scans the 1200-dir upper baseline and must succeed without EMFILE!
    let (_, res2, _) = mgr
        .exec(&make_exec_args(
            &cfg.id,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "test -d /opt/wide/d_0 && test -d /opt/wide/d_1199 && echo VERIFIED_WIDE".into(),
            ],
            Some(30_000),
        ))
        .unwrap();
    assert_eq!(res2.exit_code, Some(0), "stderr={}", res2.stderr);
    assert!(res2.stdout.contains("VERIFIED_WIDE"));

    // (b) --allow-cmds + --writable-rootfs must lock /usr/local/sbin read-only
    let mut sbin_args = default_create_args("execimg2", Some("r7-sbin-lock"), false);
    sbin_args.writable_rootfs = true;
    sbin_args.allow_cmds = Some(vec!["sh".into()]);
    let (sbin_cfg, _) = mgr.create(&sbin_args).unwrap();

    let (_, res_sbin, _) = mgr
        .exec(&make_exec_args(
            &sbin_cfg.id,
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "if echo hacked > /usr/local/sbin/admin_tool 2>/dev/null; then echo WRITABLE; else echo READONLY_LOCKED; fi".into(),
            ],
            Some(15_000),
        ))
        .unwrap();
    assert_eq!(res_sbin.exit_code, Some(0), "stderr={}", res_sbin.stderr);
    assert_eq!(
        res_sbin.stdout.trim(),
        "READONLY_LOCKED",
        "/usr/local/sbin must be locked read-only when --allow-cmds is enabled"
    );
}
