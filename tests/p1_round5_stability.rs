use rsandbox::cli::CreateArgs;
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::Kek;
use rsandbox::error::ErrorCode;
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::SandboxLayout;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::ObjectStore;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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

fn import_tiny_image(ctx: &AppContext, tmp: &TempDir) {
    let rootfs = tmp.path().join("tiny_rootfs");
    if !rootfs.exists() {
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        let sh = rootfs.join("bin/sh");
        fs::write(&sh, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&sh, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let store = ctx
        .object_store_cfg
        .as_ref()
        .map(|cfg| rsandbox::storage::object_store::build_object_store(cfg).unwrap());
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

/// R5-1: Read-only files (`0444`, e.g. `.git/objects/*`) and read-only directories (`0555`, e.g. Go
/// module cache) must preserve exact permission bits across push -> pull -> status -> evict.
#[test]
fn r5_readonly_mode_0444_and_0555_pull_status_evict_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("node_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("ro-modes"), false)).unwrap();
    let layout_a = SandboxLayout::new(&ctx_a, &cfg.id);

    let ro_dir = layout_a.workspace_dir().join("cache/pkg");
    fs::create_dir_all(&ro_dir).unwrap();
    let ro_file = ro_dir.join("obj.pack");
    fs::write(&ro_file, b"immutable-git-object").unwrap();
    fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let pushed = mgr_a.sync_push(&cfg.id, false).unwrap();
    assert_eq!(pushed.revision, 1);

    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    let pulled = mgr_b.sync_pull(&cfg.id, false).unwrap();
    assert_eq!(pulled.revision, 1);

    let layout_b = SandboxLayout::new(&ctx_b, &cfg.id);
    let pulled_file_mode = fs::symlink_metadata(layout_b.workspace_dir().join("cache/pkg/obj.pack"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let pulled_dir_mode = fs::symlink_metadata(layout_b.workspace_dir().join("cache/pkg"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(pulled_file_mode, 0o444, "file mode 0444 must be preserved on pull");
    assert_eq!(pulled_dir_mode, 0o555, "dir mode 0555 must be preserved on pull");

    let status_b = mgr_b.sync_status(&cfg.id).unwrap();
    assert!(
        status_b.in_sync,
        "freshly pulled 0444/0555 workspace must report in_sync=true, got: {status_b:?}"
    );
    let evicted_rev = mgr_b.sync_evict(&cfg.id).unwrap().1;
    assert_eq!(evicted_rev, 1);
    assert!(!layout_b.root.exists(), "evict must cleanly remove 0555 directories");
}

/// R5-2: When `.sync_state.json` is missing on a local cache that has diverged from remote,
/// non-force `sync pull` must fail closed with `SyncConflict` instead of silently clobbering local edits.
/// When local files already match remote, it self-heals `.sync_state.json` and returns noop.
#[test]
fn r5_pull_refuses_overwrite_when_sync_state_missing_and_local_diverges() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("node_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(None, false)).unwrap();
    mgr_a.fs_write(&cfg.id, "/workspace/data.txt", b"v1", false, true, None).unwrap();
    mgr_a.sync_push(&cfg.id, false).unwrap();

    // Node B pulls v1, updates to v2, and pushes.
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&cfg.id, false).unwrap();
    mgr_b.fs_write(&cfg.id, "/workspace/data.txt", b"v2-remote", false, true, None).unwrap();
    mgr_b.sync_push(&cfg.id, false).unwrap();

    // Node A makes local unsynced edit AND loses `.sync_state.json`.
    mgr_a.fs_write(&cfg.id, "/workspace/data.txt", b"local-unsynced", false, true, None).unwrap();
    let layout_a = SandboxLayout::new(&ctx_a, &cfg.id);
    fs::remove_file(layout_a.sync_state_path()).unwrap();

    let err = mgr_a.sync_pull(&cfg.id, false).unwrap_err();
    assert_eq!(err.code, ErrorCode::SyncConflict, "expected SyncConflict, got: {err:?}");
    let kept = mgr_a.fs_read(&cfg.id, "/workspace/data.txt", 4096, None, None).unwrap().1.content;
    assert_eq!(kept, "local-unsynced", "local edits must remain intact after conflict");

    // Force pull still works and recovers `.sync_state.json`.
    mgr_a.sync_pull(&cfg.id, true).unwrap();
    let after = mgr_a.fs_read(&cfg.id, "/workspace/data.txt", 4096, None, None).unwrap().1.content;
    assert_eq!(after, "v2-remote");

    // If `.sync_state.json` is lost when local ALREADY matches remote, non-force pull self-heals!
    fs::remove_file(layout_a.sync_state_path()).unwrap();
    let healed = mgr_a.sync_pull(&cfg.id, false).unwrap();
    assert_eq!(healed.revision, 2);
    assert!(layout_a.sync_state_path().is_file());
}

/// R5-3: A fence-only `workspace_manifest.json` carrying a pending `volume_write` plan ID
/// (before the sandbox's first workspace push) must be settled by `push_with_fence` instead of
/// being silently overwritten and orphaned.
#[test]
fn r5_fence_only_volume_write_settled_before_push() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    import_tiny_image(&ctx, &tmp);

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(None, false)).unwrap();
    mgr.fs_write(&cfg.id, "/workspace/hello.txt", b"from-ws", false, true, None).unwrap();

    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    SyncEngine::write_fence(&cfg.id, "node-a", 1, &store).unwrap();

    // Stage a real V2 RW volume plan and point the fence-only manifest at it (no `revision` field!).
    let vol_prefix = "shared/rwvol";
    let vol_key = format!("{vol_prefix}/vol_data.txt");
    let vol_data = b"must-not-be-lost";
    let vol_sha = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(vol_data))
    };
    let batch_id = "r5batch01";
    let staging_key = format!("sandboxes/{}/_objects/volume-files/{batch_id}/{vol_sha}", cfg.id);
    store.put(&staging_key, vol_data, None).unwrap();
    let plan_bytes = serde_json::to_vec(&serde_json::json!({
        "batch_id": batch_id,
        "changes": [{
            "key": vol_key,
            "previous": null,
            "content": vol_sha
        }]
    }))
    .unwrap();
    let plan_hash = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&plan_bytes))
    };
    let plan_key = format!("sandboxes/{}/_objects/volume-plans/{plan_hash}", cfg.id);
    store.put(&plan_key, &plan_bytes, Some("application/json")).unwrap();

    // Write fence-only manifest containing both `owner` and `volume_write` (no `revision`!).
    let manifest_key = format!("sandboxes/{}/_meta/workspace_manifest.json", cfg.id);
    let mut fence_doc: serde_json::Value = serde_json::from_slice(&store.get(&manifest_key).unwrap().unwrap()).unwrap();
    fence_doc["volume_write"] = serde_json::Value::String(plan_hash);
    store.put(&manifest_key, &serde_json::to_vec(&fence_doc).unwrap(), Some("application/json")).unwrap();

    // Now push_with_fence MUST settle `volume_write` BEFORE publishing revision 1!
    let summary = mgr.sync_push_with_fence(&cfg.id, false, Some(1)).unwrap();
    assert_eq!(summary.revision, 1);

    let settled = store
        .get(&vol_key)
        .unwrap()
        .expect("fence-only volume_write must have been settled into live volume prefix");
    assert_eq!(settled, vol_data);
}

/// R5-4: Encrypted SQLite `db_query` must recover/rollback a hot `-journal` sidecar stored inside
/// the encrypted cache, and `sync push` must atomically commit the recovered DB and remove sidecars.
#[test]
fn r5_encrypted_sqlite_hot_journal_recovered_on_read_and_push() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let kek = Kek::from_raw_material(b"r5-enc-sql-passphrase").unwrap();

    let ctx_a = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), Some(kek.clone()));
    let ctx_b = make_ctx(tmp.path().join("node_b"), Some(bucket.clone()), Some(kek.clone()));
    import_tiny_image(&ctx_a, &tmp);

    // Create a genuine SQLite database with a hot rollback journal containing uncommitted changes.
    let raw_dir = tmp.path().join("raw_sql");
    fs::create_dir_all(&raw_dir).unwrap();
    let db_path = raw_dir.join("app.db");
    // Force tiny cache + large rows so SQLite MUST spill dirty pages to app.db with a real hot journal.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA page_size=4096; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT, pad TEXT);").unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        let pad = "P".repeat(2048);
        for i in 0..300 {
            tx.execute("INSERT INTO kv (k, v, pad) VALUES (?1, ?2, ?3)", rusqlite::params![i, format!("committed_{i}"), &pad]).unwrap();
        }
        tx.commit().unwrap();
    }
    let (dirty_db_bytes, journal_bytes) = {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA cache_size=1; BEGIN IMMEDIATE;").unwrap();
        conn.execute("UPDATE kv SET v = 'UNCOMMITTED_ROW'", []).unwrap();
        let j_path = raw_dir.join("app.db-journal");
        assert!(j_path.is_file() && fs::metadata(&j_path).unwrap().len() > 0, "expected hot rollback journal");
        let db_b = fs::read(&db_path).unwrap();
        let j_b = fs::read(&j_path).unwrap();
        (db_b, j_b)
    };
    // Sanity check: raw dirty_db_bytes WITHOUT journal really contains uncommitted rows!
    let naive_path = raw_dir.join("naive.db");
    fs::write(&naive_path, &dirty_db_bytes).unwrap();
    let naive_uncommitted: i64 = rusqlite::Connection::open(&naive_path)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM kv WHERE v = 'UNCOMMITTED_ROW'", [], |r| r.get(0))
        .unwrap();
    assert!(naive_uncommitted > 0, "expected spilled uncommitted pages in raw DB");

    // Write both raw files into an encrypted sandbox via `fs_write` (bypassing normal clean commit).
    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(None, true)).unwrap();
    mgr_a.fs_write(&cfg.id, "/workspace/app.db", &dirty_db_bytes, false, true, None).unwrap();
    mgr_a.fs_write(&cfg.id, "/workspace/app.db-journal", &journal_bytes, false, true, None).unwrap();

    // 1) Read-only `db_query` MUST roll back the uncommitted transaction before reading!
    let (_, q, _) = mgr_a
        .db_query(&cfg.id, "/workspace/app.db", "SELECT COUNT(*) AS cnt FROM kv WHERE v = 'UNCOMMITTED_ROW'", &serde_json::json!([]), 10, None)
        .unwrap();
    assert_eq!(q.rows[0]["cnt"], serde_json::json!(0), "encrypted db_query leaked uncommitted rows from hot journal");

    // 2) Push to remote -> cold node pull -> verify sidecar removed and 0 uncommitted rows!
    mgr_a.sync_push(&cfg.id, false).unwrap();
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&cfg.id, false).unwrap();
    let (_, q_b, _) = mgr_b
        .db_query(&cfg.id, "/workspace/app.db", "SELECT COUNT(*) AS cnt FROM kv WHERE v = 'UNCOMMITTED_ROW'", &serde_json::json!([]), 10, None)
        .unwrap();
    assert_eq!(q_b.rows[0]["cnt"], serde_json::json!(0));
    let (_, q_cnt, _) = mgr_b
        .db_query(&cfg.id, "/workspace/app.db", "SELECT COUNT(*) AS cnt FROM kv", &serde_json::json!([]), 10, None)
        .unwrap();
    assert_eq!(q_cnt.rows[0]["cnt"], serde_json::json!(300));
    let j_stat = mgr_b.fs_stat(&cfg.id, "/workspace/app.db-journal").unwrap().1;
    assert!(!j_stat.exists, "hot -journal sidecar should be removed atomically after encrypted checkpoint; got {j_stat:?}");
}

/// R5-5: A failed push BEFORE manifest CAS must NOT permanently commit the remote alias
/// (leaving it `Pending` so it is reclaimable if never published, and promoting to `Committed` only after CAS).
#[test]
fn r5_alias_stays_pending_when_push_fails_before_cas() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    // Create sandbox locally OFFLINE (SyncMode::Off) with alias `ephemeral-alias`.
    let ctx_offline = make_ctx(tmp.path().join("node_a"), None, None);
    import_tiny_image(&ctx_offline, &tmp);
    let mgr_offline = SandboxManager::new(ctx_offline.clone()).unwrap();
    let (cfg, _) = mgr_offline.create(&default_create_args(Some("ephemeral-alias"), false)).unwrap();

    // Now configure the bucket and pre-write a newer fence epoch so node A's push at epoch 1 fails BEFORE CAS.
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    SyncEngine::write_fence(&cfg.id, "other-node", 5, &store).unwrap();

    let ctx_online = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    let mgr_online = SandboxManager::new(ctx_online.clone()).unwrap();
    let err = mgr_online.sync_push_with_fence(&cfg.id, false, Some(1)).unwrap_err();
    assert_eq!(err.code, ErrorCode::LeaseFenced);

    // Alias must NOT be committed in the bucket!
    let raw_alias = store.get("sandboxes/_names/ephemeral-alias").unwrap();
    assert!(
        raw_alias.is_none() || !String::from_utf8_lossy(&raw_alias.unwrap()).contains("\"committed\""),
        "failed push must never commit remote alias before manifest CAS"
    );

    // Pushing with the valid fence epoch succeeds and commits the alias!
    mgr_online.sync_push_with_fence(&cfg.id, false, Some(5)).unwrap();
    let committed_raw = store.get("sandboxes/_names/ephemeral-alias").unwrap().expect("alias committed");
    assert!(String::from_utf8_lossy(&committed_raw).contains("\"committed\""));
}

/// R5-6: On Linux, invoking `rsandbox exec` when caller FDs 0, 1, or 2 are closed must not hang
/// or collide with Stage 2's stdio pipes.
#[cfg(target_os = "linux")]
#[test]
fn r5_stage2_closed_stdio_does_not_hang_or_corrupt_exec() {
    use std::os::unix::process::CommandExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ctx = make_ctx(home.clone(), None, None);

    let rootfs = tmp.path().join("exec_rootfs");
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    for tool in ["/bin/sh", "/bin/echo"] {
        let p = Path::new(tool);
        if p.exists() {
            let rel = p.strip_prefix("/").unwrap();
            let dst = rootfs.join(rel);
            if let Some(par) = dst.parent() { fs::create_dir_all(par).unwrap(); }
            fs::copy(p, &dst).unwrap();
            if let Ok(out) = Command::new("ldd").arg(p).output() {
                for tok in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                    if tok.starts_with('/') && Path::new(tok).is_file() {
                        let lib_dst = rootfs.join(Path::new(tok).strip_prefix("/").unwrap());
                        if !lib_dst.exists() {
                            if let Some(par) = lib_dst.parent() { fs::create_dir_all(par).unwrap(); }
                            let _ = fs::copy(tok, &lib_dst);
                        }
                    }
                }
            }
        }
    }
    import_image(&ctx, "tiny", &rootfs, true, None).unwrap();

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(None, false)).unwrap();

    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let mut cmd = Command::new(bin);
    cmd.args(["--home", &home.display().to_string(), "exec", &cfg.id, "--", "/bin/sh", "-c", "echo closed_stdio_ok > /workspace/proof.txt"]);
    // Close FDs 0, 1, 2 in the child process right before execve to reproduce daemonized callers!
    unsafe {
        cmd.pre_exec(|| {
            libc::close(0);
            libc::close(1);
            libc::close(2);
            Ok(())
        });
    }
    let status = cmd.status().unwrap();
    assert!(status.success(), "rsandbox exec with closed FDs 0/1/2 failed: {status:?}");
    let proof = mgr.fs_read(&cfg.id, "/workspace/proof.txt", 4096, None, None).unwrap().1.content;
    assert_eq!(proof.trim(), "closed_stdio_ok");
}

/// R5-7: Encrypted 3-way `upper.enc` merge must NOT revert to fast-path overwrite on a second
/// consecutive flush after a sibling process wrote a distinct rootfs file.
#[cfg(target_os = "linux")]
#[test]
fn r5_upper_enc_second_flush_preserves_sibling_rootfs_writes() {
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let kek = Kek::from_raw_material(b"r5-upper-merge-passphrase").unwrap();
    let key_file = tmp.path().join("master.key");
    fs::write(&key_file, b"r5-upper-merge-passphrase").unwrap();
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();

    let ctx = make_ctx(home.clone(), None, Some(kek));
    let rootfs = tmp.path().join("exec_rootfs");
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::create_dir_all(rootfs.join("opt")).unwrap();
    for tool in ["/bin/sh", "/bin/echo", "/bin/cat"] {
        let p = Path::new(tool);
        if p.exists() {
            let rel = p.strip_prefix("/").unwrap();
            let dst = rootfs.join(rel);
            if let Some(par) = dst.parent() { fs::create_dir_all(par).unwrap(); }
            fs::copy(p, &dst).unwrap();
            if let Ok(out) = Command::new("ldd").arg(p).output() {
                for tok in String::from_utf8_lossy(&out.stdout).split_whitespace() {
                    if tok.starts_with('/') && Path::new(tok).is_file() {
                        let lib_dst = rootfs.join(Path::new(tok).strip_prefix("/").unwrap());
                        if !lib_dst.exists() {
                            if let Some(par) = lib_dst.parent() { fs::create_dir_all(par).unwrap(); }
                            let _ = fs::copy(tok, &lib_dst);
                        }
                    }
                }
            }
        }
    }
    import_image(&ctx, "tiny", &rootfs, true, None).unwrap();

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let mut create_args = default_create_args(None, true);
    create_args.writable_rootfs = true;
    create_args.sync_rootfs_upper = true;
    let (cfg, _) = mgr.create(&create_args).unwrap();

    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let spawn_interactive = |cmd_str: &str| -> (std::process::Child, OwnedFd) {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) }, 0);
        let host_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let child_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let child_raw = child_fd.as_raw_fd();
        let mut c = Command::new(bin);
        c.args([
            "--home", &home.display().to_string(),
            "--key-file", &key_file.display().to_string(),
            "exec", &cfg.id, "--interactive", "--sync-ctrl-fd", "4", "--", "/bin/sh", "-c", cmd_str,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        unsafe {
            c.pre_exec(move || {
                if child_raw == 4 {
                    if libc::fcntl(4, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::dup2(child_raw, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = c.spawn().unwrap();
        drop(child_fd);
        (child, host_fd)
    };
    let send_ctrl = |fd: &OwnedFd, b: u8| {
        let buf = [b];
        assert_eq!(unsafe { libc::write(fd.as_raw_fd(), buf.as_ptr().cast(), 1) }, 1);
        let mut ack = [0u8; 1];
        assert_eq!(unsafe { libc::read(fd.as_raw_fd(), ack.as_mut_ptr().cast(), 1) }, 1);
        assert_eq!(ack[0], b'O', "expected 'O' ack for ctrl byte {}", b as char);
    };

    // Start two concurrent interactive encrypted shells sharing the same sandbox.
    let (mut c1, fd1) = spawn_interactive("read line; echo left1 > /opt/left; echo READY1; read line2; echo left2 > /opt/left2; echo READY2; read line3");
    let (mut c2, fd2) = spawn_interactive("read line; echo right1 > /opt/right; echo READY_R; read line2");

    // Step 1: Service 1 writes /opt/left and flushes (fast path).
    writeln!(c1.stdin.as_mut().unwrap(), "go1").unwrap();
    let mut b1 = [0u8; 7];
    c1.stdout.as_mut().unwrap().read_exact(&mut b1).unwrap();
    assert_eq!(&b1, b"READY1\n");
    send_ctrl(&fd1, b'F');

    // Step 2: Service 2 writes /opt/right and flushes (3-way merge adds /opt/right alongside /opt/left).
    writeln!(c2.stdin.as_mut().unwrap(), "gor").unwrap();
    let mut br = [0u8; 8];
    c2.stdout.as_mut().unwrap().read_exact(&mut br).unwrap();
    assert_eq!(&br, b"READY_R\n");
    send_ctrl(&fd2, b'F');

    // Step 3: Service 1 writes /opt/left2 and flushes a FIRST time (diverged_from_disk becomes true)
    // and then a SECOND time on exit! Previously, the SECOND flush mistakenly saw
    // `disk_hash == last_written_hash` and took the fast path, wiping `/opt/right`!
    writeln!(c1.stdin.as_mut().unwrap(), "go2").unwrap();
    let mut b2 = [0u8; 7];
    c1.stdout.as_mut().unwrap().read_exact(&mut b2).unwrap();
    assert_eq!(&b2, b"READY2\n");
    send_ctrl(&fd1, b'F');

    // Trigger exit flush on c1 (second consecutive flush after divergence!), then exit c2 cleanly.
    writeln!(c1.stdin.as_mut().unwrap(), "done").unwrap();
    assert!(c1.wait().unwrap().success());
    drop(fd1);
    send_ctrl(&fd2, b'K');
    let _ = c2.wait();
    drop(fd2);

    // Verify in a fresh exec that ALL THREE rootfs files survived!
    let verify_out = Command::new(bin)
        .args([
            "--home", &home.display().to_string(),
            "--key-file", &key_file.display().to_string(),
            "exec", &cfg.id, "--", "/bin/sh", "-c",
            "cat /opt/left /opt/left2 /opt/right",
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify exec failed: stderr={}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let text = String::from_utf8_lossy(&verify_out.stdout);
    assert!(text.contains("left1"), "missing /opt/left: {text:?}");
    assert!(text.contains("left2"), "missing /opt/left2: {text:?}");
    assert!(text.contains("right1"), "missing /opt/right after 2nd flush of sibling: {text:?}");
}
