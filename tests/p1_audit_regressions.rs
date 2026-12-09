use rsandbox::cli::CreateArgs;
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::{Dek, Kek};
use rsandbox::error::{ErrorCode, Result, SandboxError};
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::encrypted_ws::{
    flush_tmpfs_to_encrypted_dir_returning_index, load_encrypted_index,
    populate_tmpfs_from_encrypted_cache,
};
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::volume_write;
use rsandbox::storage::object_store::{ObjectMeta, ObjectStore};
use rsandbox::storage::patch::{FsGlobOptions, FsGrepOptions};
use rsandbox::storage::{MAX_WORKSPACE_DEPTH, SandboxLayout, swap_backup_path, swap_dir_atomic};
use rusqlite::Connection;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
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
    import_image(ctx, "tiny", &rootfs, true, None).unwrap();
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

fn dir_size_bytes(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                total += meta.len();
            }
        }
    }
    total
}

/// Fault-injecting ObjectStore wrapper over a real `file://` LocalBucketStore.
struct FaultyObjectStore {
    inner: LocalBucketStore,
    /// When set, the next `put_conditional` matching this key commits to `inner` and THEN returns Err.
    lose_response_on_cond_key: Mutex<Option<String>>,
    /// If true, consume `lose_response_on_cond_key` after firing once (simulating a single dropped RPC response).
    lose_once: AtomicBool,
    /// When true, arm a one-shot `get_with_etag` failure right AFTER a lost conditional put fires.
    fail_readback_after_lost_put: AtomicBool,
    /// Armed immediately after a lost conditional put when `fail_readback_after_lost_put` is true.
    fail_next_readback: AtomicBool,
    /// When set, `put` / `put_file` / `put_conditional` whose key ends with this suffix fails BEFORE writing.
    fail_put_suffix: Mutex<Option<String>>,
    cond_put_faults_triggered: AtomicUsize,
}

impl FaultyObjectStore {
    fn new(root: PathBuf) -> Self {
        Self {
            inner: LocalBucketStore::new(root, String::new()).unwrap(),
            lose_response_on_cond_key: Mutex::new(None),
            lose_once: AtomicBool::new(false),
            fail_readback_after_lost_put: AtomicBool::new(false),
            fail_next_readback: AtomicBool::new(false),
            fail_put_suffix: Mutex::new(None),
            cond_put_faults_triggered: AtomicUsize::new(0),
        }
    }

    fn should_fail_put(&self, key: &str) -> bool {
        self.fail_put_suffix
            .lock()
            .unwrap()
            .as_deref()
            .is_some_and(|suf| key.ends_with(suf))
    }
}

impl ObjectStore for FaultyObjectStore {
    fn backend_kind(&self) -> &'static str {
        self.inner.backend_kind()
    }
    fn describe_uri(&self) -> String {
        self.inner.describe_uri()
    }
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta> {
        if self.should_fail_put(key) {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("injected PUT failure on '{key}'"),
            ));
        }
        self.inner.put(key, body, content_type)
    }
    fn put_conditional(
        &self,
        key: &str,
        body: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        if self.should_fail_put(key) {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("injected conditional PUT failure on '{key}'"),
            ));
        }
        let lose = {
            let mut guard = self.lose_response_on_cond_key.lock().unwrap();
            let matched = guard.as_deref().is_some_and(|k| k == key);
            if matched && self.lose_once.load(Ordering::SeqCst) {
                *guard = None;
            }
            matched
        };
        if lose {
            // Commit succeeds remotely, then response is lost!
            let _ = self.inner.put_conditional(key, body, expected_etag)?;
            self.cond_put_faults_triggered
                .fetch_add(1, Ordering::SeqCst);
            if self.fail_readback_after_lost_put.swap(false, Ordering::SeqCst) {
                self.fail_next_readback.store(true, Ordering::SeqCst);
            }
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("simulated lost response after conditional commit on '{key}'"),
            ));
        }
        self.inner.put_conditional(key, body, expected_etag)
    }
    fn put_file_conditional(
        &self,
        key: &str,
        path: &Path,
        expected: Option<&str>,
    ) -> Result<ObjectMeta> {
        if self.should_fail_put(key) {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("injected conditional file PUT failure on '{key}'"),
            ));
        }
        self.inner.put_file_conditional(key, path, expected)
    }
    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> {
        self.inner.delete_conditional(key, expected)
    }
    fn put_file(&self, key: &str, local_path: &Path) -> Result<ObjectMeta> {
        if self.should_fail_put(key) {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("injected PUT_FILE failure on '{key}'"),
            ));
        }
        self.inner.put_file(key, local_path)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }
    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        if key.ends_with("workspace_manifest.json")
            && self.fail_next_readback.swap(false, Ordering::SeqCst)
        {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("simulated transient readback failure on '{key}'"),
            ));
        }
        self.inner.get_with_etag(key)
    }
    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool> {
        self.inner.get_to_file(key, local_path)
    }
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        self.inner.head(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.inner.list(prefix)
    }
}

/// P1 #1: SQLite rollback journal (`-journal`) must NOT be dropped during sync;
/// uncommitted transactions crashed before commit must roll back cleanly across push -> evict -> pull.
#[test]
fn p1_01_sqlite_rollback_journal_not_leaked_on_sync_plain_and_encrypted() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let kek = encrypted.then(|| Kek::from_raw_material(b"p1-01-sqlite-test-kek-32-bytes!!").unwrap());
        let ctx = make_ctx(tmp.path().join("home"), Some(bucket.clone()), kek);
        import_tiny_image(&ctx, &tmp);
        let mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (cfg, _) = mgr.create(&default_create_args(Some("sqlbox"), encrypted)).unwrap();
        let id = cfg.id.clone();

        // Build a crashed SQLite DB + hot rollback `-journal` where 500 rows were updated
        // with spilled dirty pages in `.db` and original pages saved in `.db-journal`.
        let stage = tmp.path().join("sql_stage");
        fs::create_dir_all(&stage).unwrap();
        let db_src = stage.join("app.db");
        let journal_src = stage.join("app.db-journal");

        let conn = Connection::open(&db_src).unwrap();
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = FULL;
             CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL, pad TEXT NOT NULL);",
        )
        .unwrap();
        {
            let tx = conn.unchecked_transaction().unwrap();
            let pad = "P".repeat(2048);
            for i in 1..=500i64 {
                tx.execute(
                    "INSERT INTO items (id, val, pad) VALUES (?1, 'ORIG', ?2)",
                    rusqlite::params![i, &pad],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        // Force tiny cache so SQLite MUST spill dirty pages to app.db while holding the rollback journal.
        conn.execute_batch("PRAGMA cache_size = 1; BEGIN IMMEDIATE;").unwrap();
        conn.execute("UPDATE items SET val = 'UNCOMMITTED'", []).unwrap();

        // Capture a crash snapshot of both app.db and app.db-journal BEFORE dropping/rolling back conn.
        let crashed_db_bytes = fs::read(&db_src).unwrap();
        let crashed_journal_bytes = fs::read(&journal_src).unwrap();
        assert!(
            !crashed_journal_bytes.is_empty(),
            "hot rollback journal must be non-empty"
        );
        // Verify control: without -journal, uncommitted rows leak into the raw db file!
        let naive_db = stage.join("naive_no_journal.db");
        fs::write(&naive_db, &crashed_db_bytes).unwrap();
        let naive_uncommitted: i64 = Connection::open(&naive_db)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM items WHERE val = 'UNCOMMITTED'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            naive_uncommitted > 0,
            "test setup must spill uncommitted rows to disk (got {naive_uncommitted})"
        );
        drop(conn);

        // Place crashed DB + hot rollback journal into sandbox workspace
        mgr.fs_write(&id, "/workspace/app.db", &crashed_db_bytes, false, true, None)
            .unwrap();
        mgr.fs_write(
            &id,
            "/workspace/app.db-journal",
            &crashed_journal_bytes,
            false,
            true,
            None,
        )
        .unwrap();

        // Push -> Evict -> Pull
        let push_rep = mgr.sync_push(&id, false).unwrap();
        assert!(push_rep.revision >= 1);
        mgr.sync_evict(&id).unwrap();
        let pull_rep = mgr.sync_pull(&id, false).unwrap();
        assert!(pull_rep.revision >= 1);

        // Read recovered DB bytes out of the sandbox and verify all 500 rows rolled back to 'ORIG'!
        let recovered_path = stage.join("recovered.db");
        mgr.fs_cp_out(&id, "/workspace/app.db", &recovered_path).unwrap();
        let recovered_conn = Connection::open(&recovered_path).unwrap();
        let orig_count: i64 = recovered_conn
            .query_row("SELECT COUNT(*) FROM items WHERE val = 'ORIG'", [], |r| r.get(0))
            .unwrap();
        let leaked_count: i64 = recovered_conn
            .query_row(
                "SELECT COUNT(*) FROM items WHERE val = 'UNCOMMITTED'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            orig_count, 500,
            "encrypted={encrypted}: all 500 rows must roll back to ORIG"
        );
        assert_eq!(
            leaked_count, 0,
            "encrypted={encrypted}: zero uncommitted rows may leak after push->evict->pull"
        );
    }
}

/// P1 #5: RW volume conditional commit succeeding remotely while returning I/O error
/// must NOT delete the committed plan or block recovery / lease handoff.
#[test]
fn p1_05_rw_volume_lost_commit_response_recovers_without_missing_plan() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store = FaultyObjectStore::new(bucket);

    let sbx_id = "sbx_rw_lost_resp";
    let manifest_key = format!("sandboxes/{sbx_id}/_meta/workspace_manifest.json");
    SyncEngine::write_fence(sbx_id, "worker-a", 1, &store).unwrap();

    // Case A: conditional commit succeeds, response is lost (on BOTH reserve and finalize!),
    // readback succeeds -> publish recovers cleanly!
    let f1 = tmp.path().join("v1.txt");
    fs::write(&f1, b"volume-data-v1").unwrap();
    *store.lose_response_on_cond_key.lock().unwrap() = Some(manifest_key.clone());
    volume_write::publish(
        sbx_id,
        1,
        &[("shared/v1.txt".to_string(), f1.clone())],
        &[],
        &store,
    )
    .expect("publish must recover via manifest readback when conditional commit succeeded");
    assert_eq!(store.cond_put_faults_triggered.load(Ordering::SeqCst), 2);
    assert_eq!(
        store.get("shared/v1.txt").unwrap().as_deref(),
        Some(b"volume-data-v1".as_slice())
    );

    // Case B: conditional commit succeeds, response is lost, AND immediate readback also fails!
    // Plan and staged blobs MUST be preserved so subsequent worker lease handoff (`write_fence`)
    // and retry settle cleanly without `missing RW volume plan`!
    let f2 = tmp.path().join("v2.txt");
    fs::write(&f2, b"volume-data-v2").unwrap();
    store.lose_once.store(true, Ordering::SeqCst);
    *store.lose_response_on_cond_key.lock().unwrap() = Some(manifest_key.clone());
    store.fail_readback_after_lost_put.store(true, Ordering::SeqCst);
    let err = volume_write::publish(
        sbx_id,
        1,
        &[("shared/v2.txt".to_string(), f2.clone())],
        &[],
        &store,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::ObjectStoreError);
    assert_eq!(store.cond_put_faults_triggered.load(Ordering::SeqCst), 3);

    // Clear fault injection and verify worker takeover (lease epoch 2) + follow-up publish both succeed!
    *store.lose_response_on_cond_key.lock().unwrap() = None;
    SyncEngine::write_fence(sbx_id, "worker-b", 2, &store)
        .expect("lease handoff after lost RW volume commit must settle cleanly");
    assert_eq!(
        store.get("shared/v2.txt").unwrap().as_deref(),
        Some(b"volume-data-v2".as_slice())
    );

    let f3 = tmp.path().join("v3.txt");
    fs::write(&f3, b"volume-data-v3").unwrap();
    volume_write::publish(
        sbx_id,
        2,
        &[("shared/v3.txt".to_string(), f3)],
        &[],
        &store,
    )
    .expect("subsequent publish on new lease epoch must succeed");
    assert_eq!(
        store.get("shared/v3.txt").unwrap().as_deref(),
        Some(b"volume-data-v3".as_slice())
    );
}

/// P1 #6: Overwriting a same-name remote snapshot failing mid-upload must NOT corrupt
/// the previous successful recovery point.
#[test]
fn p1_06_overwriting_remote_snapshot_failure_preserves_previous_recovery_point() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);
    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("snapbox"), false)).unwrap();
    let id = cfg.id.clone();

    mgr_a
        .fs_write(&id, "/workspace/state.txt", b"GOOD_V1_CONTENT", false, true, None)
        .unwrap();
    mgr_a.sync_push(&id, false).unwrap();
    mgr_a.snapshot_create(&id, "backup").unwrap();

    // Update workspace to V2 and create local snapshot `backup` (overwriting local snap)
    mgr_a
        .fs_write(
            &id,
            "/workspace/state.txt",
            b"CORRUPTED_V2_LONGER_CONTENT_123456",
            false,
            true,
            None,
        )
        .unwrap();
    let layout_a = SandboxLayout::new(&ctx_a, &id);
    // Recreate local snapshot backup without remote store, then push via FaultyObjectStore
    // that permits uploading new file objects but fails on `entries.json`!
    let offline_ctx = make_ctx(tmp.path().join("home_a"), None, None);
    let offline_mgr = SandboxManager::new(offline_ctx).unwrap();
    offline_mgr.snapshot_create(&id, "backup").unwrap();

    let faulty = FaultyObjectStore::new(bucket.clone());
    *faulty.fail_put_suffix.lock().unwrap() = Some("/entries.json".to_string());
    let err = SyncEngine::push_snapshot(&layout_a, "backup", false, &faulty, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::ObjectStoreError);

    // Also test failure right on `meta.json`!
    *faulty.fail_put_suffix.lock().unwrap() = Some("/meta.json".to_string());
    let err2 = SyncEngine::push_snapshot(&layout_a, "backup", false, &faulty, None).unwrap_err();
    assert_eq!(err2.code, ErrorCode::ObjectStoreError);

    // Hydrate into a brand-new local home directory and restore `backup`:
    // MUST succeed with valid SHA-256 and exact V1 content!
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_b, &tmp);
    let mgr_b = SandboxManager::new(ctx_b).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();
    mgr_b.snapshot_restore(&id, "backup").unwrap();
    let (_, read_v1, _) = mgr_b
        .fs_read(&id, "/workspace/state.txt", 4096, None, None)
        .unwrap();
    assert_eq!(read_v1.content, "GOOD_V1_CONTENT");

    // Clean overwrite succeeds and switches atomically to V2
    *faulty.fail_put_suffix.lock().unwrap() = None;
    SyncEngine::push_snapshot(&layout_a, "backup", false, &faulty, None).unwrap();
    let ctx_c = make_ctx(tmp.path().join("home_c"), Some(bucket), None);
    import_tiny_image(&ctx_c, &tmp);
    let mgr_c = SandboxManager::new(ctx_c).unwrap();
    mgr_c.sync_pull(&id, false).unwrap();
    mgr_c.snapshot_restore(&id, "backup").unwrap();
    let (_, read_v2, _) = mgr_c
        .fs_read(&id, "/workspace/state.txt", 4096, None, None)
        .unwrap();
    assert_eq!(read_v2.content, "CORRUPTED_V2_LONGER_CONTENT_123456");
}

/// P1 #7: Interrupted local snapshot restore must not lose the workspace;
/// `swap_dir_atomic` uses atomic exchange and startup auto-recovers fallback `.rsbx_swap_bak`.
#[test]
fn p1_07_interrupted_snapshot_restore_auto_recovers_workspace() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), None, None);
    import_tiny_image(&ctx, &tmp);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("swapbox"), false)).unwrap();
    let id = cfg.id.clone();

    mgr.fs_write(&id, "/workspace/keep.txt", b"before-crash", false, true, None)
        .unwrap();

    // 1) Verify normal swap_dir_atomic cleanly replaces dst_dir and removes stage_dir
    let layout = SandboxLayout::new(&ctx, &id);
    let stage = layout.root.join("stage_test");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("keep.txt"), b"after-atomic-swap").unwrap();
    swap_dir_atomic(&stage, &layout.workspace_dir()).unwrap();
    assert!(!stage.exists());
    assert_eq!(
        fs::read_to_string(layout.workspace_dir().join("keep.txt")).unwrap(),
        "after-atomic-swap"
    );

    // 2) Simulate process crash right between the two renames of fallback swap:
    //    `workspace` moved to `.workspace.rsbx_swap_bak` and `workspace` is absent!
    let ws = layout.workspace_dir();
    let bak = swap_backup_path(&ws);
    fs::rename(&ws, &bak).unwrap();
    assert!(!ws.exists());
    assert!(bak.is_dir());

    // Brand-new manager opens sandbox -> automatically recovers `workspace`!
    let mgr2 = SandboxManager::new(ctx.clone()).unwrap();
    let (_, out, _) = mgr2.fs_read(&id, "/workspace/keep.txt", 4096, None, None).unwrap();
    assert_eq!(out.content, "after-atomic-swap");
    assert!(ws.is_dir());
    assert!(!bak.exists());

    // 3) Simulate crash right after second rename (both `workspace` and `.workspace.rsbx_swap_bak` exist)
    fs::create_dir_all(&bak).unwrap();
    fs::write(bak.join("old.txt"), b"stale").unwrap();
    let mgr3 = SandboxManager::new(ctx).unwrap();
    let (_, out3, _) = mgr3.fs_read(&id, "/workspace/keep.txt", 4096, None, None).unwrap();
    assert_eq!(out3.content, "after-atomic-swap");
    assert!(!bak.exists(), "stale swap backup must be cleaned up on recovery");
}

#[cfg(target_os = "linux")]
fn copy_linux_elf_with_libs(host_bin: &Path, dst_in_rootfs: &str, rootfs: &Path) {
    let dst = rootfs.join(dst_in_rootfs.trim_start_matches('/'));
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).unwrap();
    }
    if !dst.exists() {
        fs::copy(host_bin, &dst).unwrap();
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ldd = Command::new("ldd").arg(host_bin).output().expect("run ldd");
    let text = String::from_utf8_lossy(&ldd.stdout);
    let mut libs = BTreeSet::new();
    for line in text.lines() {
        for tok in line.split_whitespace() {
            if tok.starts_with('/') && Path::new(tok).is_file() {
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

#[cfg(target_os = "linux")]
fn build_linux_shell_rootfs(dir: &Path) {
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("opt")).unwrap();
    for cmd_name in ["sh", "cat", "mkdir", "rm", "ls"] {
        let out = Command::new("sh")
            .args(["-c", &format!("command -v {cmd_name}")])
            .output()
            .unwrap();
        let host_p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(!host_p.is_empty(), "missing host cmd {cmd_name}");
        copy_linux_elf_with_libs(Path::new(&host_p), &format!("/bin/{cmd_name}"), dir);
    }
}

#[cfg(target_os = "linux")]
fn run_rsbx_json(home: &Path, store_url: Option<&str>, args: &[&str]) -> (bool, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let mut cmd = Command::new(bin);
    cmd.arg("--home").arg(home).arg("--json");
    if let Some(u) = store_url {
        cmd.args(["--store-url", u]);
    }
    cmd.args(args);
    let out = cmd.output().expect("run rsandbox");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): stdout='{}' stderr='{}'",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

/// P1 #8: VFS storage driver with `--writable-rootfs --sync-rootfs-upper` must persist
/// rootfs modifications across BOTH local snapshot restore AND remote `push -> evict -> pull`.
#[cfg(target_os = "linux")]
#[test]
fn p1_08_vfs_writable_rootfs_persists_across_local_snapshot_and_remote_sync() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store_url = format!("file://{}", bucket.display());
    let home = tmp.path().join("home");
    let rootfs = tmp.path().join("rootfs");
    build_linux_shell_rootfs(&rootfs);

    let (ok, res) = run_rsbx_json(
        &home,
        Some(&store_url),
        &["image", "import", "linux-vfs", "--from", rootfs.to_str().unwrap()],
    );
    assert!(ok, "image import failed: {res}");

    let (ok, created) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "create",
            "--name",
            "vfs-box",
            "--image",
            "linux-vfs",
            "--storage-driver",
            "vfs",
            "--writable-rootfs",
            "--sync-rootfs-upper",
        ],
    );
    assert!(ok, "create vfs sandbox failed: {created}");

    // Write both `/opt/marker` (rootfs) and `/workspace/proof` (workspace)
    let (ok, ex) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "exec",
            "vfs-box",
            "--",
            "/bin/sh",
            "-c",
            "echo ROOTFS_VFS_OK > /opt/marker && echo WS_VFS_OK > /workspace/proof",
        ],
    );
    assert!(ok, "write exec failed: {ex}");

    // 1) Local snapshot create -> mutate -> restore -> verify BOTH survived
    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["snapshot", "create", "vfs-box", "s1"]);
    assert!(ok, "snapshot create failed: {res}");

    let (ok, res) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "exec",
            "vfs-box",
            "--",
            "/bin/sh",
            "-c",
            "rm -f /opt/marker && echo MUTATED > /workspace/proof",
        ],
    );
    assert!(ok, "mutate exec failed: {res}");

    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["snapshot", "restore", "vfs-box", "s1"]);
    assert!(ok, "snapshot restore failed: {res}");

    let (ok, check_snap) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "exec",
            "vfs-box",
            "--",
            "/bin/sh",
            "-c",
            "cat /opt/marker && cat /workspace/proof",
        ],
    );
    assert!(ok, "verify after snapshot restore failed: {check_snap}");
    assert_eq!(
        check_snap["data"]["stdout"].as_str().unwrap().trim(),
        "ROOTFS_VFS_OK\nWS_VFS_OK"
    );

    // 2) Remote push -> evict -> pull -> verify BOTH survived
    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["sync", "push", "vfs-box"]);
    assert!(ok, "sync push failed: {res}");
    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["sync", "evict", "vfs-box"]);
    assert!(ok, "sync evict failed: {res}");
    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["sync", "pull", "vfs-box"]);
    assert!(ok, "sync pull failed: {res}");

    let (ok, check_sync) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "exec",
            "vfs-box",
            "--",
            "/bin/sh",
            "-c",
            "cat /opt/marker && cat /workspace/proof",
        ],
    );
    assert!(ok, "verify after sync pull failed: {check_sync}");
    assert_eq!(
        check_sync["data"]["stdout"].as_str().unwrap().trim(),
        "ROOTFS_VFS_OK\nWS_VFS_OK"
    );
}

/// P1 #9: OverlayFS opaque directories (`user.overlay.opaque`) must be preserved across
/// local snapshot restore and remote `push -> evict -> pull` so deleted base-image files
/// never reappear.
#[cfg(target_os = "linux")]
#[test]
fn p1_09_overlay_opaque_dir_preserved_across_local_snapshot_and_remote_sync() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store_url = format!("file://{}", bucket.display());
    let home = tmp.path().join("home");
    let rootfs = tmp.path().join("rootfs");
    build_linux_shell_rootfs(&rootfs);
    fs::create_dir_all(rootfs.join("opt/legacy")).unwrap();
    fs::write(rootfs.join("opt/legacy/old_secret.txt"), b"DELETED_BASE_FILE\n").unwrap();

    let (ok, res) = run_rsbx_json(
        &home,
        Some(&store_url),
        &["image", "import", "linux-ovl", "--from", rootfs.to_str().unwrap()],
    );
    assert!(ok, "image import failed: {res}");

    let (ok, created) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "create",
            "--name",
            "ovl-box",
            "--image",
            "linux-ovl",
            "--storage-driver",
            "overlay",
            "--writable-rootfs",
            "--sync-rootfs-upper",
        ],
    );
    assert!(ok, "create overlay sandbox failed: {created}");

    // Delete base dir `/opt/legacy`, recreate it, and write a new file -> creates `user.overlay.opaque=y`
    let (ok, ex) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "exec",
            "ovl-box",
            "--",
            "/bin/sh",
            "-c",
            "rm -rf /opt/legacy && mkdir -p /opt/legacy && echo FRESH_ONLY > /opt/legacy/new.txt && ls /opt/legacy",
        ],
    );
    assert!(ok, "overlay opaque exec failed: {ex}");
    assert_eq!(ex["data"]["stdout"].as_str().unwrap().trim(), "new.txt");

    // Verify `user.overlay.opaque` or `trusted.overlay.opaque` is set on upper/opt/legacy
    let sbx_id = created["sandbox_id"].as_str().unwrap();
    let upper_legacy = home
        .join("sandboxes")
        .join(sbx_id)
        .join("upper/opt/legacy");
    let has_opaque = {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let cp = CString::new(upper_legacy.as_os_str().as_bytes()).unwrap();
        let mut buf = [0u8; 8];
        [c"user.overlay.opaque", c"trusted.overlay.opaque"]
            .iter()
            .any(|attr| {
                let n = unsafe {
                    libc::lgetxattr(cp.as_ptr(), attr.as_ptr(), buf.as_mut_ptr().cast(), buf.len())
                };
                n == 1 && buf[0] == b'y'
            })
    };
    assert!(
        has_opaque,
        "upper/opt/legacy must carry overlay opaque xattr before snapshot"
    );

    // 1) Local snapshot create -> mutate -> restore -> old_secret.txt MUST stay hidden!
    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["snapshot", "create", "ovl-box", "snap-opq"]);
    assert!(ok, "snapshot create failed: {res}");

    let (ok, res) = run_rsbx_json(
        &home,
        Some(&store_url),
        &["exec", "ovl-box", "--", "/bin/sh", "-c", "echo EXTRA > /opt/legacy/extra.txt"],
    );
    assert!(ok, "mutate failed: {res}");

    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["snapshot", "restore", "ovl-box", "snap-opq"]);
    assert!(ok, "snapshot restore failed: {res}");

    let (ok, check_snap) = run_rsbx_json(
        &home,
        Some(&store_url),
        &[
            "exec",
            "ovl-box",
            "--",
            "/bin/sh",
            "-c",
            "if [ -e /opt/legacy/old_secret.txt ]; then echo REAPPEARED; else cat /opt/legacy/new.txt; fi",
        ],
    );
    assert!(ok, "verify after snapshot restore failed: {check_snap}");
    assert_eq!(
        check_snap["data"]["stdout"].as_str().unwrap().trim(),
        "FRESH_ONLY",
        "deleted base file must NOT reappear after local snapshot restore"
    );

    // 2) Remote push -> fresh node pull -> old_secret.txt MUST stay hidden!
    let (ok, res) = run_rsbx_json(&home, Some(&store_url), &["sync", "push", "ovl-box"]);
    assert!(ok, "sync push failed: {res}");

    let home2 = tmp.path().join("home2");
    let (ok, res) = run_rsbx_json(
        &home2,
        Some(&store_url),
        &["image", "import", "linux-ovl", "--from", rootfs.to_str().unwrap()],
    );
    assert!(ok, "home2 image import failed: {res}");
    let (ok, res) = run_rsbx_json(&home2, Some(&store_url), &["sync", "pull", "ovl-box"]);
    assert!(ok, "home2 sync pull failed: {res}");

    let (ok, check_remote) = run_rsbx_json(
        &home2,
        Some(&store_url),
        &[
            "exec",
            "ovl-box",
            "--",
            "/bin/sh",
            "-c",
            "if [ -e /opt/legacy/old_secret.txt ]; then echo REAPPEARED; else cat /opt/legacy/new.txt; fi",
        ],
    );
    assert!(ok, "verify after remote pull failed: {check_remote}");
    assert_eq!(
        check_remote["data"]["stdout"].as_str().unwrap().trim(),
        "FRESH_ONLY",
        "deleted base file must NOT reappear after remote push/pull"
    );
}

/// P1 #10: Multi-node creation of same-name sandboxes sharing a bucket must be conditionally fenced.
#[test]
fn p1_10_multi_node_duplicate_sandbox_name_prevented_and_fenced() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    // Case A: Both nodes configured with the shared bucket -> second create immediately fails!
    let ctx_a = make_ctx(tmp.path().join("node_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("node_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);
    import_tiny_image(&ctx_b, &tmp);

    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let mgr_b = SandboxManager::new(ctx_b).unwrap();

    let (sbx_a, _) = mgr_a.create(&default_create_args(Some("session"), false)).unwrap();
    let dup_err = mgr_b
        .create(&default_create_args(Some("session"), false))
        .unwrap_err();
    assert_eq!(
        dup_err.code,
        ErrorCode::SandboxAlreadyExists,
        "second node must not create duplicate alias on shared bucket"
    );
    assert_ne!(sbx_a.id, "");

    // Case B: Two nodes create the same name OFFLINE (before seeing the bucket), then both push.
    // First push claims the remote alias atomically; second push MUST fail with SandboxAlreadyExists!
    let off_a_home = tmp.path().join("off_a");
    let off_b_home = tmp.path().join("off_b");
    let off_a_ctx = make_ctx(off_a_home.clone(), None, None);
    let off_b_ctx = make_ctx(off_b_home.clone(), None, None);
    import_tiny_image(&off_a_ctx, &tmp);
    import_tiny_image(&off_b_ctx, &tmp);

    let off_mgr_a = SandboxManager::new(off_a_ctx).unwrap();
    let off_mgr_b = SandboxManager::new(off_b_ctx).unwrap();
    let (ra, _) = off_mgr_a
        .create(&default_create_args(Some("race-session"), false))
        .unwrap();
    let (rb, _) = off_mgr_b
        .create(&default_create_args(Some("race-session"), false))
        .unwrap();
    assert_ne!(ra.id, rb.id);
    off_mgr_a
        .fs_write(&ra.id, "/workspace/owner.txt", b"NODE_A", false, true, None)
        .unwrap();
    off_mgr_b
        .fs_write(&rb.id, "/workspace/owner.txt", b"NODE_B", false, true, None)
        .unwrap();

    let online_a = SandboxManager::new(make_ctx(off_a_home, Some(bucket.clone()), None)).unwrap();
    let online_b = SandboxManager::new(make_ctx(off_b_home, Some(bucket.clone()), None)).unwrap();
    online_a.sync_push(&ra.id, false).unwrap();

    let push_b_err = online_b.sync_push(&rb.id, false).unwrap_err();
    assert_eq!(
        push_b_err.code,
        ErrorCode::SandboxAlreadyExists,
        "second conflicting offline sandbox push must be rejected by conditional alias registration"
    );

    // Third fresh node pulling `race-session` MUST resolve to node A's sandbox!
    let ctx_c = make_ctx(tmp.path().join("node_c"), Some(bucket), None);
    import_tiny_image(&ctx_c, &tmp);
    let mgr_c = SandboxManager::new(ctx_c).unwrap();
    mgr_c.sync_pull("race-session", false).unwrap();
    let (_, owner_out, _) = mgr_c
        .fs_read("race-session", "/workspace/owner.txt", 4096, None, None)
        .unwrap();
    assert_eq!(owner_out.content, "NODE_A");
}

/// P1 #11: Plain workspaces must preserve `.rsbx_*` user files across ls, glob, grep, sync, and fork.
#[test]
fn p1_11_plain_workspace_rsbx_prefixed_files_survive_ls_glob_grep_sync_and_fork() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let ctx = make_ctx(tmp.path().join("home"), Some(bucket), None);
    import_tiny_image(&ctx, &tmp);
    let mgr = SandboxManager::new(ctx).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("plain-rsbx"), false)).unwrap();
    let id = cfg.id.clone();

    mgr.fs_write(&id, "/workspace/.rsbx_notes", b"keep-secret-note-11", false, true, None)
        .unwrap();
    mgr.fs_write(&id, "/workspace/normal.txt", b"control-file", false, true, None)
        .unwrap();

    // Visible in ls, glob, grep
    let (_, entries, _) = mgr.fs_ls(&id, "/workspace").unwrap();
    assert!(
        entries.iter().any(|e| e.name == ".rsbx_notes"),
        "fs_ls must include user .rsbx_notes file"
    );
    let (_, glob_out, _) = mgr
        .fs_glob(
            &id,
            &FsGlobOptions {
                pattern: "**/.rsbx_*".to_string(),
                base_path: None,
                include_dirs: false,
                max_results: 20,
            },
        )
        .unwrap();
    assert_eq!(
        glob_out.entries.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(),
        vec!["/workspace/.rsbx_notes"]
    );
    let (_, grep_out, _) = mgr
        .fs_grep(
            &id,
            &FsGrepOptions {
                pattern: "keep-secret-note-11".to_string(),
                fixed_strings: true,
                case_insensitive: false,
                base_path: None,
                glob: None,
                max_matches: 10,
                context_before: 0,
                context_after: 0,
                max_file_bytes: 1024 * 1024,
            },
        )
        .unwrap();
    assert_eq!(grep_out.matches.len(), 1);
    assert_eq!(grep_out.matches[0].path, "/workspace/.rsbx_notes");

    // Survives push -> evict -> pull
    mgr.sync_push(&id, false).unwrap();
    let status = mgr.sync_status(&id).unwrap();
    assert!(status.in_sync);
    mgr.sync_evict(&id).unwrap();
    mgr.sync_pull(&id, false).unwrap();
    let (_, read_after_sync, _) = mgr
        .fs_read(&id, "/workspace/.rsbx_notes", 4096, None, None)
        .unwrap();
    assert_eq!(read_after_sync.content, "keep-secret-note-11");

    // Survives fork
    let (child, _) = mgr
        .fork(
            &id,
            &ForkOptions {
                name: Some("plain-rsbx-child".to_string()),
                from_snapshot: None,
                copy_keychain: true,
                quota_bytes_override: None,
            },
        )
        .unwrap();
    let (_, child_read, _) = mgr
        .fs_read(&child.id, "/workspace/.rsbx_notes", 4096, None, None)
        .unwrap();
    assert_eq!(child_read.content, "keep-secret-note-11");
    let (_, ctrl_read, _) = mgr
        .fs_read(&child.id, "/workspace/normal.txt", 4096, None, None)
        .unwrap();
    assert_eq!(ctrl_read.content, "control-file");
}

/// P1 #12: 258-level deep files survive encrypted flush/exec and plaintext fork;
/// paths exceeding `MAX_WORKSPACE_DEPTH` fail closed instead of silently dropping files.
#[test]
fn p1_12_deep_paths_258_survive_enc_exec_and_fork_and_over_limit_aborts() {
    let deep_rel_258 = format!("{}leaf.txt", "d/".repeat(258));
    let deep_ws_258 = format!("/workspace/{deep_rel_258}");

    // 1) Encrypted sandbox: 258-level file survives populate -> flush cycle (and read-only exec)
    {
        let tmp = TempDir::new().unwrap();
        let kek = Kek::from_raw_material(b"p1-12-deep-path-kek-32-bytes!!!!").unwrap();
        let ctx = make_ctx(tmp.path().join("home"), None, Some(kek.clone()));
        import_tiny_image(&ctx, &tmp);
        let mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (cfg, _) = mgr.create(&default_create_args(Some("deep-enc"), true)).unwrap();
        let id = cfg.id.clone();

        mgr.fs_write(&id, &deep_ws_258, b"DEEP_258_SECRET", false, true, None)
            .unwrap();
        let (_, r1, _) = mgr.fs_read(&id, &deep_ws_258, 4096, None, None).unwrap();
        assert_eq!(r1.content, "DEEP_258_SECRET");

        // Simulate read-only exec lifecycle: populate tmpfs -> flush back to encrypted dir
        let layout = SandboxLayout::new(&ctx, &id);
        let dek = Dek::unwrap(cfg.encryption.as_ref().unwrap(), &kek, &id).unwrap();
        let tmpfs = tmp.path().join("sim_tmpfs");
        fs::create_dir_all(&tmpfs).unwrap();
        let prev_idx = populate_tmpfs_from_encrypted_cache(&layout, &dek, &tmpfs).unwrap();
        assert_eq!(
            fs::read_to_string(tmpfs.join(&deep_rel_258)).unwrap(),
            "DEEP_258_SECRET"
        );
        flush_tmpfs_to_encrypted_dir_returning_index(
            &id,
            &layout.workspace_dir(),
            &layout.encrypted_index_path(),
            &dek,
            &tmpfs,
            &prev_idx,
        )
        .unwrap();

        let (_, r2, _) = mgr.fs_read(&id, &deep_ws_258, 4096, None, None).unwrap();
        assert_eq!(
            r2.content, "DEEP_258_SECRET",
            "258-level file must NOT disappear after encrypted exec flush"
        );

        // Over-limit depth (> MAX_WORKSPACE_DEPTH): flush MUST abort and preserve previous index!
        let over_dir = tmpfs.join("x/".repeat(MAX_WORKSPACE_DEPTH + 4));
        fs::create_dir_all(&over_dir).unwrap();
        fs::write(over_dir.join("too_deep.txt"), b"overflow").unwrap();
        let flush_err = flush_tmpfs_to_encrypted_dir_returning_index(
            &id,
            &layout.workspace_dir(),
            &layout.encrypted_index_path(),
            &dek,
            &tmpfs,
            &prev_idx,
        )
        .unwrap_err();
        assert_eq!(flush_err.code, ErrorCode::InvalidArgument);

        // Previous index and 258-level file remain completely intact!
        let intact_idx = load_encrypted_index(&layout, &dek).unwrap();
        assert!(intact_idx.entries.contains_key(&deep_rel_258));
        let (_, r3, _) = mgr.fs_read(&id, &deep_ws_258, 4096, None, None).unwrap();
        assert_eq!(r3.content, "DEEP_258_SECRET");
    }

    // 2) Plaintext sandbox: 258-level file survives fork; over-limit (>1024) aborts fork with error!
    {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(tmp.path().join("home"), None, None);
        import_tiny_image(&ctx, &tmp);
        let mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (cfg, _) = mgr.create(&default_create_args(Some("deep-plain"), false)).unwrap();
        let id = cfg.id.clone();

        mgr.fs_write(&id, &deep_ws_258, b"DEEP_258_PLAIN", false, true, None)
            .unwrap();
        let (child, _) = mgr
            .fork(
                &id,
                &ForkOptions {
                    name: Some("deep-plain-child".to_string()),
                    from_snapshot: None,
                    copy_keychain: true,
                    quota_bytes_override: None,
                },
            )
            .unwrap();
        let (_, child_read, _) = mgr
            .fs_read(&child.id, &deep_ws_258, 4096, None, None)
            .unwrap();
        assert_eq!(child_read.content, "DEEP_258_PLAIN");

        // Now create > MAX_WORKSPACE_DEPTH nested dir directly on host workspace and verify fork fails closed!
        let layout = SandboxLayout::new(&ctx, &id);
        let mut cur = layout.workspace_dir();
        for _ in 0..(MAX_WORKSPACE_DEPTH + 4) {
            cur = cur.join("z");
            fs::create_dir(&cur).unwrap();
        }
        fs::write(cur.join("boom.txt"), b"x").unwrap();
        let fork_err = mgr
            .fork(
                &id,
                &ForkOptions {
                    name: Some("deep-plain-overflow".to_string()),
                    from_snapshot: None,
                    copy_keychain: true,
                    quota_bytes_override: None,
                },
            )
            .unwrap_err();
        assert_eq!(fork_err.code, ErrorCode::InvalidArgument);
    }
}

/// P1 #13: Repeatedly overwriting and deleting fixed-size files must reclaim unreferenced
/// `_objects/files/*` blobs so shared `file://` storage does not grow unboundedly.
#[test]
fn p1_13_repeated_overwrites_reclaim_unreferenced_object_blobs() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let kek = encrypted.then(|| Kek::from_raw_material(b"p1-13-gc-test-kek-32-bytes!!!!!!").unwrap());
        let ctx = make_ctx(tmp.path().join("home"), Some(bucket.clone()), kek);
        import_tiny_image(&ctx, &tmp);
        let mgr = SandboxManager::new(ctx).unwrap();
        let (cfg, _) = mgr.create(&default_create_args(Some("gcbox"), encrypted)).unwrap();
        let id = cfg.id.clone();

        // Measure baseline object storage (e.g. default 4 KiB workspace SQLite DB) before file writes
        mgr.sync_push(&id, false).unwrap();
        let objs_files_dir = bucket
            .join("sandboxes")
            .join(&id)
            .join("_objects")
            .join("files");
        let baseline_bytes = dir_size_bytes(&objs_files_dir);

        // Overwrite a 256 KiB file 25 times (25 * 256 KiB = 6.4 MiB if leaked)
        let mut payload = vec![0u8; 256 * 1024];
        for version in 0u8..25 {
            for (i, b) in payload.iter_mut().enumerate() {
                *b = version.wrapping_mul(31).wrapping_add((i & 0xff) as u8);
            }
            mgr.fs_write(&id, "/workspace/rotating.bin", &payload, false, true, None)
                .unwrap();
            mgr.sync_push(&id, false).unwrap();
        }

        let after_overwrites = dir_size_bytes(&objs_files_dir);
        assert!(
            after_overwrites <= baseline_bytes + 512 * 1024,
            "encrypted={encrypted}: expected <= baseline+512 KiB in _objects/files after 25x256 KiB overwrites, got {after_overwrites} bytes (baseline={baseline_bytes})"
        );

        // Delete the file and push: all 25 versions of rotating.bin must be reclaimed back to baseline!
        mgr.fs_rm(&id, "/workspace/rotating.bin", false).unwrap();
        mgr.sync_push(&id, false).unwrap();
        let after_delete = dir_size_bytes(&objs_files_dir);
        assert_eq!(
            after_delete, baseline_bytes,
            "encrypted={encrypted}: expected _objects/files to return to baseline ({baseline_bytes} bytes) after deleting file and pushing, got {after_delete}"
        );
    }
}
