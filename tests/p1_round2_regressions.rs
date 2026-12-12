use rsandbox::cli::{CreateArgs, ExecArgs};
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::{Dek, Kek};
use rsandbox::error::{ErrorCode, Result, SandboxError};
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::{ObjectMeta, ObjectStore};
use rsandbox::storage::SandboxLayout;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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

#[cfg(target_os = "linux")]
fn copy_linux_elf_with_libs(host_bin: &Path, rootfs: &Path) {
    let rel = host_bin.strip_prefix("/").unwrap();
    let dst = rootfs.join(rel);
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).unwrap();
    }
    if !dst.exists() {
        fs::copy(host_bin, &dst).unwrap();
    }
    if let Ok(out) = Command::new("ldd").arg(host_bin).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            for tok in line.split_whitespace() {
                if tok.starts_with('/') && Path::new(tok).is_file() {
                    let lib_rel = Path::new(tok).strip_prefix("/").unwrap();
                    let lib_dst = rootfs.join(lib_rel);
                    if !lib_dst.exists() {
                        if let Some(p) = lib_dst.parent() {
                            fs::create_dir_all(p).unwrap();
                        }
                        let _ = fs::copy(tok, &lib_dst);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn build_exec_rootfs(dir: &Path) {
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("usr/bin")).unwrap();
    fs::create_dir_all(dir.join("opt")).unwrap();
    for tool in [
        "/bin/sh",
        "/bin/cat",
        "/bin/echo",
        "/bin/mkdir",
        "/bin/rm",
        "/usr/bin/cat",
        "/usr/bin/echo",
        "/usr/bin/mkdir",
        "/usr/bin/rm",
    ] {
        let src = Path::new(tool);
        if src.is_file() {
            copy_linux_elf_with_libs(src, dir);
        }
    }
}

/// Pausing ObjectStore wrapper that synchronizes deterministic interleavings across threads.
struct PausingStore {
    inner: LocalBucketStore,
    pause_delete_substr: Option<String>,
    pause_cond_put_suffix: Option<String>,
    lose_cond_put_suffix: Option<String>,
    fail_readback_after_lost: AtomicBool,
    armed_fail_readback: AtomicBool,
    paused_state: Arc<(Mutex<(bool, bool)>, Condvar)>, // (entered, released)
}

impl PausingStore {
    fn new(root: PathBuf) -> Self {
        Self {
            inner: LocalBucketStore::new(root, String::new()).unwrap(),
            pause_delete_substr: None,
            pause_cond_put_suffix: None,
            lose_cond_put_suffix: None,
            fail_readback_after_lost: AtomicBool::new(false),
            armed_fail_readback: AtomicBool::new(false),
            paused_state: Arc::new((Mutex::new((false, false)), Condvar::new())),
        }
    }

    fn wait_until_paused(&self) {
        let (mtx, cv) = &*self.paused_state;
        let mut g = mtx.lock().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !g.0 {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for PausingStore to hit pause hook");
            let (ng, _) = cv.wait_timeout(g, rem).unwrap();
            g = ng;
        }
    }

    fn release(&self) {
        let (mtx, cv) = &*self.paused_state;
        let mut g = mtx.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }

    fn enter_pause(&self) {
        let (mtx, cv) = &*self.paused_state;
        let mut g = mtx.lock().unwrap();
        if !g.0 {
            g.0 = true;
            cv.notify_all();
            while !g.1 {
                g = cv.wait(g).unwrap();
            }
        }
    }
}

impl ObjectStore for PausingStore {
    fn backend_kind(&self) -> &'static str {
        self.inner.backend_kind()
    }
    fn describe_uri(&self) -> String {
        self.inner.describe_uri()
    }
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put(key, body, content_type)
    }
    fn put_conditional(
        &self,
        key: &str,
        body: &[u8],
        expected_etag: Option<&str>,
    ) -> Result<ObjectMeta> {
        if self
            .pause_cond_put_suffix
            .as_deref()
            .is_some_and(|s| key.ends_with(s))
        {
            self.enter_pause();
        }
        if self
            .lose_cond_put_suffix
            .as_deref()
            .is_some_and(|s| key.ends_with(s))
        {
            let _ = self.inner.put_conditional(key, body, expected_etag)?;
            if self.fail_readback_after_lost.load(Ordering::SeqCst) {
                self.armed_fail_readback.store(true, Ordering::SeqCst);
            }
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("injected lost response after commit on '{key}'"),
            ));
        }
        self.inner.put_conditional(key, body, expected_etag)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }
    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        if self.armed_fail_readback.swap(false, Ordering::SeqCst) {
            return Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("injected readback failure on '{key}'"),
            ));
        }
        self.inner.get_with_etag(key)
    }
    fn put_file_conditional(&self, key: &str, path: &Path, expected: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_file_conditional(key, path, expected)
    }
    fn put_file_conditional_with_sha256(
        &self,
        key: &str,
        path: &Path,
        expected: Option<&str>,
        known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.inner.put_file_conditional_with_sha256(key, path, expected, known_sha256)
    }
    fn supports_conditional_delete(&self) -> Result<bool> {
        self.inner.supports_conditional_delete()
    }
    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> {
        self.inner.delete_conditional(key, expected)
    }
    fn put_file(&self, key: &str, path: &Path) -> Result<ObjectMeta> {
        self.inner.put_file(key, path)
    }
    fn put_file_with_sha256(&self, key: &str, path: &Path, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_file_with_sha256(key, path, known_sha256)
    }
    fn get_to_file(&self, key: &str, dest: &Path) -> Result<bool> {
        self.inner.get_to_file(key, dest)
    }
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        self.inner.head(key)
    }
    fn delete(&self, key: &str) -> Result<()> {
        if self
            .pause_delete_substr
            .as_deref()
            .is_some_and(|s| key.contains(s))
        {
            self.enter_pause();
        }
        self.inner.delete(key)
    }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        self.inner.list(prefix)
    }
}

/// R2 P1 #1: Paused object GC on Node A must NEVER delete a blob concurrently re-referenced
/// (with identical content) by Node B committing revision 3.
#[test]
fn r2_p1_01_concurrent_gc_cannot_delete_blob_rereferenced_by_other_node() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let kek = encrypted.then(|| Kek::from_raw_material(b"r2-p1-01-gc-race-kek-32-bytes!!!").unwrap());

        let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), kek.clone());
        let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), kek.clone());
        let ctx_c = make_ctx(tmp.path().join("home_c"), Some(bucket.clone()), kek.clone());
        import_tiny_image(&ctx_a, &tmp);
        import_tiny_image(&ctx_b, &tmp);
        import_tiny_image(&ctx_c, &tmp);

        let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
        let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
        let mgr_c = SandboxManager::new(ctx_c.clone()).unwrap();

        let (cfg, _) = mgr_a.create(&default_create_args(Some("gc-race"), encrypted)).unwrap();
        let id = cfg.id.clone();

        // Rev 1: Node A writes "a" and pushes.
        mgr_a.fs_write(&id, "/workspace/value", b"a", false, true, None).unwrap();
        mgr_a.sync_push(&id, false).unwrap();

        // Rev 2: Node A writes "b" and starts pushing through PausingStore that pauses right
        // before GC deletes the superseded blob for "a".
        mgr_a.fs_write(&id, "/workspace/value", b"b", false, true, None).unwrap();
        let layout_a = SandboxLayout::new(&ctx_a, &id);
        let dek_a = encrypted.then(|| {
            Dek::unwrap(cfg.encryption.as_ref().unwrap(), kek.as_ref().unwrap(), &id).unwrap()
        });
        let mut store_a = PausingStore::new(bucket.clone());
        store_a.pause_delete_substr = Some("/_objects/files/".to_string());
        let store_a = Arc::new(store_a);
        let store_a_bg = Arc::clone(&store_a);
        let layout_a_bg = SandboxLayout { id: layout_a.id.clone(), root: layout_a.root.clone() };
        let handle_a = std::thread::spawn(move || {
            SyncEngine::push(&layout_a_bg, store_a_bg.as_ref(), false, dek_a.as_ref())
        });

        // Wait until Node A has committed rev 2 and paused right before deleting old blob.
        store_a.wait_until_paused();

        // Node B pulls rev 2 ("b"), writes "a" back, and commits rev 3!
        mgr_b.sync_pull(&id, false).unwrap();
        let (_, rb, _) = mgr_b.fs_read(&id, "/workspace/value", 1024, None, None).unwrap();
        assert_eq!(rb.content, "b");
        mgr_b.fs_write(&id, "/workspace/value", b"a", false, true, None).unwrap();
        let push_b = mgr_b.sync_push(&id, false).unwrap();
        assert_eq!(push_b.revision, 3, "encrypted={encrypted}: Node B must commit revision 3");

        // Resume Node A's paused GC deletes and confirm Node A's push succeeds.
        store_a.release();
        let push_a = handle_a.join().unwrap().unwrap();
        assert_eq!(push_a.revision, 2);

        // Cold Node C pulls revision 3 -> MUST SUCCEED and read "a"!
        mgr_c.sync_pull(&id, false).unwrap();
        let (_, rc, _) = mgr_c.fs_read(&id, "/workspace/value", 1024, None, None).unwrap();
        assert_eq!(
            rc.content, "a",
            "encrypted={encrypted}: cold Node C must read 'a' after paused GC on Node A finishes"
        );
    }
}

/// R2 P1 #2: Concurrent overwrite of the same snapshot name must not delete an uncommitted
/// generation staged by a sibling node, and lost commit response + failed readback must not
/// delete the just-committed generation.
#[test]
fn r2_p1_02_snapshot_overwrite_concurrent_and_lost_response_preserve_data() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    let ctx_c = make_ctx(tmp.path().join("home_c"), Some(bucket.clone()), None);
    let ctx_d = make_ctx(tmp.path().join("home_d"), Some(bucket.clone()), None);
    for c in [&ctx_a, &ctx_b, &ctx_c, &ctx_d] {
        import_tiny_image(c, &tmp);
    }

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    let mgr_c = SandboxManager::new(ctx_c.clone()).unwrap();
    let mgr_d = SandboxManager::new(ctx_d.clone()).unwrap();

    let (cfg, _) = mgr_a.create(&default_create_args(Some("snap-race"), false)).unwrap();
    let id = cfg.id.clone();

    // v1 snapshot published cleanly
    mgr_a.fs_write(&id, "/workspace/data.txt", b"v1", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();
    mgr_a.snapshot_create(&id, "backup").unwrap();

    // Node B pulls sandbox and prepares a local snapshot `backup` with "v2-B"
    mgr_b.sync_pull(&id, false).unwrap();
    mgr_b.fs_write(&id, "/workspace/data.txt", b"v2-B", false, true, None).unwrap();
    let layout_b = SandboxLayout::new(&ctx_b, &id);
    rsandbox::storage::snapshot::create_snapshot(&layout_b, "backup", false, false, None, None).unwrap();

    // Node A prepares local snapshot `backup` with "v2-A" and pushes via PausingStore that pauses
    // right BEFORE `put_conditional("_snapshots/backup/meta.json")` (after staging `_gens/<genA>/`).
    mgr_a.fs_write(&id, "/workspace/data.txt", b"v2-A", false, true, None).unwrap();
    let layout_a = SandboxLayout::new(&ctx_a, &id);
    rsandbox::storage::snapshot::create_snapshot(&layout_a, "backup", false, false, None, None).unwrap();

    let mut store_a = PausingStore::new(bucket.clone());
    store_a.pause_cond_put_suffix = Some("/_snapshots/backup/meta.json".to_string());
    let store_a = Arc::new(store_a);
    let store_a_bg = Arc::clone(&store_a);
    let layout_a_bg = SandboxLayout { id: layout_a.id.clone(), root: layout_a.root.clone() };
    let handle_a = std::thread::spawn(move || {
        SyncEngine::push_snapshot(&layout_a_bg, "backup", false, store_a_bg.as_ref(), None)
    });

    store_a.wait_until_paused();

    // While Node A is paused with its staged `_gens/<genA>/`, Node B completes its overwrite!
    let plain_store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    SyncEngine::push_snapshot(&layout_b, "backup", false, &plain_store, None).unwrap();

    // Release Node A -> CAS retries against B's new ETag and publishes genA cleanly.
    store_a.release();
    handle_a.join().unwrap().unwrap();

    // Cold Node C pulls sandbox and restores `backup` -> MUST succeed and see "v2-A"!
    mgr_c.sync_pull(&id, false).unwrap();
    mgr_c.snapshot_restore(&id, "backup").unwrap();
    let (_, rc, _) = mgr_c.fs_read(&id, "/workspace/data.txt", 1024, None, None).unwrap();
    assert_eq!(rc.content, "v2-A");

    // Subcase B: Lost response on `meta.json` commit + readback failure must NOT delete gen3!
    mgr_a.fs_write(&id, "/workspace/data.txt", b"v3-lost-resp", false, true, None).unwrap();
    rsandbox::storage::snapshot::create_snapshot(&layout_a, "backup", false, false, None, None).unwrap();
    let mut lose_store = PausingStore::new(bucket.clone());
    lose_store.lose_cond_put_suffix = Some("/_snapshots/backup/meta.json".to_string());
    lose_store.fail_readback_after_lost.store(true, Ordering::SeqCst);
    let err = SyncEngine::push_snapshot(&layout_a, "backup", false, &lose_store, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::ObjectStoreError);

    // Cold Node D restores `backup` -> MUST succeed and see "v3-lost-resp"!
    mgr_d.sync_pull(&id, false).unwrap();
    mgr_d.snapshot_restore(&id, "backup").unwrap();
    let (_, rd, _) = mgr_d.fs_read(&id, "/workspace/data.txt", 1024, None, None).unwrap();
    assert_eq!(rd.content, "v3-lost-resp");
}

/// R2 P1 #3: Encrypted snapshot restore must keep workspace ciphertext and `.encrypted_index.json`
/// atomically consistent across `EIO` on index rename and across pre-/post-commit crashes.
#[test]
fn r2_p1_03_encrypted_snapshot_restore_atomic_on_index_rename_failure_and_crash() {
    let tmp = TempDir::new().unwrap();
    let kek = Kek::from_raw_material(b"r2-p1-03-enc-snap-atomic-kek32!!").unwrap();
    let home = tmp.path().join("home");
    let ctx = make_ctx(home.clone(), None, Some(kek.clone()));
    import_tiny_image(&ctx, &tmp);

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("enc-atomic"), true)).unwrap();
    let id = cfg.id.clone();

    mgr.fs_write(&id, "/workspace/file.txt", b"before", false, true, None).unwrap();
    mgr.snapshot_create(&id, "snap1").unwrap();

    mgr.fs_write(&id, "/workspace/file.txt", b"after", false, true, None).unwrap();
    mgr.fs_write(&id, "/workspace/only_after.txt", b"after-extra", false, true, None).unwrap();

    // Case 1 (Linux): Real `EIO` injected via LD_PRELOAD when renaming onto `.encrypted_index.json`!
    #[cfg(target_os = "linux")]
    {
        let c_src = tmp.path().join("fail_idx_rename.c");
        let so_path = tmp.path().join("libfail_idx_rename.so");
        fs::write(
            &c_src,
            r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
static int ends_with(const char *s, const char *suf) {
    if (!s || !suf) return 0;
    size_t sl = strlen(s), fl = strlen(suf);
    return sl >= fl && strcmp(s + sl - fl, suf) == 0;
}
int rename(const char *oldpath, const char *newpath) {
    static int (*real_rename)(const char *, const char *) = NULL;
    if (!real_rename) real_rename = dlsym(RTLD_NEXT, "rename");
    if (ends_with(newpath, "/.encrypted_index.json") && !strstr(oldpath, ".rsbx_restore_idx_old_")) {
        errno = EIO;
        return -1;
    }
    return real_rename(oldpath, newpath);
}
int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    static int (*real_renameat)(int, const char *, int, const char *) = NULL;
    if (!real_renameat) real_renameat = dlsym(RTLD_NEXT, "renameat");
    if (ends_with(newpath, "/.encrypted_index.json") && !strstr(oldpath, ".rsbx_restore_idx_old_")) {
        errno = EIO;
        return -1;
    }
    return real_renameat(olddirfd, oldpath, newdirfd, newpath);
}
int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    static int (*real_renameat2)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_renameat2) real_renameat2 = dlsym(RTLD_NEXT, "renameat2");
    if (ends_with(newpath, "/.encrypted_index.json") && !strstr(oldpath, ".rsbx_restore_idx_old_")) {
        errno = EIO;
        return -1;
    }
    return real_renameat2(olddirfd, oldpath, newdirfd, newpath, flags);
}
"#,
        )
        .unwrap();
        let compile = Command::new("cc")
            .args(["-shared", "-fPIC", "-O2", "-o"])
            .arg(&so_path)
            .arg(&c_src)
            .arg("-ldl")
            .output()
            .unwrap();
        assert!(
            compile.status.success(),
            "cc failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
        let kek_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            b"r2-p1-03-enc-snap-atomic-kek32!!",
        );
        let out = Command::new(rsbx_bin)
            .env("RSANDBOX_HOME", &home)
            .env("RSANDBOX_KEY", &kek_b64)
            .env("LD_PRELOAD", &so_path)
            .args(["snapshot", "restore", &id, "snap1"])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "snapshot restore must fail when .encrypted_index.json rename hits EIO"
        );

        // Fresh manager MUST see intact pre-restore state ("after" + "after-extra"), never mismatched ciphertext!
        let fresh_mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (_, r1, _) = fresh_mgr.fs_read(&id, "/workspace/file.txt", 1024, None, None).unwrap();
        let (_, r2, _) = fresh_mgr.fs_read(&id, "/workspace/only_after.txt", 1024, None, None).unwrap();
        assert_eq!(r1.content, "after");
        assert_eq!(r2.content, "after-extra");
    }

    // Case 2: Simulate a hard crash right between workspace swap and index commit (`.rsbx_restore_txn.json` left behind)
    // and verify a new process automatically rolls back to the intact pre-restore state!
    let layout = SandboxLayout::new(&ctx, &id);
    let snap_dir = layout.snapshots_dir().join("snap1");
    let ws_dir = layout.workspace_dir();
    let idx_path = layout.encrypted_index_path();

    let ws_bak_name = ".rsbx_restore_ws_bak_crash1";
    let ws_stage_name = ".rsbx_restore_ws_stage_crash1";
    let idx_stage_name = ".rsbx_restore_idx_stage_crash1";
    let idx_old_name = ".rsbx_restore_idx_old_crash1";
    let ws_bak = layout.root.join(ws_bak_name);
    let idx_stage = layout.root.join(idx_stage_name);
    let idx_old = layout.root.join(idx_old_name);

    // Stage snapshot ciphertext & index, move old workspace to backup, move new workspace into place,
    // leave `.encrypted_index.json` untouched (pre-commit crash!).
    use std::os::unix::fs::MetadataExt;
    let old_ws_ino = fs::metadata(&ws_dir).unwrap().ino();
    fs::rename(&ws_dir, &ws_bak).unwrap();
    rsandbox::image::import::copy_dir_rootless(&snap_dir.join("workspace"), &ws_dir).unwrap();
    let new_ws_ino = fs::metadata(&ws_dir).unwrap().ino();
    fs::copy(snap_dir.join(".encrypted_index.json"), &idx_stage).unwrap();
    fs::copy(&idx_path, &idx_old).unwrap();
    let txn_json = serde_json::json!({
        "ws_stage_name": ws_stage_name,
        "ws_bak_name": ws_bak_name,
        "idx_stage_name": idx_stage_name,
        "idx_old_name": idx_old_name,
        "old_ws_ino": old_ws_ino,
        "new_ws_ino": new_ws_ino,
        "want_index": true,
    });
    fs::write(layout.root.join(".rsbx_restore_txn.json"), serde_json::to_vec(&txn_json).unwrap()).unwrap();

    // Fresh process reading `/workspace/file.txt` must auto-recover back to "after"!
    let mgr_after_crash = SandboxManager::new(ctx.clone()).unwrap();
    let (_, r1, _) = mgr_after_crash.fs_read(&id, "/workspace/file.txt", 1024, None, None).unwrap();
    let (_, r2, _) = mgr_after_crash.fs_read(&id, "/workspace/only_after.txt", 1024, None, None).unwrap();
    assert_eq!(r1.content, "after");
    assert_eq!(r2.content, "after-extra");
    assert!(!layout.root.join(".rsbx_restore_txn.json").exists());
    assert!(!ws_bak.exists());

    // Normal restore now succeeds cleanly and delivers "before"!
    mgr_after_crash.snapshot_restore(&id, "snap1").unwrap();
    let (_, r_restored, _) = mgr_after_crash.fs_read(&id, "/workspace/file.txt", 1024, None, None).unwrap();
    assert_eq!(r_restored.content, "before");
    let err_missing = mgr_after_crash.fs_read(&id, "/workspace/only_after.txt", 1024, None, None).unwrap_err();
    assert_eq!(err_missing.code, ErrorCode::FileNotFound);
}

#[test]
fn missing_workspace_or_index_cannot_publish_an_empty_revision() {
    for (encrypted, lose_index) in [(false, false), (true, false), (true, true)] {
        let tmp = TempDir::new().unwrap();
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let kek = encrypted.then(|| Kek::from_raw_material(&[17; 32]).unwrap());
        let ctx = make_ctx(tmp.path().join("home"), Some(bucket.clone()), kek.clone());
        import_tiny_image(&ctx, &tmp);
        let manager = SandboxManager::new(ctx.clone()).unwrap();
        let (cfg, _) = manager.create(&default_create_args(None, encrypted)).unwrap();
        let layout = SandboxLayout::new(&ctx, &cfg.id);
        manager.fs_write(&cfg.id, "state", b"last-good", false, true, None).unwrap();
        manager.sync_push(&cfg.id, false).unwrap();

        let ram = tmp.path().join("running");
        let active = cfg.encryption.as_ref().map(|enc| {
            let dek = Dek::unwrap(enc, kek.as_ref().unwrap(), &cfg.id).unwrap();
            let before = rsandbox::storage::encrypted_ws::populate_tmpfs_from_encrypted_cache(&layout, &dek, &ram).unwrap();
            fs::write(ram.join("added"), b"changed during exec").unwrap();
            (dek, before)
        });
        let missing = if lose_index { layout.encrypted_index_path() } else { layout.workspace_dir() };
        fs::rename(&missing, tmp.path().join("unavailable")).unwrap();
        let index_before = fs::read(layout.encrypted_index_path()).ok();
        if let Some((dek, before)) = active {
            // A process finishing after the loss must not build a new index from just its dirty files.
            assert!(rsandbox::storage::encrypted_ws::flush_tmpfs_to_encrypted_cache(&layout, &dek, &ram, &before).is_err());
        }
        let pushed = manager.sync_push(&cfg.id, false);
        let other = make_ctx(tmp.path().join("other"), Some(bucket.clone()), kek);
        import_tiny_image(&other, &tmp);
        let reader = SandboxManager::new(other).unwrap();
        reader.sync_pull(&cfg.id, false).unwrap();
        assert_eq!(reader.fs_read(&cfg.id, "state", 128, None, None).unwrap().1.content, "last-good");
        assert!(pushed.is_err());
        assert!(manager.sync_push(&cfg.id, true).is_err());
        assert!(manager.sync_pull(&cfg.id, false).is_err());
        assert!(manager.fs_ls(&cfg.id, "/workspace").is_err());
        assert!(manager.fs_mkdir(&cfg.id, "dir").is_err());
        assert!(manager.fs_write(&cfg.id, "new", b"x", false, true, None).is_err());
        assert!(!missing.exists());
        assert_eq!(fs::read(layout.encrypted_index_path()).ok(), index_before);
        // An interrupted repair must not turn a missing workspace into an empty, publishable one.
        let blobs = bucket.join(format!("sandboxes/{}/_objects/files", cfg.id));
        let offline = tmp.path().join("offline-blobs");
        fs::rename(&blobs, &offline).unwrap();
        assert!(manager.sync_pull(&cfg.id, true).is_err());
        fs::rename(offline, blobs).unwrap();
        assert!(manager.sync_push(&cfg.id, false).is_err());
        manager.sync_pull(&cfg.id, true).unwrap();
        assert_eq!(manager.fs_read(&cfg.id, "state", 128, None, None).unwrap().1.content, "last-good");
    }
}

#[test]
fn snapshot_repair_cannot_discard_an_unsynced_upper() {
    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(tmp.path().join("home"), Some(tmp.path().join("bucket")), None);
    import_tiny_image(&ctx, &tmp);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let mut args = default_create_args(None, false);
    args.writable_rootfs = true;
    let (cfg, _) = mgr.create(&args).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);
    fs::write(layout.upper_dir().join("local"), b"original").unwrap();
    mgr.fs_write(&cfg.id, "state", b"before", false, true, None).unwrap();
    mgr.snapshot_create(&cfg.id, "snap").unwrap();
    mgr.fs_write(&cfg.id, "state", b"after", false, true, None).unwrap();
    fs::write(layout.upper_dir().join("local"), b"live").unwrap();
    let snap = layout.snapshots_dir().join("snap");
    let marker = snap.join(".remote_meta.json");
    let original_marker = fs::read(&marker).unwrap();
    fs::remove_file(&marker).unwrap();
    assert!(mgr.snapshot_restore(&cfg.id, "snap").is_err());
    assert_eq!(fs::read(snap.join("upper/local")).unwrap(), b"original");
    fs::write(marker, original_marker).unwrap();
    fs::remove_file(snap.join("workspace/state")).unwrap();
    assert!(mgr.snapshot_restore(&cfg.id, "snap").is_err());
    assert_eq!(fs::read(snap.join("upper/local")).unwrap(), b"original");
    assert_eq!(fs::read(layout.upper_dir().join("local")).unwrap(), b"live");
    assert_eq!(mgr.fs_read(&cfg.id, "state", 128, None, None).unwrap().1.content, "after");
    fs::write(snap.join("workspace/state"), b"before").unwrap();
    mgr.snapshot_restore(&cfg.id, "snap").unwrap();
    assert_eq!(fs::read(layout.upper_dir().join("local")).unwrap(), b"original");
}

/// R2 P1 #5: Overwriting or deleting a remote snapshot on Node A must invalidate Node B's stale
/// local snapshot cache for `restore`, `fork --from-snapshot`, and `list`.
#[test]
fn r2_p1_05_remote_snapshot_overwrite_and_delete_invalidate_stale_local_cache() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);
    import_tiny_image(&ctx_b, &tmp);

    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let mgr_b = SandboxManager::new(ctx_b).unwrap();

    // Node A creates sandbox & snapshot "snap" = v1
    let (cfg, _) = mgr_a.create(&default_create_args(Some("snap-sync"), false)).unwrap();
    let id = cfg.id.clone();
    mgr_a.fs_write(&id, "/workspace/ver.txt", b"v1", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();
    mgr_a.snapshot_create(&id, "snap").unwrap();

    // Node B pulls sandbox and caches "snap" locally at v1
    let cached = SandboxLayout::new(&mgr_b.ctx, &id).snapshots_dir().join("snap/workspace");
    mgr_b.sync_pull(&id, false).unwrap();
    mgr_b.snapshot_restore(&id, "snap").unwrap();
    let (_, rb1, _) = mgr_b.fs_read(&id, "/workspace/ver.txt", 1024, None, None).unwrap();
    assert_eq!(rb1.content, "v1");

    // The remote generation is unchanged, but the local cache lost a payload file.
    fs::remove_file(cached.join("ver.txt")).unwrap();
    mgr_b.snapshot_restore(&id, "snap").unwrap();
    assert_eq!(mgr_b.fs_read(&id, "ver.txt", 1024, None, None).unwrap().1.content, "v1");
    fs::write(cached.join("ver.txt"), b"xx").unwrap();
    mgr_b.snapshot_restore(&id, "snap").unwrap();
    assert_eq!(mgr_b.fs_read(&id, "ver.txt", 1024, None, None).unwrap().1.content, "v1");

    // Legacy caches have no per-copy digest. Rehydrate from the authoritative generation once.
    let snap = cached.parent().unwrap();
    for (file, field) in [("meta.json", "payload_sha256"), (".remote_meta.json", "local_only_upper")] {
        let path = snap.join(file);
        let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove(field);
        fs::write(path, serde_json::to_vec(&value).unwrap()).unwrap();
    }
    fs::write(cached.join("ver.txt"), b"xx").unwrap();
    mgr_b.snapshot_restore(&id, "snap").unwrap();
    assert_eq!(mgr_b.fs_read(&id, "ver.txt", 1024, None, None).unwrap().1.content, "v1");

    // Node A overwrites "snap" to v2
    mgr_a.fs_write(&id, "/workspace/ver.txt", b"v2", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();
    mgr_a.snapshot_create(&id, "snap").unwrap();

    // Node B pulls workspace to v2, modifies it locally, then restores "snap" -> MUST get v2!
    mgr_b.sync_pull(&id, false).unwrap();
    mgr_b.fs_write(&id, "/workspace/ver.txt", b"dirty-b", false, true, None).unwrap();
    mgr_b.snapshot_restore(&id, "snap").unwrap();
    let (_, rb2, _) = mgr_b.fs_read(&id, "/workspace/ver.txt", 1024, None, None).unwrap();
    assert_eq!(rb2.content, "v2", "Node B restore must fetch overwritten remote snapshot v2");

    // Node B forks from "snap" -> MUST ALSO get v2!
    let (forked, _) = mgr_b
        .fork(
            &id,
            &ForkOptions {
                name: Some("fork-v2".to_string()),
                from_snapshot: Some("snap".to_string()),
                copy_keychain: true,
                quota_bytes_override: None,
            },
        )
        .unwrap();
    let (_, rf, _) = mgr_b.fs_read(&forked.id, "/workspace/ver.txt", 1024, None, None).unwrap();
    assert_eq!(rf.content, "v2", "Node B fork --from-snapshot must use remote snapshot v2");

    // Node A deletes remote snapshot "snap"
    mgr_a.snapshot_rm(&id, "snap").unwrap();

    // Node B list MUST omit "snap", and restore + fork MUST fail with SnapshotNotFound!
    let (_, snaps_b) = mgr_b.snapshot_list(&id).unwrap();
    assert!(
        !snaps_b.iter().any(|s| s.name == "snap"),
        "Node B snapshot list must reflect remote deletion, got {snaps_b:?}"
    );
    let err_restore = mgr_b.snapshot_restore(&id, "snap").unwrap_err();
    assert_eq!(err_restore.code, ErrorCode::SnapshotNotFound);
    let err_fork = mgr_b
        .fork(
            &id,
            &ForkOptions {
                name: Some("fork-deleted".to_string()),
                from_snapshot: Some("snap".to_string()),
                copy_keychain: true,
                quota_bytes_override: None,
            },
        )
        .unwrap_err();
    assert_eq!(err_fork.code, ErrorCode::SnapshotNotFound);
}

#[cfg(target_os = "linux")]
fn sh_exec_args(sandbox: &str, script: &str) -> ExecArgs {
    ExecArgs {
        keychain_keys_json: None,
        sandbox: sandbox.to_string(),
        workdir: "/workspace".to_string(),
        env: Vec::new(),
        timeout_ms: Some(15_000),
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
        command: vec!["/bin/sh".into(), "-c".into(), script.into()],
    }
}

/// R2 P1 #9: Upgrading a legacy v0.4.0 VFS sandbox (lacking `.rsbx_vfs_meta.json`) and directly
/// running `push -> evict -> pull` without an intervening `exec` must preserve rootfs changes,
/// and must fail closed if the base image cannot be located.
#[cfg(target_os = "linux")]
#[test]
fn r2_p1_09_legacy_v04_vfs_sandbox_upgrade_preserves_rootfs_changes() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let ctx = make_ctx(tmp.path().join("home"), Some(bucket.clone()), None);
    let rootfs = tmp.path().join("exec_rootfs");
    build_exec_rootfs(&rootfs);
    let store = rsandbox::storage::object_store::build_object_store(ctx.object_store_cfg.as_ref().unwrap()).unwrap();
    import_image(&ctx, "v04-img", &rootfs, true, Some(store.as_ref())).unwrap();

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let mut args = default_create_args(Some("legacy-vfs"), false);
    args.image = "v04-img".to_string();
    args.writable_rootfs = true;
    args.sync_rootfs_upper = true;
    args.storage_driver = StorageDriverKind::Vfs;
    let (cfg, _) = mgr.create(&args).unwrap();
    let id = cfg.id.clone();

    let (_, out, _) = mgr
        .exec(&sh_exec_args(
            &id,
            "mkdir -p /opt && echo LEGACY_VFS_MARKER > /opt/marker && echo WS_PROOF > /workspace/proof",
        ))
        .unwrap();
    assert_eq!(out.exit_code, Some(0), "stderr={}", out.stderr);

    // Strip all v0.5 VFS metadata & upper/ to simulate an in-place v0.4.0 cache upgrade!
    let layout = SandboxLayout::new(&ctx, &id);
    let _ = fs::remove_file(layout.root.join(".rsbx_vfs_meta.json"));
    let _ = fs::remove_file(layout.root.join(".rsbx_vfs_base_stats.json"));
    let _ = fs::remove_dir_all(layout.upper_dir());
    fs::create_dir_all(layout.upper_dir()).unwrap();

    // Direct push -> evict -> pull WITHOUT running any new exec!
    mgr.sync_push(&id, false).unwrap();
    mgr.sync_evict(&id).unwrap();
    mgr.sync_pull(&id, false).unwrap();

    let (_, check, _) = mgr
        .exec(&sh_exec_args(&id, "cat /opt/marker && cat /workspace/proof"))
        .unwrap();
    assert_eq!(check.exit_code, Some(0), "stderr={}", check.stderr);
    assert!(check.stdout.contains("LEGACY_VFS_MARKER"), "stdout={}", check.stdout);
    assert!(check.stdout.contains("WS_PROOF"), "stdout={}", check.stdout);

    // Fail-closed test: when base image is completely unavailable locally AND remotely,
    // extracting a legacy VFS sandbox without `.rsbx_vfs_meta.json` MUST return Err (not Ok(false))!
    let _ = fs::remove_file(layout.root.join(".rsbx_vfs_meta.json"));
    let _ = fs::remove_file(layout.root.join(".rsbx_vfs_base_stats.json"));
    let _ = fs::remove_dir_all(ctx.images_dir());
    let _ = fs::remove_dir_all(bucket.join("images"));
    let err = mgr.sync_push(&id, true).unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::InvalidArgument,
        "missing base image for legacy VFS sync must fail closed, got {err:?}"
    );
}

/// R2 P1 #10: When the target filesystem returns `EOPNOTSUPP` for `user.overlay.opaque` xattrs,
/// `sync pull` MUST fail closed instead of succeeding and letting deleted base files reappear.
#[cfg(target_os = "linux")]
#[test]
fn r2_p1_10_overlay_opaque_xattr_eopnotsupp_fails_closed_on_pull() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let home_c = tmp.path().join("home_c");
    let ctx_a = make_ctx(home_a, Some(bucket.clone()), None);
    let ctx_b = make_ctx(home_b.clone(), Some(bucket.clone()), None);
    let ctx_c = make_ctx(home_c, Some(bucket.clone()), None);

    let rootfs = tmp.path().join("opaque_rootfs");
    build_exec_rootfs(&rootfs);
    fs::create_dir_all(rootfs.join("opt/legacy")).unwrap();
    fs::write(rootfs.join("opt/legacy/old.txt"), b"OLD_BASE_FILE\n").unwrap();

    let store = rsandbox::storage::object_store::build_object_store(ctx_a.object_store_cfg.as_ref().unwrap()).unwrap();
    for c in [&ctx_a, &ctx_b, &ctx_c] {
        import_image(c, "opaque-img", &rootfs, true, Some(store.as_ref())).unwrap();
    }

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let mut args = default_create_args(Some("opaque-box"), false);
    args.image = "opaque-img".to_string();
    args.writable_rootfs = true;
    args.sync_rootfs_upper = true;
    args.storage_driver = StorageDriverKind::Overlay;
    let (cfg, _) = mgr_a.create(&args).unwrap();
    let id = cfg.id.clone();

    let (_, out, _) = mgr_a
        .exec(&sh_exec_args(
            &id,
            "rm -rf /opt/legacy && mkdir -p /opt/legacy && echo NEW_ONLY > /opt/legacy/new.txt && test ! -e /opt/legacy/old.txt",
        ))
        .unwrap();
    assert_eq!(out.exit_code, Some(0), "source overlay op failed: {}", out.stderr);
    mgr_a.sync_push(&id, false).unwrap();

    // Compile tiny LD_PRELOAD interposer returning EOPNOTSUPP for overlay opaque xattrs.
    let c_src = tmp.path().join("fail_opaque_xattr.c");
    let so_path = tmp.path().join("libfail_opaque_xattr.so");
    fs::write(
        &c_src,
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <sys/types.h>
static int is_opaque(const char *name) {
    return name && (strcmp(name, "user.overlay.opaque") == 0 || strcmp(name, "trusted.overlay.opaque") == 0);
}
int lsetxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    static int (*real_fn)(const char *, const char *, const void *, size_t, int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "lsetxattr");
    if (is_opaque(name)) { errno = EOPNOTSUPP; return -1; }
    return real_fn(path, name, value, size, flags);
}
int setxattr(const char *path, const char *name, const void *value, size_t size, int flags) {
    static int (*real_fn)(const char *, const char *, const void *, size_t, int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "setxattr");
    if (is_opaque(name)) { errno = EOPNOTSUPP; return -1; }
    return real_fn(path, name, value, size, flags);
}
"#,
    )
    .unwrap();
    let compile = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_src)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(compile.status.success(), "cc failed: {}", String::from_utf8_lossy(&compile.stderr));

    // Cold pull on Node B under EOPNOTSUPP MUST FAIL CLOSED!
    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let pull_b = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_b)
        .env("RSANDBOX_STORE", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["sync", "pull", &id])
        .output()
        .unwrap();
    assert!(
        !pull_b.status.success(),
        "sync pull MUST fail closed when overlay opaque xattr returns EOPNOTSUPP; stdout={} stderr={}",
        String::from_utf8_lossy(&pull_b.stdout),
        String::from_utf8_lossy(&pull_b.stderr),
    );

    // Clean pull on Node C (without LD_PRELOAD) succeeds and keeps old.txt deleted!
    let mgr_c = SandboxManager::new(ctx_c).unwrap();
    mgr_c.sync_pull(&id, false).unwrap();
    let (_, verify_c, _) = mgr_c
        .exec(&sh_exec_args(&id, "test ! -e /opt/legacy/old.txt && cat /opt/legacy/new.txt"))
        .unwrap();
    assert_eq!(verify_c.exit_code, Some(0), "stderr={}", verify_c.stderr);
    assert!(verify_c.stdout.contains("NEW_ONLY"));
}

/// R2 P1 #11: A sandbox creation interrupted right after reserving a remote alias must be
/// releasable via public `destroy <alias>`, and expired pending claims must be auto-reclaimed.
#[test]
fn r2_p1_11_interrupted_alias_claim_is_destroyable_and_reclaimable() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();

    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_b, &tmp);
    let mgr_b = SandboxManager::new(ctx_b).unwrap();

    // Case 1: Fresh pending alias without any manifest (create interrupted after reserving alias)
    SyncEngine::reserve_pending_alias("dangling-box", "sbx_ghost000001", &store).unwrap();

    // Another node trying to create the same name while pending is fresh gets SandboxAlreadyExists
    let err_dup = mgr_b
        .create(&default_create_args(Some("dangling-box"), false))
        .unwrap_err();
    assert_eq!(err_dup.code, ErrorCode::SandboxAlreadyExists);

    // Public `destroy dangling-box` MUST succeed and release the dangling alias (NOT SandboxNotFound!)
    mgr_b.destroy("dangling-box", false).unwrap();

    // Now creating `dangling-box` succeeds cleanly!
    let (created, _) = mgr_b
        .create(&default_create_args(Some("dangling-box"), false))
        .unwrap();
    assert_eq!(created.name.as_deref(), Some("dangling-box"));

    // Case 2: Expired pending alias (> PENDING_ALIAS_TTL_SECS) with no manifest is auto-reclaimed on create!
    let expired_at = chrono::Utc::now() - chrono::Duration::seconds(180);
    let stale_rec = serde_json::json!({
        "sandbox_id": "sbx_stale000001",
        "state": "pending",
        "claimed_at": expired_at,
    });
    store
        .put(
            "sandboxes/_names/stale-box",
            serde_json::to_vec(&stale_rec).unwrap().as_slice(),
            Some("application/json"),
        )
        .unwrap();

    let (reclaimed, _) = mgr_b
        .create(&default_create_args(Some("stale-box"), false))
        .unwrap();
    assert_eq!(reclaimed.name.as_deref(), Some("stale-box"));
    assert_ne!(reclaimed.id, "sbx_stale000001");
}
