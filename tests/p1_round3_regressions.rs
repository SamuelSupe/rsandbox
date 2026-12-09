use rsandbox::cli::{CreateArgs, ExecArgs};
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::{Dek, Kek};
use rsandbox::error::{ErrorCode, Result};
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::fork::{ForkOptions, populate_fork_storage, resolve_fork_source};
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::{ObjectMeta, ObjectStore};
use rsandbox::storage::SandboxLayout;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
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

/// Deterministic barrier ObjectStore wrapper for multi-node race tests.
struct BarrierStore {
    inner: LocalBucketStore,
    pause_cond_put_suffix: Option<String>,
    paused_state: Arc<(Mutex<(bool, bool)>, Condvar)>,
}

impl BarrierStore {
    fn new(root: PathBuf, pause_cond_put_suffix: &str) -> Self {
        Self {
            inner: LocalBucketStore::new(root, String::new()).unwrap(),
            pause_cond_put_suffix: Some(pause_cond_put_suffix.to_string()),
            paused_state: Arc::new((Mutex::new((false, false)), Condvar::new())),
        }
    }
    fn wait_until_paused(&self) {
        let (mtx, cv) = &*self.paused_state;
        let mut g = mtx.lock().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !g.0 {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!rem.is_zero(), "timed out waiting for BarrierStore pause");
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
}

impl ObjectStore for BarrierStore {
    fn backend_kind(&self) -> &'static str { self.inner.backend_kind() }
    fn describe_uri(&self) -> String { self.inner.describe_uri() }
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put(key, body, content_type)
    }
    fn put_conditional(&self, key: &str, body: &[u8], expected_etag: Option<&str>) -> Result<ObjectMeta> {
        if self.pause_cond_put_suffix.as_deref().is_some_and(|s| key.ends_with(s)) {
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
        self.inner.put_conditional(key, body, expected_etag)
    }
    fn put_file_conditional(&self, key: &str, path: &Path, expected: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_file_conditional(key, path, expected)
    }
    fn put_file_conditional_with_sha256(&self, key: &str, path: &Path, expected: Option<&str>, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_file_conditional_with_sha256(key, path, expected, known_sha256)
    }
    fn supports_conditional_delete(&self) -> Result<bool> { self.inner.supports_conditional_delete() }
    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> { self.inner.delete_conditional(key, expected) }
    fn put_file(&self, key: &str, path: &Path) -> Result<ObjectMeta> { self.inner.put_file(key, path) }
    fn put_file_with_sha256(&self, key: &str, path: &Path, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        self.inner.put_file_with_sha256(key, path, known_sha256)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> { self.inner.get(key) }
    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> { self.inner.get_with_etag(key) }
    fn get_to_file(&self, key: &str, dest: &Path) -> Result<bool> { self.inner.get_to_file(key, dest) }
    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> { self.inner.head(key) }
    fn delete(&self, key: &str) -> Result<()> { self.inner.delete(key) }
    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> { self.inner.list(prefix) }
}

/// R3 P1-1: Concurrent `snapshot rm` by Node B while Node A has staged a new generation of the
/// same snapshot name MUST NOT wipe Node A's uncommitted generation; cold Node C must restore
/// AND fork from the published snapshot cleanly (both plaintext and encrypted).
#[test]
fn r3_p1_01_concurrent_snapshot_delete_and_overwrite_preserves_published_generation() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let kek = encrypted.then(|| Kek::from_raw_material(b"r3-p1-01-snap-del-race-kek-32b!!").unwrap());

        let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), kek.clone());
        let ctx_c = make_ctx(tmp.path().join("home_c"), Some(bucket.clone()), kek.clone());
        import_tiny_image(&ctx_a, &tmp);
        import_tiny_image(&ctx_c, &tmp);

        let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
        let mgr_c = SandboxManager::new(ctx_c).unwrap();

        let (cfg, _) = mgr_a.create(&default_create_args(Some("snap-del-race"), encrypted)).unwrap();
        let id = cfg.id.clone();

        // Publish v1 snapshot "backup"
        mgr_a.fs_write(&id, "/workspace/item.txt", b"v1", false, true, None).unwrap();
        mgr_a.sync_push(&id, false).unwrap();
        mgr_a.snapshot_create(&id, "backup").unwrap();

        // Prepare v2 local snapshot "backup" on Node A, then stage `_gens/<genA>` and pause
        // right BEFORE publishing `meta.json`.
        mgr_a.fs_write(&id, "/workspace/item.txt", b"v2-after-concurrent-rm", false, true, None).unwrap();
        let layout_a = SandboxLayout::new(&ctx_a, &id);
        let dek_a = encrypted.then(|| {
            Dek::unwrap(cfg.encryption.as_ref().unwrap(), kek.as_ref().unwrap(), &id).unwrap()
        });
        rsandbox::storage::snapshot::create_snapshot(&layout_a, "backup", false, false, None, dek_a.as_ref()).unwrap();

        let barrier_store = Arc::new(BarrierStore::new(bucket.clone(), "/_snapshots/backup/meta.json"));
        let store_bg = Arc::clone(&barrier_store);
        let layout_bg = SandboxLayout { id: layout_a.id.clone(), root: layout_a.root.clone() };
        let dek_bg = encrypted.then(|| {
            Dek::unwrap(cfg.encryption.as_ref().unwrap(), kek.as_ref().unwrap(), &id).unwrap()
        });
        let handle_a = std::thread::spawn(move || {
            SyncEngine::push_snapshot(&layout_bg, "backup", false, store_bg.as_ref(), dek_bg.as_ref())
        });

        // Wait until Node A has uploaded all of `_gens/<genA>/*` (including entries.json/entries.enc)
        barrier_store.wait_until_paused();

        // Node B concurrently deletes remote snapshot "backup"!
        let plain_store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
        let removed = SyncEngine::delete_remote_snapshot(&id, "backup", &plain_store).unwrap();
        assert!(removed, "encrypted={encrypted}: Node B snapshot rm must succeed");

        // Release Node A -> CAS retries against absent `meta.json` and publishes `genA`!
        barrier_store.release();
        handle_a.join().unwrap().unwrap();

        // Cold Node C (fresh home dir) pulls sandbox and BOTH restores AND forks from "backup"!
        mgr_c.sync_pull(&id, false).unwrap();
        mgr_c.snapshot_restore(&id, "backup").unwrap();
        let (_, rc, _) = mgr_c.fs_read(&id, "/workspace/item.txt", 1024, None, None).unwrap();
        assert_eq!(
            rc.content, "v2-after-concurrent-rm",
            "encrypted={encrypted}: cold Node C restore must succeed with v2"
        );

        let (forked, _) = mgr_c
            .fork(
                &id,
                &ForkOptions {
                    name: Some("cold-fork".to_string()),
                    from_snapshot: Some("backup".to_string()),
                    copy_keychain: true,
                    quota_bytes_override: None,
                },
            )
            .unwrap();
        let (_, rf, _) = mgr_c.fs_read(&forked.id, "/workspace/item.txt", 1024, None, None).unwrap();
        assert_eq!(
            rf.content, "v2-after-concurrent-rm",
            "encrypted={encrypted}: cold Node C fork --from-snapshot must succeed with v2"
        );
    }
}

/// R3 P1-2: Concurrent `fork --from-snapshot` on the same node when the second fork discovers
/// remote deletion or overwrite must wait for the first fork's snapshot lock before evicting or
/// replacing the shared local snapshot cache, and `copy_workspace_cow` must never skip vanished files.
#[test]
fn r3_p1_02_concurrent_fork_from_snapshot_never_returns_missing_files() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);
    import_tiny_image(&ctx_b, &tmp);

    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();

    let (cfg, _) = mgr_a.create(&default_create_args(Some("fork-snap-race"), false)).unwrap();
    let id = cfg.id.clone();
    for i in 1..=4 {
        mgr_a
            .fs_write(&id, &format!("/workspace/f{i}.txt"), format!("v1-file-{i}").as_bytes(), false, true, None)
            .unwrap();
    }
    mgr_a.sync_push(&id, false).unwrap();
    mgr_a.snapshot_create(&id, "snap1").unwrap();

    // Node B pulls sandbox & warms local snapshot cache `snap1`
    mgr_b.sync_pull(&id, false).unwrap();
    let layout_b = SandboxLayout::new(&ctx_b, &id);
    let store_b = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    {
        let _ = resolve_fork_source(&layout_b, Some("snap1"), Some(&store_b), None).unwrap();
    }

    // --- Case A: Remote snapshot deleted while Fork 1 is mid-copy ---
    let source_fork1 = resolve_fork_source(&layout_b, Some("snap1"), Some(&store_b), None).unwrap();
    // Remote snapshot is deleted on Node A while Fork 1 holds `_snapshot_lock`!
    mgr_a.snapshot_rm(&id, "snap1").unwrap();

    // Fork 2 starts on Node B in another thread -> discovers deletion, must BLOCK until Fork 1 finishes!
    let ctx_b2 = ctx_b.clone();
    let id2 = id.clone();
    let fork2_handle = std::thread::spawn(move || {
        let mgr_b2 = SandboxManager::new(ctx_b2).unwrap();
        mgr_b2.fork(
            &id2,
            &ForkOptions {
                name: Some("child-after-rm".to_string()),
                from_snapshot: Some("snap1".to_string()),
                copy_keychain: true,
                quota_bytes_override: None,
            },
        )
    });

    // Give Fork 2 plenty of time to hit the snapshot lock and prove it did NOT evict `snap1` early!
    std::thread::sleep(std::time::Duration::from_millis(150));

    // Fork 1 copies all 4 files into child1_layout and releases `_snapshot_lock`!
    let child1_layout = SandboxLayout::new(&ctx_b, "sbx_child1_verify");
    child1_layout.ensure_dirs().unwrap();
    populate_fork_storage(&layout_b, &source_fork1, false, None, &child1_layout, None).unwrap();
    drop(source_fork1);

    // Fork 2 now unblocks, evicts stale cache, and returns SnapshotNotFound!
    let err2 = fork2_handle.join().unwrap().unwrap_err();
    assert_eq!(err2.code, ErrorCode::SnapshotNotFound);

    // Fork 1 MUST have copied ALL 4 files cleanly (zero FILE_NOT_FOUND)!
    for i in 1..=4 {
        let body = fs::read_to_string(child1_layout.workspace_dir().join(format!("f{i}.txt"))).unwrap();
        assert_eq!(body, format!("v1-file-{i}"));
    }

    // --- Case B: Remote snapshot overwritten v1 -> v2 while Fork 1 is mid-copy ---
    mgr_a.snapshot_create(&id, "snap2").unwrap();
    let source_v1 = resolve_fork_source(&layout_b, Some("snap2"), Some(&store_b), None).unwrap();

    // Node A overwrites `snap2` to v2 while Fork 1 holds `_snapshot_lock`!
    for i in 1..=4 {
        mgr_a
            .fs_write(&id, &format!("/workspace/f{i}.txt"), format!("v2-file-{i}").as_bytes(), false, true, None)
            .unwrap();
    }
    mgr_a.snapshot_create(&id, "snap2").unwrap();

    let ctx_b3 = ctx_b.clone();
    let id3 = id.clone();
    let fork3_handle = std::thread::spawn(move || {
        let mgr_b3 = SandboxManager::new(ctx_b3).unwrap();
        mgr_b3.fork(
            &id3,
            &ForkOptions {
                name: Some("child-v2".to_string()),
                from_snapshot: Some("snap2".to_string()),
                copy_keychain: true,
                quota_bytes_override: None,
            },
        )
    });

    std::thread::sleep(std::time::Duration::from_millis(150));
    let child_v1_layout = SandboxLayout::new(&ctx_b, "sbx_child_v1_verify");
    child_v1_layout.ensure_dirs().unwrap();
    populate_fork_storage(&layout_b, &source_v1, false, None, &child_v1_layout, None).unwrap();
    drop(source_v1);

    let (child_v2_cfg, _) = fork3_handle.join().unwrap().unwrap();
    for i in 1..=4 {
        let body1 = fs::read_to_string(child_v1_layout.workspace_dir().join(format!("f{i}.txt"))).unwrap();
        assert_eq!(body1, format!("v1-file-{i}"));
        let (_, r2, _) = mgr_b.fs_read(&child_v2_cfg.id, &format!("/workspace/f{i}.txt"), 1024, None, None).unwrap();
        assert_eq!(r2.content, format!("v2-file-{i}"));
    }
}

/// R3 P1-4: EIO on `.encrypted_index.json` rename during BOTH `fs write` AND `sync pull` MUST
/// roll back workspace ciphertext atomically so stat/read/push/pull-retry never observe mismatched
/// ciphertext & index, and `sync push` must fail closed if ciphertext/index ever mismatch on disk.
#[cfg(target_os = "linux")]
#[test]
fn r3_p1_04_encrypted_fs_write_and_sync_pull_rollback_atomically_on_index_eio() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let kek_raw = b"r3-p1-04-enc-eio-atomic-kek-32b!";
    let kek = Kek::from_raw_material(kek_raw).unwrap();
    let kek_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, kek_raw);

    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let home_c = tmp.path().join("home_c");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), Some(kek.clone()));
    let ctx_b = make_ctx(home_b.clone(), Some(bucket.clone()), Some(kek.clone()));
    let ctx_c = make_ctx(home_c, Some(bucket.clone()), Some(kek.clone()));
    for c in [&ctx_a, &ctx_b, &ctx_c] {
        import_tiny_image(c, &tmp);
    }

    // Compile LD_PRELOAD interposer injecting EIO on rename targeting `/.encrypted_index.json`.
    let c_src = tmp.path().join("fail_idx_eio.c");
    let so_path = tmp.path().join("libfail_idx_eio.so");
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
    static int (*real_fn)(const char *, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rename");
    if (ends_with(newpath, "/.encrypted_index.json")) { errno = EIO; return -1; }
    return real_fn(oldpath, newpath);
}
int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    static int (*real_fn)(int, const char *, int, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat");
    if (ends_with(newpath, "/.encrypted_index.json")) { errno = EIO; return -1; }
    return real_fn(olddirfd, oldpath, newdirfd, newpath);
}
int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    static int (*real_fn)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    if (ends_with(newpath, "/.encrypted_index.json")) { errno = EIO; return -1; }
    return real_fn(olddirfd, oldpath, newdirfd, newpath, flags);
}
"#,
    )
    .unwrap();
    let cc = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_src)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(cc.status.success(), "cc failed: {}", String::from_utf8_lossy(&cc.stderr));

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("enc-eio"), true)).unwrap();
    let id = cfg.id.clone();

    // Write 11-byte initial content and push rev 1
    mgr_a.fs_write(&id, "/workspace/doc.txt", b"12345678901", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    // Node B pulls rev 1 so both nodes have doc.txt (11 bytes)
    let mgr_b = SandboxManager::new(ctx_b).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();

    // --- Subcase A: `fs write` of 26 bytes fails with EIO on `.encrypted_index.json` rename ---
    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let write_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_a)
        .env("RSANDBOX_KEY", &kek_b64)
        .env("LD_PRELOAD", &so_path)
        .args([
            "fs", "write", &id, "/workspace/doc.txt",
            "--content", "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        ])
        .output()
        .unwrap();
    assert!(!write_fail.status.success(), "fs write must fail on EIO");

    // Immediately inspect stat & read: BOTH must report consistent 11-byte original file!
    let (_, st_a, _) = mgr_a.fs_stat(&id, "/workspace/doc.txt").unwrap();
    let (_, rd_a, _) = mgr_a.fs_read(&id, "/workspace/doc.txt", 1024, None, None).unwrap();
    assert_eq!(st_a.size, Some(11), "stat must still report 11 bytes");
    assert_eq!(rd_a.content, "12345678901", "read must still return original 11-byte content");

    // Push & cold pull confirm no mismatch propagated to remote!
    mgr_a.sync_push(&id, false).unwrap();
    let mgr_c = SandboxManager::new(ctx_c).unwrap();
    mgr_c.sync_pull(&id, false).unwrap();
    let (_, rd_c, _) = mgr_c.fs_read(&id, "/workspace/doc.txt", 1024, None, None).unwrap();
    assert_eq!(rd_c.content, "12345678901");

    // --- Subcase B: `sync pull` on Node B fails with EIO on `.encrypted_index.json` rename ---
    // Node A deletes doc.txt, creates new.txt, pushes rev 2
    mgr_a.fs_rm(&id, "/workspace/doc.txt", false).unwrap();
    mgr_a.fs_write(&id, "/workspace/new.txt", b"NEW_REMOTE_V2", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    let pull_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_b)
        .env("RSANDBOX_STORE", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC", "manual")
        .env("RSANDBOX_KEY", &kek_b64)
        .env("LD_PRELOAD", &so_path)
        .args(["sync", "pull", &id])
        .output()
        .unwrap();
    assert!(!pull_fail.status.success(), "sync pull must fail on EIO");

    // Node B must still read pre-pull `doc.txt` cleanly (no CRYPTO_AUTH_FAILED) and not see `new.txt`!
    let (_, rd_b_old, _) = mgr_b.fs_read(&id, "/workspace/doc.txt", 1024, None, None).unwrap();
    assert_eq!(rd_b_old.content, "12345678901");
    let err_new = mgr_b.fs_read(&id, "/workspace/new.txt", 1024, None, None).unwrap_err();
    assert_eq!(err_new.code, ErrorCode::FileNotFound);

    // Normal `sync pull` retry (WITHOUT `--force`) MUST succeed (no SYNC_CONFLICT)!
    mgr_b.sync_pull(&id, false).unwrap();
    let (_, rd_b_new, _) = mgr_b.fs_read(&id, "/workspace/new.txt", 1024, None, None).unwrap();
    assert_eq!(rd_b_new.content, "NEW_REMOTE_V2");

    // --- Defense-in-depth: tampered on-disk ciphertext vs index MUST fail `sync push` closed! ---
    let layout_a = SandboxLayout::new(&ctx_a, &id);
    fs::write(layout_a.workspace_dir().join("new.txt"), b"corrupted-ciphertext").unwrap();
    let push_err = mgr_a.sync_push(&id, false).unwrap_err();
    assert_eq!(push_err.code, ErrorCode::CryptoAuthFailed);
}

/// R3 P1-5: When `snapshot restore` hits `EIO` while switching Overlay `upper/`, BOTH `workspace/`
/// and `upper/` MUST roll back atomically so the next `exec` never sees mixed generations.
#[cfg(target_os = "linux")]
#[test]
fn r3_p1_05_snapshot_restore_upper_eio_rolls_back_workspace_atomically() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let ctx = make_ctx(home.clone(), None, None);
    let rootfs = tmp.path().join("exec_rootfs");
    build_exec_rootfs(&rootfs);
    import_image(&ctx, "r3-p5-img", &rootfs, true, None).unwrap();

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let mut args = default_create_args(Some("snap-multilayer"), false);
    args.image = "r3-p5-img".to_string();
    args.writable_rootfs = true;
    args.sync_rootfs_upper = true;
    args.storage_driver = StorageDriverKind::Overlay;
    let (cfg, _) = mgr.create(&args).unwrap();
    let id = cfg.id.clone();

    // State 1 (snapshot "snap1"): oldws + oldroot
    let (_, out1, _) = mgr
        .exec(&sh_exec_args(&id, "echo oldws > /workspace/ws.txt && echo oldroot > /opt/root.txt"))
        .unwrap();
    assert_eq!(out1.exit_code, Some(0), "stderr={}", out1.stderr);
    mgr.snapshot_create(&id, "snap1").unwrap();

    // State 2 (current): newws + newroot
    let (_, out2, _) = mgr
        .exec(&sh_exec_args(&id, "echo newws > /workspace/ws.txt && echo newroot > /opt/root.txt"))
        .unwrap();
    assert_eq!(out2.exit_code, Some(0), "stderr={}", out2.stderr);

    // Compile LD_PRELOAD interposer injecting EIO on swapping onto `/upper`.
    let c_src = tmp.path().join("fail_upper_swap.c");
    let so_path = tmp.path().join("libfail_upper_swap.so");
    fs::write(
        &c_src,
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
static int is_upper_swap(const char *oldpath, const char *newpath) {
    if (!oldpath || !newpath) return 0;
    size_t nl = strlen(newpath);
    int new_is_upper = nl >= 6 && strcmp(newpath + nl - 6, "/upper") == 0;
    return new_is_upper && strstr(oldpath, ".rsbx_txn_stage_upper") != NULL;
}
long syscall(long number, ...) {
    static long (*real_syscall)(long, ...) = NULL;
    if (!real_syscall) real_syscall = dlsym(RTLD_NEXT, "syscall");
    va_list ap;
    va_start(ap, number);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    long a6 = va_arg(ap, long);
    va_end(ap);
    if (number == SYS_renameat2 && is_upper_swap((const char *)a2, (const char *)a4)) {
        errno = EIO;
        return -1;
    }
    return real_syscall(number, a1, a2, a3, a4, a5, a6);
}
int rename(const char *oldpath, const char *newpath) {
    static int (*real_fn)(const char *, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rename");
    if (is_upper_swap(oldpath, newpath)) { errno = EIO; return -1; }
    return real_fn(oldpath, newpath);
}
int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    static int (*real_fn)(int, const char *, int, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat");
    if (is_upper_swap(oldpath, newpath)) { errno = EIO; return -1; }
    return real_fn(olddirfd, oldpath, newdirfd, newpath);
}
int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    static int (*real_fn)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    if (is_upper_swap(oldpath, newpath)) { errno = EIO; return -1; }
    return real_fn(olddirfd, oldpath, newdirfd, newpath, flags);
}
"#,
    )
    .unwrap();
    let cc = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_src)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(cc.status.success(), "cc failed: {}", String::from_utf8_lossy(&cc.stderr));

    // Inject EIO during `snapshot restore`: MUST FAIL!
    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let restore_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home)
        .env("LD_PRELOAD", &so_path)
        .args(["snapshot", "restore", &id, "snap1"])
        .output()
        .unwrap();
    assert!(!restore_fail.status.success(), "snapshot restore must fail on upper EIO");

    // Next normal exec MUST see consistent pre-restore state (`newws` AND `newroot`, NEVER `oldws` + `newroot`)!
    let (_, after_fail, _) = mgr
        .exec(&sh_exec_args(&id, "cat /workspace/ws.txt && cat /opt/root.txt"))
        .unwrap();
    assert_eq!(after_fail.exit_code, Some(0), "stderr={}", after_fail.stderr);
    assert!(after_fail.stdout.contains("newws"), "workspace was NOT rolled back! stdout={}", after_fail.stdout);
    assert!(after_fail.stdout.contains("newroot"), "upper changed unexpectedly! stdout={}", after_fail.stdout);
    assert!(!after_fail.stdout.contains("oldws"), "mixed generation detected! stdout={}", after_fail.stdout);

    // Retry restore without fault injection -> BOTH layers restore cleanly to `oldws` + `oldroot`!
    mgr.snapshot_restore(&id, "snap1").unwrap();
    let (_, after_ok, _) = mgr
        .exec(&sh_exec_args(&id, "cat /workspace/ws.txt && cat /opt/root.txt"))
        .unwrap();
    assert_eq!(after_ok.exit_code, Some(0), "stderr={}", after_ok.stderr);
    assert!(after_ok.stdout.contains("oldws"));
    assert!(after_ok.stdout.contains("oldroot"));
}

/// R3 P1-6: After Node A destroys a sandbox remotely, Node B's normal `sync push` (without
/// `--force`) MUST fail with `SyncConflict` instead of resurrecting the destroyed sandbox.
#[test]
fn r3_p1_06_normal_sync_push_cannot_resurrect_destroyed_sandbox() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    let ctx_c = make_ctx(tmp.path().join("home_c"), Some(bucket.clone()), None);
    for c in [&ctx_a, &ctx_b, &ctx_c] {
        import_tiny_image(c, &tmp);
    }

    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let mgr_b = SandboxManager::new(ctx_b).unwrap();
    let mgr_c = SandboxManager::new(ctx_c).unwrap();

    let (cfg, _) = mgr_a.create(&default_create_args(Some("destroy-guard"), false)).unwrap();
    let id = cfg.id.clone();
    mgr_a.fs_write(&id, "/workspace/secret.txt", b"should-stay-deleted", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    // Node B pulls rev 1
    mgr_b.sync_pull(&id, false).unwrap();

    // Node A destroys sandbox remotely
    mgr_a.destroy(&id, false).unwrap();
    let store = LocalBucketStore::new(bucket, String::new()).unwrap();
    assert!(SyncEngine::list_remote_configs(&store).unwrap().is_empty());

    // Node B runs normal `sync_push` (force=false, no edits) -> MUST BE REJECTED!
    let err = mgr_b.sync_push(&id, false).unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::SyncConflict,
        "normal sync push must refuse to resurrect remotely destroyed sandbox, got {err:?}"
    );

    // Cold Node C cannot pull the destroyed sandbox!
    let pull_c = mgr_c.sync_pull(&id, false);
    assert!(pull_c.is_err(), "destroyed sandbox must not be pullable on cold node");
    assert!(SyncEngine::list_remote_configs(&store).unwrap().is_empty());
}

/// R3 P1-7: Under manual sync mode, a successfully created sandbox's name MUST remain reserved
/// beyond the 60s pending-alias TTL so another node cannot steal it before the first `sync push`.
#[test]
fn r3_p1_07_manual_sync_created_sandbox_alias_survives_past_pending_ttl() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();

    let ctx_a = make_ctx(tmp.path().join("home_a"), Some(bucket.clone()), None);
    let ctx_b = make_ctx(tmp.path().join("home_b"), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);
    import_tiny_image(&ctx_b, &tmp);

    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let mgr_b = SandboxManager::new(ctx_b).unwrap();

    // Node A creates sandbox "manual-s" in Manual sync mode (has NOT pushed yet!)
    let (cfg_a, rev) = mgr_a.create(&default_create_args(Some("manual-s"), false)).unwrap();
    assert!(rev.is_none());
    mgr_a.fs_write(&cfg_a.id, "/workspace/data.txt", b"owned-by-a", false, true, None).unwrap();

    // Backdate `claimed_at` by 120 seconds (simulating >62s passing before Node A's first push)
    // while keeping the persisted `state` field untouched (must be `"committed"`!).
    let alias_key = "sandboxes/_names/manual-s";
    let raw = store.get(alias_key).unwrap().expect("alias record must exist");
    let mut rec: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(rec["state"].as_str(), Some("committed"), "completed create must commit remote alias");
    rec["claimed_at"] = serde_json::to_value(chrono::Utc::now() - chrono::Duration::seconds(120)).unwrap();
    store.put(alias_key, &serde_json::to_vec(&rec).unwrap(), Some("application/json")).unwrap();

    // Node B attempting to create the same name MUST be rejected with SandboxAlreadyExists!
    let err_b = mgr_b
        .create(&default_create_args(Some("manual-s"), false))
        .unwrap_err();
    assert_eq!(err_b.code, ErrorCode::SandboxAlreadyExists);

    // Node A can now run its first `sync push` cleanly!
    mgr_a.sync_push(&cfg_a.id, false).unwrap();
    mgr_b.sync_pull("manual-s", false).unwrap();
    let (_, rb, _) = mgr_b.fs_read("manual-s", "/workspace/data.txt", 1024, None, None).unwrap();
    assert_eq!(rb.content, "owned-by-a");
}

/// R3 P1-8: When VFS upper export encounters BOTH `mknod` whiteout `EPERM` AND overlay opaque
/// xattr `EOPNOTSUPP`, `sync push` MUST fail closed instead of silently dropping the deletion.
#[cfg(target_os = "linux")]
#[test]
fn r3_p1_08_vfs_push_fails_closed_when_mknod_and_opaque_xattr_both_fail() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), None);
    let ctx_b = make_ctx(home_b, Some(bucket.clone()), None);

    let rootfs = tmp.path().join("vfs_del_rootfs");
    build_exec_rootfs(&rootfs);
    fs::write(rootfs.join("opt/obsolete"), b"SHOULD_BE_DELETED\n").unwrap();

    let store = rsandbox::storage::object_store::build_object_store(ctx_a.object_store_cfg.as_ref().unwrap()).unwrap();
    import_image(&ctx_a, "vfs-del-img", &rootfs, true, Some(store.as_ref())).unwrap();
    import_image(&ctx_b, "vfs-del-img", &rootfs, true, Some(store.as_ref())).unwrap();

    let mgr_a = SandboxManager::new(ctx_a).unwrap();
    let mut args = default_create_args(Some("vfs-del-box"), false);
    args.image = "vfs-del-img".to_string();
    args.writable_rootfs = true;
    args.sync_rootfs_upper = true;
    args.storage_driver = StorageDriverKind::Vfs;
    let (cfg, _) = mgr_a.create(&args).unwrap();
    let id = cfg.id.clone();

    let (_, out, _) = mgr_a
        .exec(&sh_exec_args(
            &id,
            "rm -f /opt/obsolete && echo FRESH_VAL > /opt/fresh && test ! -e /opt/obsolete",
        ))
        .unwrap();
    assert_eq!(out.exit_code, Some(0), "stderr={}", out.stderr);

    // Compile LD_PRELOAD interposer making mknod/mknodat return EPERM AND overlay opaque xattr return EOPNOTSUPP.
    let c_src = tmp.path().join("fail_vfs_wh.c");
    let so_path = tmp.path().join("libfail_vfs_wh.so");
    fs::write(
        &c_src,
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
int mknod(const char *pathname, mode_t mode, dev_t dev) {
    static int (*real_fn)(const char *, mode_t, dev_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "mknod");
    if (S_ISCHR(mode) && dev == 0) { errno = EPERM; return -1; }
    return real_fn(pathname, mode, dev);
}
int mknodat(int dirfd, const char *pathname, mode_t mode, dev_t dev) {
    static int (*real_fn)(int, const char *, mode_t, dev_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "mknodat");
    if (S_ISCHR(mode) && dev == 0) { errno = EPERM; return -1; }
    return real_fn(dirfd, pathname, mode, dev);
}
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
    let cc = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_src)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(cc.status.success(), "cc failed: {}", String::from_utf8_lossy(&cc.stderr));

    // Push under simulated EPERM + EOPNOTSUPP MUST FAIL CLOSED!
    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let push_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_a)
        .env("RSANDBOX_STORE", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["sync", "push", &id])
        .output()
        .unwrap();
    assert!(
        !push_fail.status.success(),
        "VFS sync push MUST fail closed when whiteout mknod + opaque xattr both fail; stdout={} stderr={}",
        String::from_utf8_lossy(&push_fail.stdout),
        String::from_utf8_lossy(&push_fail.stderr),
    );

    // Clean push without fault injection succeeds and cold Node B keeps `/opt/obsolete` deleted!
    mgr_a.sync_push(&id, false).unwrap();
    let mgr_b = SandboxManager::new(ctx_b).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();
    let (_, verify_b, _) = mgr_b
        .exec(&sh_exec_args(&id, "test ! -e /opt/obsolete && cat /opt/fresh"))
        .unwrap();
    assert_eq!(verify_b.exit_code, Some(0), "stderr={}", verify_b.stderr);
    assert!(verify_b.stdout.contains("FRESH_VAL"));
}
