use rsandbox::cli::{CreateArgs, ExecArgs};
use rsandbox::config::{
    AppContext, ObjectStoreBackendConfig, ResourceLimits, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::{Dek, Kek};
use rsandbox::error::ErrorCode;
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::SandboxLayout;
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
    for tool in ["/bin/sh", "/bin/cat", "/bin/echo", "/bin/mkdir", "/bin/rm", "/bin/ls", "/usr/bin/printf"] {
        let p = Path::new(tool);
        if p.exists() {
            copy_linux_elf_with_libs(p, dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn compile_ld_preload(dir: &Path, name: &str, c_code: &str) -> PathBuf {
    let c_src = dir.join(format!("{name}.c"));
    let so_path = dir.join(format!("{name}.so"));
    fs::write(&c_src, c_code).unwrap();
    let cc = Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-o"])
        .arg(&so_path)
        .arg(&c_src)
        .arg("-ldl")
        .output()
        .unwrap();
    assert!(cc.status.success(), "cc {name} failed: {}", String::from_utf8_lossy(&cc.stderr));
    so_path
}

/// Round 4 P1-1: Encrypted rollback encountering EIO MUST NOT delete `.delta_bak` or `.pending`.
/// Once I/O recovers, the next open/read MUST restore the original committed ciphertext cleanly.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_01_encrypted_rollback_eio_preserves_backup_and_recovers() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let raw_key = b"r4-p1-01-enc-rollback-eio-key!!0";
    let kek = Kek::from_raw_material(raw_key).unwrap();
    let kek_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw_key);
    let ctx = make_ctx(home.clone(), None, Some(kek));
    import_tiny_image(&ctx, &tmp);

    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(Some("enc-rb"), true)).unwrap();
    let id = cfg.id.clone();

    // Commit v1 locally (never pushed to any remote store — this is the only copy!)
    mgr.fs_write(&id, "/workspace/secret.txt", b"committed-v1", false, true, None).unwrap();
    let layout = SandboxLayout::new(&ctx, &id);
    let dek = Dek::unwrap(cfg.encryption.as_ref().unwrap(), ctx.master_kek.as_ref().unwrap(), &id).unwrap();

    // Capture committed v1 ciphertext bytes and build uncommitted v2 ciphertext + pending index,
    // simulating a crash right after new ciphertext landed and BEFORE `.encrypted_index.json` commit.
    let ws = layout.workspace_dir();
    let v1_ct_bytes = fs::read(ws.join("secret.txt")).unwrap();
    let v1_idx_bytes = fs::read(layout.encrypted_index_path()).unwrap();

    // Write v2 cleanly to obtain genuine v2 ciphertext & pending index, then rewind index to v1
    // and place v1 ciphertext in `workspace.delta_bak/` + v2 index in `.encrypted_index.json.pending`.
    mgr.fs_write(&id, "/workspace/secret.txt", b"uncommitted-v2-longer-payload", false, true, None).unwrap();
    let v2_idx_bytes = fs::read(layout.encrypted_index_path()).unwrap();

    let delta_bak = PathBuf::from(format!("{}.delta_bak", ws.display()));
    let pending_idx = PathBuf::from(format!("{}.pending", layout.encrypted_index_path().display()));
    fs::create_dir_all(&delta_bak).unwrap();
    fs::write(delta_bak.join("secret.txt"), &v1_ct_bytes).unwrap();
    fs::write(layout.encrypted_index_path(), &v1_idx_bytes).unwrap();
    fs::write(&pending_idx, &v2_idx_bytes).unwrap();

    let additions = layout.root.join("workspace.delta_added.json");
    let uncommitted = ws.join("added.txt");
    fs::write(&uncommitted, &v1_ct_bytes).unwrap();
    for bad in [r#"["added.txt""#, r#"["added.txt", ""]"#] {
        fs::write(&additions, bad).unwrap();
        assert!(mgr.fs_read(&id, "secret.txt", 1024, None, None).is_err());
        assert_eq!(fs::read_to_string(&additions).unwrap(), bad);
        assert!(uncommitted.exists() && pending_idx.exists() && delta_bak.join("secret.txt").exists());
    }
    fs::write(&additions, r#"["added.txt"]"#).unwrap();
    let unavailable = tmp.path().join("unavailable");
    fs::rename(&ws, &unavailable).unwrap();
    assert!(mgr.fs_read(&id, "secret.txt", 1024, None, None).is_err());
    assert!(!ws.exists() && pending_idx.exists() && delta_bak.join("secret.txt").exists());
    fs::rename(unavailable, &ws).unwrap();

    // Inject EIO on `rename`/`renameat`/`renameat2` into `workspace/secret.txt` during first recovery.
    let so_path = compile_ld_preload(
        tmp.path(),
        "fail_delta_rb_eio",
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
static int match(const char *p) { return p && strstr(p, "/workspace/secret.txt") != NULL; }
int rename(const char *o, const char *n) {
    static int (*real_fn)(const char *, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rename");
    if (match(n)) { errno = EIO; return -1; }
    return real_fn(o, n);
}
int renameat(int od, const char *o, int nd, const char *n) {
    static int (*real_fn)(int, const char *, int, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat");
    if (match(n)) { errno = EIO; return -1; }
    return real_fn(od, o, nd, n);
}
int renameat2(int od, const char *o, int nd, const char *n, unsigned int f) {
    static int (*real_fn)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    if (match(n)) { errno = EIO; return -1; }
    return real_fn(od, o, nd, n, f);
}
"#,
    );

    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let first_read = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home)
        .env("RSANDBOX_MASTER_KEY", &kek_b64)
        .env("LD_PRELOAD", &so_path)
        .args(["fs", "read", &id, "/workspace/secret.txt"])
        .output()
        .unwrap();
    let stderr_1 = String::from_utf8_lossy(&first_read.stderr);
    assert!(
        !first_read.status.success() && (stderr_1.contains("Input/output error") || stderr_1.contains("IO_ERROR")),
        "first recovery under EIO must fail with EIO, got status={:?} stderr={stderr_1}",
        first_read.status
    );

    // CRITICAL: Backup and pending marker MUST STILL EXIST after failed rollback!
    assert!(
        delta_bak.join("secret.txt").is_file(),
        "failed rollback MUST NOT delete workspace.delta_bak/secret.txt!"
    );
    assert!(
        pending_idx.is_file(),
        "failed rollback MUST NOT delete .encrypted_index.json.pending!"
    );

    // I/O recovers -> subsequent read recovers v1 cleanly and matches stat size (12 bytes)!
    let (_, stat, _) = mgr.fs_stat(&id, "/workspace/secret.txt").unwrap();
    let (_, read_out, _) = mgr.fs_read(&id, "/workspace/secret.txt", 1024, None, None).unwrap();
    assert_eq!(stat.size, Some(12));
    assert_eq!(read_out.content, "committed-v1");
    assert!(!uncommitted.exists() && !additions.exists());
    assert!(!delta_bak.exists(), "backup should be cleaned up once recovery succeeds");
    assert!(!pending_idx.exists(), "pending marker should be cleaned up once recovery succeeds");
    let _ = dek;
}

/// Round 4 P1-2: Crashing immediately after `.rsbx_txn_commit_done` during a VFS snapshot restore
/// MUST NOT leave stale `vfs_rootfs/` on disk (which would mix snapshot `/workspace` with pre-restore `/opt`).
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_02_vfs_snapshot_restore_commit_marker_crash_does_not_leak_stale_vfs() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), None);
    let ctx_b = make_ctx(home_b.clone(), Some(bucket.clone()), None);
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();

    let rootfs = tmp.path().join("exec_rootfs");
    build_exec_rootfs(&rootfs);
    import_image(&ctx_a, "exec-img", &rootfs, true, Some(&store)).unwrap();

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let mut create = default_create_args(Some("vfs-snap-crash"), false);
    create.image = "exec-img".to_string();
    create.writable_rootfs = true;
    create.sync_rootfs_upper = true;
    create.storage_driver = StorageDriverKind::Vfs;
    let (cfg, _) = mgr_a.create(&create).unwrap();
    let id = cfg.id.clone();

    let exec_cmd = |mgr: &SandboxManager, cmd: &str| {
        mgr.exec(&ExecArgs {
            keychain_keys_json: None,
            sandbox: id.clone(),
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
            command: vec!["/bin/sh".to_string(), "-c".to_string(), cmd.to_string()],
        })
        .unwrap()
        .1
    };

    // v1 state in BOTH /workspace and /opt, then take snapshot `v1`
    let r1 = exec_cmd(&mgr_a, "printf v1 > /workspace/ws.txt && printf v1 > /opt/marker");
    assert_eq!(r1.exit_code, Some(0), "v1 exec stderr: {}", r1.stderr);
    mgr_a.snapshot_create(&id, "v1").unwrap();

    // Mutate BOTH /workspace and /opt to v2
    let r2 = exec_cmd(&mgr_a, "printf v2 > /workspace/ws.txt && printf v2 > /opt/marker");
    assert_eq!(r2.exit_code, Some(0), "v2 exec stderr: {}", r2.stderr);

    // Crash immediately AFTER `.rsbx_txn_commit_done` is published!
    let so_path = compile_ld_preload(
        tmp.path(),
        "crash_after_commit_done",
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>
static int ends_with(const char *s, const char *suf) {
    if (!s || !suf) return 0;
    size_t sl = strlen(s), fl = strlen(suf);
    return sl >= fl && strcmp(s + sl - fl, suf) == 0;
}
int rename(const char *o, const char *n) {
    static int (*real_fn)(const char *, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rename");
    int rc = real_fn(o, n);
    if (rc == 0 && ends_with(n, "/.rsbx_txn_commit_done")) { _exit(99); }
    return rc;
}
int renameat(int od, const char *o, int nd, const char *n) {
    static int (*real_fn)(int, const char *, int, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat");
    int rc = real_fn(od, o, nd, n);
    if (rc == 0 && ends_with(n, "/.rsbx_txn_commit_done")) { _exit(99); }
    return rc;
}
int renameat2(int od, const char *o, int nd, const char *n, unsigned int f) {
    static int (*real_fn)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    int rc = real_fn(od, o, nd, n, f);
    if (rc == 0 && ends_with(n, "/.rsbx_txn_commit_done")) { _exit(99); }
    return rc;
}
"#,
    );

    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let crashed = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_a)
        .env("RSANDBOX_STORE_URL", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC_MODE", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["snapshot", "restore", &id, "v1"])
        .output()
        .unwrap();
    assert_eq!(
        crashed.status.code(),
        Some(99),
        "expected injected crash right after .rsbx_txn_commit_done; stderr={}",
        String::from_utf8_lossy(&crashed.stderr)
    );

    // Reboot and verify BOTH `/workspace/ws.txt` and `/opt/marker` are coherently `v1`!
    let check_a = exec_cmd(&mgr_a, "printf '%s|%s' \"$(cat /workspace/ws.txt)\" \"$(cat /opt/marker)\"");
    assert_eq!(check_a.exit_code, Some(0), "stderr: {}", check_a.stderr);
    assert_eq!(
        check_a.stdout, "v1|v1",
        "VFS snapshot restore crash mixed generations (got {:?})",
        check_a.stdout
    );

    // Push from Node A and cold pull on Node B -> BOTH must still be `v1|v1`!
    mgr_a.sync_push(&id, false).unwrap();
    let mgr_b = SandboxManager::new(ctx_b).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();
    let check_b = exec_cmd(&mgr_b, "printf '%s|%s' \"$(cat /workspace/ws.txt)\" \"$(cat /opt/marker)\"");
    assert_eq!(check_b.exit_code, Some(0), "stderr: {}", check_b.stderr);
    assert_eq!(check_b.stdout, "v1|v1", "cold node received mixed generation: {:?}", check_b.stdout);
}

/// Round 4 P1-3: When `mknod(S_IFCHR, 0)` returns `EPERM`, BOTH remote `sync pull` AND local
/// `snapshot create` MUST fail closed instead of silently dropping Overlay whiteouts and resurrecting
/// deleted base-image files.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_03_overlay_whiteout_eperm_fails_closed_on_pull_and_local_snapshot() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), None);
    let ctx_b = make_ctx(home_b.clone(), Some(bucket.clone()), None);
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();

    let rootfs = tmp.path().join("ovl_rootfs");
    build_exec_rootfs(&rootfs);
    fs::write(rootfs.join("opt/obsolete"), b"BASE_OLD_FILE").unwrap();
    import_image(&ctx_a, "ovl-img", &rootfs, true, Some(&store)).unwrap();

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let mut create = default_create_args(Some("ovl-wh"), false);
    create.image = "ovl-img".to_string();
    create.writable_rootfs = true;
    create.sync_rootfs_upper = true;
    create.storage_driver = StorageDriverKind::Overlay;
    let (cfg, _) = mgr_a.create(&create).unwrap();
    let id = cfg.id.clone();

    // Place a genuine OverlayFS char(0,0) whiteout for `/opt/obsolete` in upper/ and push rev 1.
    let layout_a = SandboxLayout::new(&ctx_a, &id);
    let opt_upper = layout_a.upper_dir().join("opt");
    fs::create_dir_all(&opt_upper).unwrap();
    let wh_path = opt_upper.join("obsolete");
    let rc = unsafe {
        let c_p = std::ffi::CString::new(wh_path.to_str().unwrap()).unwrap();
        libc::mknod(c_p.as_ptr(), libc::S_IFCHR | 0o600, 0)
    };
    assert_eq!(rc, 0, "test host must allow mknod(0,0) in /tmp: {}", std::io::Error::last_os_error());
    mgr_a.sync_push(&id, false).unwrap();

    let so_path = compile_ld_preload(
        tmp.path(),
        "fail_mknod_whiteout_eperm",
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <sys/stat.h>
#include <sys/types.h>
static int is_wh(mode_t m, dev_t d) { return S_ISCHR(m) && d == 0; }
int mknod(const char *p, mode_t m, dev_t d) {
    static int (*real_fn)(const char *, mode_t, dev_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "mknod");
    if (is_wh(m, d)) { errno = EPERM; return -1; }
    return real_fn(p, m, d);
}
int mknodat(int fd, const char *p, mode_t m, dev_t d) {
    static int (*real_fn)(int, const char *, mode_t, dev_t) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "mknodat");
    if (is_wh(m, d)) { errno = EPERM; return -1; }
    return real_fn(fd, p, m, d);
}
int __xmknod(int ver, const char *p, mode_t m, dev_t *d) {
    static int (*real_fn)(int, const char *, mode_t, dev_t *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "__xmknod");
    if (d && is_wh(m, *d)) { errno = EPERM; return -1; }
    return real_fn(ver, p, m, d);
}
int __xmknodat(int ver, int fd, const char *p, mode_t m, dev_t *d) {
    static int (*real_fn)(int, int, const char *, mode_t, dev_t *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "__xmknodat");
    if (d && is_wh(m, *d)) { errno = EPERM; return -1; }
    return real_fn(ver, fd, p, m, d);
}
"#,
    );

    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");

    // 1) Cold `sync pull` under `mknod -> EPERM` MUST FAIL CLOSED!
    let pull_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_b)
        .env("RSANDBOX_STORE_URL", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC_MODE", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["sync", "pull", &id])
        .output()
        .unwrap();
    let pull_err = String::from_utf8_lossy(&pull_fail.stderr);
    assert!(
        !pull_fail.status.success() && pull_err.contains("whiteout"),
        "cold pull MUST fail closed when whiteout mknod returns EPERM; stdout={} stderr={pull_err}",
        String::from_utf8_lossy(&pull_fail.stdout),
    );

    // 2) Local `snapshot create` under `mknod -> EPERM` MUST ALSO FAIL CLOSED!
    let snap_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_a)
        .env("RSANDBOX_SYNC_MODE", "off")
        .env("LD_PRELOAD", &so_path)
        .args(["snapshot", "create", &id, "bad_snap"])
        .output()
        .unwrap();
    let snap_err = String::from_utf8_lossy(&snap_fail.stderr);
    assert!(
        !snap_fail.status.success() && snap_err.contains("whiteout"),
        "local snapshot create MUST fail closed when whiteout mknod returns EPERM; stdout={} stderr={snap_err}",
        String::from_utf8_lossy(&snap_fail.stdout),
    );

    // 3) Control without EPERM: cold pull succeeds and preserves char(0,0) whiteout!
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();
    let pulled_wh = SandboxLayout::new(&ctx_b, &id).upper_dir().join("opt/obsolete");
    let meta = fs::symlink_metadata(&pulled_wh).unwrap();
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    assert!(meta.file_type().is_char_device() && meta.rdev() == 0);
}

/// Round 4 P1-4: A remotely deleted snapshot MUST NEVER restore over the current workspace even
/// when evicting the stale local snapshot cache fails with `EIO`.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_04_remotely_deleted_snapshot_with_cache_evict_eio_refuses_restore() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let home_a = tmp.path().join("home_a");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("snap-evict"), false)).unwrap();
    let id = cfg.id.clone();

    mgr_a.fs_write(&id, "/workspace/data.txt", b"OLD_SNAPSHOT_V1", false, true, None).unwrap();
    mgr_a.snapshot_create(&id, "v1").unwrap();
    mgr_a.fs_write(&id, "/workspace/data.txt", b"CURRENT_LIVE_V2", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    // Delete `v1` remotely (as another node would), leaving Node A's local `snapshots/v1/` intact.
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    assert!(SyncEngine::delete_remote_snapshot(&id, "v1", &store).unwrap());
    assert!(SandboxLayout::new(&ctx_a, &id).snapshots_dir().join("v1/meta.json").is_file());

    // Inject EIO on deleting/unlinking anything inside `snapshots/v1`!
    let so_path = compile_ld_preload(
        tmp.path(),
        "fail_snap_cache_evict_eio",
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
static int match(const char *p) { return p && strstr(p, "/snapshots/v1") != NULL; }
int unlink(const char *p) {
    static int (*real_fn)(const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "unlink");
    if (match(p)) { errno = EIO; return -1; }
    return real_fn(p);
}
int unlinkat(int dfd, const char *p, int flags) {
    static int (*real_fn)(int, const char *, int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "unlinkat");
    if (match(p)) { errno = EIO; return -1; }
    return real_fn(dfd, p, flags);
}
int rmdir(const char *p) {
    static int (*real_fn)(const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rmdir");
    if (match(p)) { errno = EIO; return -1; }
    return real_fn(p);
}
"#,
    );

    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let out = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_a)
        .env("RSANDBOX_STORE_URL", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC_MODE", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["snapshot", "restore", &id, "v1"])
        .output()
        .unwrap();
    let out_err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && out_err.contains("not found"),
        "restoring a remotely deleted snapshot MUST fail with not found even when cache eviction hits EIO; stdout={} stderr={out_err}",
        String::from_utf8_lossy(&out.stdout)
    );

    // Current workspace MUST remain untouched at `CURRENT_LIVE_V2`!
    let (_, read_out, _) = mgr_a.fs_read(&id, "/workspace/data.txt", 1024, None, None).unwrap();
    assert_eq!(read_out.content, "CURRENT_LIVE_V2");
}

/// Round 4 P1-7: When remote only changes a file's permissions (same SHA-256) and `sync pull` fails
/// at commit time with `EIO`, rollback MUST preserve the original live file's mode (`0755`) and
/// allow a normal `sync pull` retry without `SYNC_CONFLICT`.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_07_failed_pull_does_not_mutate_existing_file_permissions() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), None);
    let ctx_b = make_ctx(home_b.clone(), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("mode-pull"), false)).unwrap();
    let id = cfg.id.clone();

    let script_a = SandboxLayout::new(&ctx_a, &id).workspace_dir().join("run.sh");
    fs::write(&script_a, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&script_a, fs::Permissions::from_mode(0o755)).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    // Node B pulls rev 1 (`run.sh` = 0755)
    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();
    let script_b = SandboxLayout::new(&ctx_b, &id).workspace_dir().join("run.sh");
    assert_eq!(fs::symlink_metadata(&script_b).unwrap().permissions().mode() & 0o777, 0o755);

    // Node A changes ONLY the permission mode to 0644 (identical content/SHA-256) and pushes rev 2
    fs::set_permissions(&script_a, fs::Permissions::from_mode(0o644)).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    // Inject EIO on committing `config.json` during Node B's pull
    let so_path = compile_ld_preload(
        tmp.path(),
        "fail_config_commit_eio",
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
int rename(const char *o, const char *n) {
    static int (*real_fn)(const char *, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rename");
    if (ends_with(n, "/config.json")) { errno = EIO; return -1; }
    return real_fn(o, n);
}
int renameat(int od, const char *o, int nd, const char *n) {
    static int (*real_fn)(int, const char *, int, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat");
    if (ends_with(n, "/config.json")) { errno = EIO; return -1; }
    return real_fn(od, o, nd, n);
}
int renameat2(int od, const char *o, int nd, const char *n, unsigned int f) {
    static int (*real_fn)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    if (ends_with(n, "/config.json")) { errno = EIO; return -1; }
    return real_fn(od, o, nd, n, f);
}
"#,
    );

    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let pull_fail = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_b)
        .env("RSANDBOX_STORE_URL", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC_MODE", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["sync", "pull", &id])
        .output()
        .unwrap();
    let pull_err = String::from_utf8_lossy(&pull_fail.stderr);
    assert!(
        !pull_fail.status.success() && (pull_err.contains("Input/output error") || pull_err.contains("IO_ERROR")),
        "pull must fail on injected config.json EIO, stderr={pull_err}"
    );

    // Rolled-back live `run.sh` on Node B MUST STILL be 0755 (NOT 0644)!
    assert_eq!(
        fs::symlink_metadata(&script_b).unwrap().permissions().mode() & 0o777,
        0o755,
        "failed pull MUST NOT mutate live file permissions through hardlink!"
    );

    // Normal pull retry (without --force) MUST succeed without SYNC_CONFLICT and apply 0644!
    mgr_b.sync_pull(&id, false).unwrap();
    assert_eq!(fs::symlink_metadata(&script_b).unwrap().permissions().mode() & 0o777, 0o644);
}

/// Round 4 P1-8: Crashing immediately after `.rsbx_txn_commit_done` during `sync pull` MUST commit
/// `.sync_state.json` atomically with workspace data so subsequent normal `pull` and `push` never
/// fail with `SYNC_CONFLICT`. Also verifies self-heal when an older crash left rev 1 metadata with rev 2 data.
#[cfg(target_os = "linux")]
#[test]
fn r4_p1_08_pull_crash_after_commit_marker_allows_normal_push_and_pull() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let ctx_a = make_ctx(home_a.clone(), Some(bucket.clone()), None);
    let ctx_b = make_ctx(home_b.clone(), Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("pull-crash"), false)).unwrap();
    let id = cfg.id.clone();

    mgr_a.fs_write(&id, "/workspace/data.txt", b"rev1", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    let mgr_b = SandboxManager::new(ctx_b.clone()).unwrap();
    mgr_b.sync_pull(&id, false).unwrap();
    let layout_b = SandboxLayout::new(&ctx_b, &id);
    let rev1_state_bytes = fs::read(layout_b.sync_state_path()).unwrap();

    mgr_a.fs_write(&id, "/workspace/data.txt", b"rev2", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    let so_path = compile_ld_preload(
        tmp.path(),
        "crash_after_pull_commit_done",
        r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <string.h>
#include <unistd.h>
static int ends_with(const char *s, const char *suf) {
    if (!s || !suf) return 0;
    size_t sl = strlen(s), fl = strlen(suf);
    return sl >= fl && strcmp(s + sl - fl, suf) == 0;
}
int rename(const char *o, const char *n) {
    static int (*real_fn)(const char *, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "rename");
    int rc = real_fn(o, n);
    if (rc == 0 && ends_with(n, "/.rsbx_txn_commit_done")) { _exit(99); }
    return rc;
}
int renameat(int od, const char *o, int nd, const char *n) {
    static int (*real_fn)(int, const char *, int, const char *) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat");
    int rc = real_fn(od, o, nd, n);
    if (rc == 0 && ends_with(n, "/.rsbx_txn_commit_done")) { _exit(99); }
    return rc;
}
int renameat2(int od, const char *o, int nd, const char *n, unsigned int f) {
    static int (*real_fn)(int, const char *, int, const char *, unsigned int) = NULL;
    if (!real_fn) real_fn = dlsym(RTLD_NEXT, "renameat2");
    int rc = real_fn(od, o, nd, n, f);
    if (rc == 0 && ends_with(n, "/.rsbx_txn_commit_done")) { _exit(99); }
    return rc;
}
"#,
    );

    let rsbx_bin = env!("CARGO_BIN_EXE_rsandbox");
    let crashed = Command::new(rsbx_bin)
        .env("RSANDBOX_HOME", &home_b)
        .env("RSANDBOX_STORE_URL", format!("file://{}", bucket.display()))
        .env("RSANDBOX_SYNC_MODE", "manual")
        .env("LD_PRELOAD", &so_path)
        .args(["sync", "pull", &id])
        .output()
        .unwrap();
    assert_eq!(crashed.status.code(), Some(99));

    // After recovery: data is `rev2` AND `.sync_state.json` is ALREADY revision 2!
    let (_, rd, _) = mgr_b.fs_read(&id, "/workspace/data.txt", 1024, None, None).unwrap();
    assert_eq!(rd.content, "rev2");
    assert_eq!(SyncEngine::load_local_sync_revision(&layout_b), Some(2));
    mgr_b.sync_pull(&id, false).unwrap();
    mgr_b.sync_push(&id, false).unwrap();

    // Defense-in-depth self-heal: even if a pre-fix crash left `.sync_state.json` at rev 1 while
    // disk already matches rev 2, BOTH normal `push` and normal `pull` recover cleanly!
    fs::write(layout_b.sync_state_path(), &rev1_state_bytes).unwrap();
    let _ = fs::remove_file(layout_b.sync_meta_path());
    mgr_b.sync_pull(&id, false).unwrap();
    assert_eq!(SyncEngine::load_local_sync_revision(&layout_b), Some(2));

    fs::write(layout_b.sync_state_path(), &rev1_state_bytes).unwrap();
    let _ = fs::remove_file(layout_b.sync_meta_path());
    mgr_b.sync_push(&id, false).unwrap();
    assert_eq!(SyncEngine::load_local_sync_revision(&layout_b), Some(2));
}

/// Round 4 P1-9: After remote sandbox deletion, explicit rebuild with `sync push --force` MUST
/// republish all browsable public workspace objects (`sandboxes/{id}/workspace/...`) instead of
/// skipping them against stale local sync state.
#[test]
fn r4_p1_09_force_push_rebuild_restores_browsable_public_workspace_paths() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let home_a = tmp.path().join("home_a");
    let home_c = tmp.path().join("home_c");
    let ctx_a = make_ctx(home_a, Some(bucket.clone()), None);
    let ctx_c = make_ctx(home_c, Some(bucket.clone()), None);
    import_tiny_image(&ctx_a, &tmp);

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let (cfg, _) = mgr_a.create(&default_create_args(Some("rebuild-pub"), false)).unwrap();
    let id = cfg.id.clone();

    mgr_a.fs_write(&id, "/workspace/hello.txt", b"hello-world", false, true, None).unwrap();
    mgr_a.fs_write(&id, "/workspace/sub/nested.txt", b"nested-data", false, true, None).unwrap();
    mgr_a.sync_push(&id, false).unwrap();

    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    let pub_hello = format!("sandboxes/{id}/workspace/hello.txt");
    let pub_nested = format!("sandboxes/{id}/workspace/sub/nested.txt");
    assert_eq!(store.get(&pub_hello).unwrap().as_deref(), Some(b"hello-world".as_slice()));
    assert_eq!(store.get(&pub_nested).unwrap().as_deref(), Some(b"nested-data".as_slice()));

    // Destroy remotely (without touching Node A's local cache)
    SyncEngine::delete_remote_sandbox(&id, Some("rebuild-pub"), &store).unwrap();
    assert!(store.get(&pub_hello).unwrap().is_none());
    assert!(store.get(&pub_nested).unwrap().is_none());

    // Normal push without --force is still rejected
    let err = mgr_a.sync_push(&id, false).unwrap_err();
    assert_eq!(err.code, ErrorCode::SyncConflict);

    // Explicit `push --force` rebuilds remote AND republishes every browsable public path!
    mgr_a.sync_push(&id, true).unwrap();
    assert_eq!(
        store.get(&pub_hello).unwrap().as_deref(),
        Some(b"hello-world".as_slice()),
        "browsable public file hello.txt missing after push --force rebuild"
    );
    assert_eq!(
        store.get(&pub_nested).unwrap().as_deref(),
        Some(b"nested-data".as_slice()),
        "browsable public file sub/nested.txt missing after push --force rebuild"
    );

    let status = SyncEngine::status(&SandboxLayout::new(&ctx_a, &id), &store, None).unwrap();
    assert!(status.in_sync, "status must report in_sync=true after rebuild");

    // Cold node C pulls cleanly and reads both files
    let mgr_c = SandboxManager::new(ctx_c).unwrap();
    mgr_c.sync_pull(&id, false).unwrap();
    assert_eq!(mgr_c.fs_read(&id, "/workspace/hello.txt", 1024, None, None).unwrap().1.content, "hello-world");
    assert_eq!(mgr_c.fs_read(&id, "/workspace/sub/nested.txt", 1024, None, None).unwrap().1.content, "nested-data");
}
