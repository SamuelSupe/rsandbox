use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rsandbox")
}

fn create_minimal_rootfs(dir: &Path) {
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("workspace")).unwrap();
    fs::create_dir_all(dir.join("data")).unwrap();
    fs::write(dir.join("bin/sh"), "#!/bin/sh\n").unwrap();
}

#[test]
fn test_storage_backed_lease_epoch_fencing_blocks_stale_push() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let bucket = tmp.path().join("bucket");
    let rootfs_src = tmp.path().join("rootfs");
    create_minimal_rootfs(&rootfs_src);

    let store_url = format!("file://{}", bucket.display());

    // 1) Import minimal image & create sandbox in manual sync mode
    let imp = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--json",
            "image",
            "import",
            "tiny",
            "--from",
            rootfs_src.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp.status.success(), "{}", String::from_utf8_lossy(&imp.stderr));

    let create = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "create",
            "--image",
            "tiny",
            "--name",
            "fenced-sbx",
        ])
        .output()
        .unwrap();
    assert!(create.status.success(), "{}", String::from_utf8_lossy(&create.stdout));
    let create_v: Value = serde_json::from_slice(&create.stdout).unwrap();
    let sbx_id = create_v["sandbox_id"].as_str().unwrap().to_string();

    // Write file locally
    let wr = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "fs",
            "write",
            &sbx_id,
            "/workspace/hello.txt",
            "--content",
            "epoch-1-data",
        ])
        .output()
        .unwrap();
    assert!(wr.status.success());

    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();

    // ST-05 / FM-03: Pushing with `--lease-epoch 1` BEFORE any remote fence exists MUST fail
    // closed with exit code 11 (LEASE_FENCED) to prevent pre-first-push deletion resurrection!
    let unfenced_push = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "sync",
            "push",
            &sbx_id,
            "--lease-epoch",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(
        unfenced_push.status.code(),
        Some(11),
        "unfenced lease-epoch push must be rejected: {}",
        String::from_utf8_lossy(&unfenced_push.stdout)
    );
    let unfenced_v: Value = serde_json::from_slice(&unfenced_push.stdout).unwrap();
    assert_eq!(unfenced_v["error"]["code"], "LEASE_FENCED");

    // Controller establishes authoritative epoch 1 lease fence for worker-a
    SyncEngine::write_fence(&sbx_id, "worker-a", 1, &store).unwrap();

    // Push at epoch 1 -> succeeds
    let push1 = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "sync",
            "push",
            &sbx_id,
            "--lease-epoch",
            "1",
        ])
        .output()
        .unwrap();
    assert!(push1.status.success(), "{}", String::from_utf8_lossy(&push1.stdout));

    // Simulate Controller fencing the sandbox to epoch 2 owned by worker-b
    SyncEngine::write_fence(&sbx_id, "worker-b", 2, &store).unwrap();

    // Modify locally again
    let wr2 = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "fs",
            "write",
            &sbx_id,
            "/workspace/hello.txt",
            "--content",
            "stale-worker-a-overwrite",
        ])
        .output()
        .unwrap();
    assert!(wr2.status.success());

    // Attempt stale push with --lease-epoch 1 -> MUST fail with exit code 11 (LEASE_FENCED)!
    let stale_push = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "sync",
            "push",
            &sbx_id,
            "--lease-epoch",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(stale_push.status.code(), Some(11));
    let stale_v: Value = serde_json::from_slice(&stale_push.stdout).unwrap();
    assert_eq!(stale_v["ok"], false);
    assert_eq!(stale_v["error"]["code"], "LEASE_FENCED");

    // Push with authoritative --lease-epoch 2 -> succeeds!
    let ok_push = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--store-url",
            &store_url,
            "--sync-mode",
            "manual",
            "--json",
            "sync",
            "push",
            &sbx_id,
            "--lease-epoch",
            "2",
        ])
        .output()
        .unwrap();
    assert!(ok_push.status.success(), "{}", String::from_utf8_lossy(&ok_push.stdout));
}

#[cfg(target_os = "linux")]
#[test]
fn test_linux_data_mounts_ro_noexec_encrypted_volume_and_key_fd() {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::process::CommandExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let rootfs = build_offline_linux_rootfs(tmp.path());

    // Import offline Linux rootfs
    let imp = Command::new(bin())
        .args([
            "--home",
            home.to_str().unwrap(),
            "--json",
            "image",
            "import",
            "offline",
            "--from",
            rootfs.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(imp.status.success(), "{}", String::from_utf8_lossy(&imp.stderr));

    // Create encrypted sandbox using ONLY `--key-fd 3` anonymous pipe (zero key file, zero env var!)
    let kek = b"super-secret-pipe-kek-2026";
    let create_out = run_with_key_fd(
        &[
            "--home",
            home.to_str().unwrap(),
            "--key-fd",
            "3",
            "--json",
            "create",
            "--image",
            "offline",
            "--encrypted",
        ],
        kek,
    );
    assert!(
        create_out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&create_out.stdout)
    );
    let cv: Value = serde_json::from_slice(&create_out.stdout).unwrap();
    let sbx_id = cv["sandbox_id"].as_str().unwrap().to_string();

    // Prepare RO dataset containing a data file AND an executable script (must be blocked by MS_NOEXEC!)
    let ro_ds = tmp.path().join("ro_dataset");
    fs::create_dir_all(&ro_ds).unwrap();
    fs::write(ro_ds.join("doc.txt"), "CORPUS_FACT_42").unwrap();
    let script_path = ro_ds.join("evil.sh");
    fs::write(&script_path, "#!/bin/sh\necho PWNED\n").unwrap();
    fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Prepare encrypted RW volume directory
    let enc_vol = tmp.path().join("enc_rw_vol");
    fs::create_dir_all(&enc_vol).unwrap();

    let ro_arg = format!("{}:/data/corpus:ro", ro_ds.display());
    let rw_enc_arg = format!("{}:/data/secret_vol:rw,enc=vol1", enc_vol.display());

    // Exec 1: verify RO read succeeds, RO write fails, MS_NOEXEC blocks evil.sh, encrypted RW volume write succeeds
    let exec1 = run_with_key_fd(
        &[
            "--home",
            home.to_str().unwrap(),
            "--key-fd",
            "3",
            "--json",
            "exec",
            &sbx_id,
            "--mount",
            &ro_arg,
            "--mount",
            &rw_enc_arg,
            "--",
            "/bin/sh",
            "-c",
            concat!(
                "cat /data/corpus/doc.txt; echo ''; ",
                "if touch /data/corpus/hack 2>/dev/null; then echo RO_BROKEN; else echo RO_ENFORCED; fi; ",
                "if /data/corpus/evil.sh 2>/dev/null; then echo NOEXEC_BROKEN; else echo NOEXEC_ENFORCED; fi; ",
                "echo TOP_SECRET_VOL_DATA_999 > /data/secret_vol/note.txt; ",
                "cat /data/secret_vol/note.txt"
            ),
        ],
        kek,
    );
    assert!(
        exec1.status.success(),
        "exec1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&exec1.stdout),
        String::from_utf8_lossy(&exec1.stderr)
    );
    let ev1: Value = serde_json::from_slice(&exec1.stdout).unwrap();
    let out1 = ev1["data"]["stdout"].as_str().unwrap();
    assert!(out1.contains("CORPUS_FACT_42"), "stdout={out1}");
    assert!(out1.contains("RO_ENFORCED"), "stdout={out1}");
    assert!(out1.contains("NOEXEC_ENFORCED"), "stdout={out1}");
    assert!(out1.contains("TOP_SECRET_VOL_DATA_999"), "stdout={out1}");

    // Verify ZERO plaintext exists anywhere on host disk under `enc_vol`!
    let ct_blob = fs::read(enc_vol.join("blobs/note.txt")).expect("encrypted blob must exist");
    assert!(ct_blob.starts_with(b"RSBXENC1"), "volume blob must have RSBXENC1 header");
    assert!(
        !ct_blob
            .windows(b"TOP_SECRET_VOL_DATA_999".len())
            .any(|w| w == b"TOP_SECRET_VOL_DATA_999"),
        "plaintext leaked in encrypted volume host cache!"
    );

    // Exec 2: fresh sandbox invocation decrypts encrypted RW volume in Stage 1 tmpfs and reads secret back
    let exec2 = run_with_key_fd(
        &[
            "--home",
            home.to_str().unwrap(),
            "--key-fd",
            "3",
            "--json",
            "exec",
            &sbx_id,
            "--mount",
            &rw_enc_arg,
            "--",
            "/bin/sh",
            "-c",
            "cat /data/secret_vol/note.txt",
        ],
        kek,
    );
    assert!(exec2.status.success());
    let ev2: Value = serde_json::from_slice(&exec2.stdout).unwrap();
    assert_eq!(
        ev2["data"]["stdout"].as_str().unwrap().trim(),
        "TOP_SECRET_VOL_DATA_999"
    );

    fn run_with_key_fd(args: &[&str], kek: &[u8]) -> std::process::Output {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        unsafe {
            libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
            let n = libc::write(fds[1], kek.as_ptr() as *const libc::c_void, kek.len());
            assert_eq!(n as usize, kek.len());
            libc::close(fds[1]);
        }
        let r_fd = fds[0];
        let mut cmd = Command::new(bin());
        cmd.args(args);
        cmd.env_remove("RSANDBOX_MASTER_KEY");
        cmd.env_remove("RSANDBOX_KEY_FILE");
        unsafe {
            cmd.pre_exec(move || {
                if r_fd != 3 {
                    if libc::dup2(r_fd, 3) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else {
                    let fl = libc::fcntl(3, libc::F_GETFD);
                    libc::fcntl(3, libc::F_SETFD, fl & !libc::FD_CLOEXEC);
                }
                Ok(())
            });
        }
        let out = cmd.output().unwrap();
        unsafe {
            libc::close(r_fd);
        }
        let _ = std::io::stdin().as_raw_fd();
        out
    }

    fn build_offline_linux_rootfs(base: &Path) -> std::path::PathBuf {
        let root = base.join("offline_linux_rootfs");
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("usr/bin")).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();

        for tool in ["/bin/sh", "/bin/cat", "/bin/echo", "/bin/touch", "/usr/bin/touch"] {
            let src = Path::new(tool);
            if src.is_file() {
                copy_elf_with_libs(src, &root);
            }
        }
        root
    }

    fn copy_elf_with_libs(host_bin: &Path, rootfs: &Path) {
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
}

#[test]
fn ownership_change_recovers_a_pending_volume_write() {
    use rsandbox::storage::object_store::{ObjectStore, volume_write};
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    let source = tmp.path().join("input");
    fs::write(&source, "committed during handoff").unwrap();
    SyncEngine::write_fence("test", "node-a", 1, &store).unwrap();

    // A file in place of the output directory makes the first physical write fail after reservation.
    fs::write(bucket.join("exports"), "temporarily unavailable").unwrap();
    let batch = vec![("exports/result".to_owned(), source)];
    assert!(volume_write::publish("test", 1, &batch, &[], &store).is_err());
    let raw = store
        .get("sandboxes/test/_meta/workspace_manifest.json")
        .unwrap()
        .unwrap();
    let pending: Value = serde_json::from_slice(&raw).unwrap();
    assert!(pending["volume_write"].is_string());
    assert!(SyncEngine::write_fence("test", "node-b", 2, &store).is_err());
    assert_eq!(
        SyncEngine::read_fence("test", &store)
            .unwrap()
            .unwrap()
            .node_id,
        "node-a"
    );

    fs::remove_file(bucket.join("exports")).unwrap();
    SyncEngine::write_fence("test", "node-b", 2, &store).unwrap();
    assert_eq!(
        store.get("exports/result").unwrap().unwrap(),
        b"committed during handoff"
    );
    assert_eq!(
        volume_write::publish("test", 1, &batch, &[], &store)
            .unwrap_err()
            .code,
        rsandbox::error::ErrorCode::LeaseFenced
    );
}

#[test]
fn test_phase2_volume_level_fencing_blocks_cross_sandbox_and_stale_epoch_writes() {
    use rsandbox::error::ErrorCode;
    use rsandbox::storage::object_store::{ObjectStore, volume_write};
    use sha2::{Digest, Sha256};

    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();

    // 1) Key normalization & reserved `_volumes` namespace protection
    let expected_key = format!("_volumes/{}/fence.json", hex::encode(Sha256::digest(b"vols/shared")));
    assert_eq!(volume_write::volume_fence_key("vols/shared"), expected_key);
    assert_eq!(volume_write::volume_fence_key("/vols/shared/"), expected_key);
    assert_eq!(volume_write::volume_fence_key("vols//shared/"), expected_key);
    assert_eq!(
        volume_write::validate_prefix("_volumes/evil").unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // 2) Establish sandbox fences for two distinct sandboxes `sbx_a` and `sbx_b`
    SyncEngine::write_fence("sbx_a", "node-a", 1, &store).unwrap();
    SyncEngine::write_fence("sbx_b", "node-b", 1, &store).unwrap();

    // Establish volume fence owned by sbx_a@1; idempotent repeat succeeds; epoch downgrade fails.
    volume_write::write_volume_fence(&store, "vols/shared/", "sbx_a", 1).unwrap();
    volume_write::write_volume_fence(&store, "vols/shared", "sbx_a", 1).unwrap();
    assert_eq!(
        volume_write::write_volume_fence(&store, "vols/shared", "sbx_a", 0)
            .unwrap_err()
            .code,
        ErrorCode::LeaseFenced
    );
    let rec = volume_write::read_volume_fence(&store, "vols/shared").unwrap().unwrap();
    assert_eq!((rec.prefix.as_str(), rec.owner_sandbox_id.as_str(), rec.owner_lease_epoch), ("vols/shared", "sbx_a", 1));

    let f_a = tmp.path().join("a.txt");
    fs::write(&f_a, b"from-a").unwrap();
    volume_write::publish("sbx_a", 1, &[("vols/shared/sub/a.txt".into(), f_a.clone())], &[], &store).unwrap();
    assert_eq!(store.get("vols/shared/sub/a.txt").unwrap().unwrap(), b"from-a");

    // 3) Hand off volume ownership to sbx_b@1 (sbx_a's OWN sandbox manifest is still at epoch 1!)
    volume_write::write_volume_fence(&store, "vols/shared", "sbx_b", 1).unwrap();
    let f_stale = tmp.path().join("stale.txt");
    fs::write(&f_stale, b"stale-a-overwrite").unwrap();
    let err = volume_write::publish(
        "sbx_a",
        1,
        &[("vols/shared/sub/a.txt".into(), f_stale.clone())],
        &[],
        &store,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::LeaseFenced);
    assert_eq!(store.get("vols/shared/sub/a.txt").unwrap().unwrap(), b"from-a");

    // 4) New owner sbx_b@1 succeeds; advancing volume fence to sbx_b@2 fences stale sbx_b@1
    let f_b = tmp.path().join("b.txt");
    fs::write(&f_b, b"from-b").unwrap();
    volume_write::publish("sbx_b", 1, &[("vols/shared/sub/a.txt".into(), f_b)], &[], &store).unwrap();
    assert_eq!(store.get("vols/shared/sub/a.txt").unwrap().unwrap(), b"from-b");

    volume_write::write_volume_fence(&store, "vols/shared", "sbx_b", 2).unwrap();
    assert_eq!(
        volume_write::publish("sbx_b", 1, &[("vols/shared/sub/c.txt".into(), f_stale)], &[], &store)
            .unwrap_err()
            .code,
        ErrorCode::LeaseFenced
    );
    assert!(store.get("vols/shared/sub/c.txt").unwrap().is_none());

    // 5) Interrupted pending reservation in sbx_a MUST NOT apply during settle after sbx_b took over!
    SyncEngine::write_fence("sbx_c", "node-c", 1, &store).unwrap();
    volume_write::write_volume_fence(&store, "exports2", "sbx_c", 1).unwrap();
    fs::write(bucket.join("exports2"), "blocker").unwrap();
    let batch_c = vec![("exports2/out.txt".to_string(), f_a)];
    assert!(volume_write::publish("sbx_c", 1, &batch_c, &[], &store).is_err());
    fs::remove_file(bucket.join("exports2")).unwrap();
    // Another sandbox takes over `exports2` BEFORE `sbx_c`'s fence advances:
    volume_write::write_volume_fence(&store, "exports2", "sbx_d", 1).unwrap();
    SyncEngine::write_fence("sbx_c", "node-c2", 2, &store).unwrap();
    assert!(
        store.get("exports2/out.txt").unwrap().is_none(),
        "fenced pending volume_write must be aborted during settle without writing to new owner's volume"
    );

    // 6) Nested prefix handoffs: parent -> concurrent siblings AND children -> parent (no false fencing!)
    SyncEngine::write_fence("sbx_p1", "node-p1", 1, &store).unwrap();
    SyncEngine::write_fence("sbx_c1", "node-c1", 1, &store).unwrap();
    SyncEngine::write_fence("sbx_c2", "node-c2", 1, &store).unwrap();
    SyncEngine::write_fence("sbx_p2", "node-p2", 1, &store).unwrap();

    let f_nested = tmp.path().join("nested.txt");
    fs::write(&f_nested, b"parent-v1").unwrap();
    volume_write::write_volume_fence(&store, "nested/shared", "sbx_p1", 1).unwrap();
    volume_write::publish("sbx_p1", 1, &[("nested/shared/init.txt".into(), f_nested.clone())], &[], &store).unwrap();

    // Parent -> child + concurrent sibling handoff (without manual ancestor cleanup)
    volume_write::write_volume_fence(&store, "nested/shared/sub1", "sbx_c1", 1).unwrap();
    volume_write::write_volume_fence(&store, "nested/shared/sub2", "sbx_c2", 1).unwrap();
    assert!(
        volume_write::read_volume_fence(&store, "nested/shared").unwrap().is_none(),
        "superseded parent volume fence must be cleaned up after fencing prior owner"
    );
    // Partitioned old parent owner sbx_p1@1 is globally fenced on sub1, sub2, AND other subpaths!
    for bad_key in ["nested/shared/sub1/bad.txt", "nested/shared/sub2/bad.txt", "nested/shared/other/bad.txt"] {
        assert_eq!(
            volume_write::publish("sbx_p1", 1, &[(bad_key.into(), f_nested.clone())], &[], &store)
                .unwrap_err()
                .code,
            ErrorCode::LeaseFenced,
            "superseded parent owner must remain fenced on {bad_key}"
        );
    }
    // Both siblings publish cleanly to their own subtrees and cannot cross-write each other!
    fs::write(&f_nested, b"child-1").unwrap();
    volume_write::publish("sbx_c1", 1, &[("nested/shared/sub1/ok.txt".into(), f_nested.clone())], &[], &store).unwrap();
    fs::write(&f_nested, b"child-2").unwrap();
    volume_write::publish("sbx_c2", 1, &[("nested/shared/sub2/ok.txt".into(), f_nested.clone())], &[], &store).unwrap();
    assert_eq!(
        volume_write::publish("sbx_c1", 1, &[("nested/shared/sub2/escape.txt".into(), f_nested.clone())], &[], &store)
            .unwrap_err()
            .code,
        ErrorCode::LeaseFenced
    );
    assert_eq!(store.get("nested/shared/sub1/ok.txt").unwrap().unwrap(), b"child-1");
    assert_eq!(store.get("nested/shared/sub2/ok.txt").unwrap().unwrap(), b"child-2");

    // Children -> parent handoff (without manual child cleanup)
    volume_write::write_volume_fence(&store, "nested/shared", "sbx_p2", 1).unwrap();
    assert!(volume_write::read_volume_fence(&store, "nested/shared/sub1").unwrap().is_none());
    assert!(volume_write::read_volume_fence(&store, "nested/shared/sub2").unwrap().is_none());
    assert_eq!(
        volume_write::publish("sbx_c1", 1, &[("nested/shared/sub1/late.txt".into(), f_nested.clone())], &[], &store)
            .unwrap_err()
            .code,
        ErrorCode::LeaseFenced
    );
    assert_eq!(
        volume_write::publish("sbx_c2", 1, &[("nested/shared/sub2/late.txt".into(), f_nested.clone())], &[], &store)
            .unwrap_err()
            .code,
        ErrorCode::LeaseFenced
    );
    fs::write(&f_nested, b"reclaimed-by-p2").unwrap();
    volume_write::publish(
        "sbx_p2",
        1,
        &[
            ("nested/shared/sub1/reclaimed.txt".into(), f_nested.clone()),
            ("nested/shared/sub2/reclaimed.txt".into(), f_nested),
        ],
        &[],
        &store,
    )
    .unwrap();
    assert_eq!(store.get("nested/shared/sub1/reclaimed.txt").unwrap().unwrap(), b"reclaimed-by-p2");
    assert_eq!(store.get("nested/shared/sub2/reclaimed.txt").unwrap().unwrap(), b"reclaimed-by-p2");
}
