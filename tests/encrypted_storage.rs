use rsandbox::crypto::{
    CIPHER_MAGIC, Dek, Kek, decrypt_bytes, encrypt_bytes, file_domain_aad,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn test_aead_streaming_chunks_truncation_trailing_and_aad_swap_defense() {
    let kek = Kek::from_raw_material(b"test-master-secret-key-material").unwrap();
    let dek = Dek::generate().unwrap();
    let wrapped = dek.wrap(&kek, "sbx_unit_a").unwrap();

    // Unwrap succeeds with matching KEK + sandbox_id
    let unwrapped = Dek::unwrap(&wrapped, &kek, "sbx_unit_a").unwrap();
    // Unwrap fails with wrong sandbox_id (AAD binding) or wrong KEK
    assert!(Dek::unwrap(&wrapped, &kek, "sbx_unit_b").is_err());
    let wrong_kek = Kek::from_raw_material(b"wrong-master-key").unwrap();
    assert!(Dek::unwrap(&wrapped, &wrong_kek, "sbx_unit_a").is_err());

    // 1) Empty 0-byte payload roundtrip
    let aad_empty = file_domain_aad("sbx_unit_a", "empty.txt");
    let ct_empty = encrypt_bytes(&unwrapped, &aad_empty, b"").unwrap();
    assert!(ct_empty.starts_with(CIPHER_MAGIC));
    assert_eq!(decrypt_bytes(&unwrapped, &aad_empty, &ct_empty).unwrap(), b"");

    // 2) Multi-chunk (>150 KiB = 3 x 64KiB chunks) roundtrip
    let big_plain: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    let aad_a = file_domain_aad("sbx_unit_a", "dir/alpha.bin");
    let ct_big = encrypt_bytes(&unwrapped, &aad_a, &big_plain).unwrap();
    assert_eq!(decrypt_bytes(&unwrapped, &aad_a, &ct_big).unwrap(), big_plain);

    // 3) Cross-path ciphertext swap (same DEK, different path AAD) MUST fail!
    let aad_b = file_domain_aad("sbx_unit_a", "dir/beta.bin");
    assert!(decrypt_bytes(&unwrapped, &aad_b, &ct_big).is_err());

    // 4) Truncated ciphertext MUST fail!
    assert!(decrypt_bytes(&unwrapped, &aad_a, &ct_big[..ct_big.len() - 10]).is_err());

    // 5) Trailing garbage appended after final chunk MUST fail!
    let mut with_trailing = ct_big.clone();
    with_trailing.push(0x42);
    assert!(decrypt_bytes(&unwrapped, &aad_a, &with_trailing).is_err());
}

fn run_enc_cli(
    home: &Path,
    store_url: &str,
    key_file: Option<&Path>,
    args: &[&str],
) -> (bool, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let mut cmd = Command::new(bin);
    cmd.env_remove("RSANDBOX_MASTER_KEY")
        .env_remove("RSANDBOX_KEY_FILE")
        .arg("--home")
        .arg(home)
        .args(["--store-url", store_url])
        .arg("--json");
    if let Some(kf) = key_file {
        cmd.arg("--key-file").arg(kf);
    }
    cmd.args(args);
    let out = cmd.output().expect("invoke rsandbox");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}): stdout='{}' stderr='{}'",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

#[test]
fn test_encrypted_storage_zero_plaintext_swap_defense_key_rotate_and_cross_node_hydrate() {
    let bucket_dir = TempDir::new().unwrap();
    let store_url = format!("file://{}", bucket_dir.path().display());
    let node_a = TempDir::new().unwrap();
    let node_b = TempDir::new().unwrap();

    let keys_dir = TempDir::new().unwrap();
    let key1 = keys_dir.path().join("k1.key");
    let key2 = keys_dir.path().join("k2.key");
    let wrong_key = keys_dir.path().join("wrong.key");
    fs::write(&key1, "master-key-version-1-super-secret\n").unwrap();
    fs::write(&key2, "master-key-version-2-rotated-secret\n").unwrap();
    fs::write(&wrong_key, "completely-wrong-key\n").unwrap();

    // Import tiny base image
    let src_rootfs = TempDir::new().unwrap();
    fs::create_dir_all(src_rootfs.path().join("bin")).unwrap();
    let sh = src_rootfs.path().join("bin/sh");
    fs::write(&sh, b"\x7fELFmock").unwrap();
    fs::set_permissions(&sh, fs::Permissions::from_mode(0o755)).unwrap();

    let (ok, _) = run_enc_cli(
        node_a.path(),
        &store_url,
        None,
        &[
            "image",
            "import",
            "enc-base",
            "--from",
            src_rootfs.path().to_str().unwrap(),
        ],
    );
    assert!(ok);

    // 1) Creating `--encrypted` without key must return CRYPTO_KEY_REQUIRED
    let (ok_nokey, err_nokey) = run_enc_cli(
        node_a.path(),
        &store_url,
        None,
        &["create", "--name", "vault", "--image", "enc-base", "--encrypted"],
    );
    assert!(!ok_nokey);
    assert_eq!(err_nokey["error"]["code"], "CRYPTO_KEY_REQUIRED");

    // 2) Create encrypted sandbox with key1
    let (ok, created) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &["create", "--name", "vault", "--image", "enc-base", "--encrypted"],
    );
    assert!(ok, "create failed: {created}");
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();

    // 3) Write two confidential files via in-memory encrypted `fs write`
    let (ok, _) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &[
            "fs",
            "write",
            "vault",
            "/workspace/secrets/a.txt",
            "--content",
            "SECRET_ALPHA_LINE1\nSECRET_ALPHA_LINE2\nSECRET_ALPHA_LINE3\n",
        ],
    );
    assert!(ok);

    let (ok, _) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &[
            "fs",
            "write",
            "vault",
            "/workspace/secrets/b.sh",
            "--content",
            "#!/bin/sh\necho SECRET_BETA_888\n",
            "--mode",
            "0755",
        ],
    );
    assert!(ok);

    // 4) Verify ZERO plaintext on host disk AND in 1:1 Object Store bucket AND in workspace_manifest.json!
    let host_a = node_a
        .path()
        .join("sandboxes")
        .join(&sbx_id)
        .join("workspace/secrets/a.txt");
    let s3_a = bucket_dir
        .path()
        .join("sandboxes")
        .join(&sbx_id)
        .join("workspace/secrets/a.txt");
    let host_a_bytes = fs::read(&host_a).unwrap();
    let s3_a_bytes = fs::read(&s3_a).unwrap();
    assert!(host_a_bytes.starts_with(CIPHER_MAGIC));
    assert!(s3_a_bytes.starts_with(CIPHER_MAGIC));
    assert!(!String::from_utf8_lossy(&host_a_bytes).contains("SECRET_ALPHA"));
    assert!(!String::from_utf8_lossy(&s3_a_bytes).contains("SECRET_ALPHA"));

    let raw_manifest = fs::read_to_string(
        bucket_dir
            .path()
            .join("sandboxes")
            .join(&sbx_id)
            .join("_meta/workspace_manifest.json"),
    )
    .unwrap();
    let manifest_val: serde_json::Value = serde_json::from_str(&raw_manifest).unwrap();
    assert_eq!(manifest_val["encrypted"], true);
    assert!(manifest_val["ciphertext_manifest_b64"].as_str().is_some());
    assert_eq!(manifest_val["entries"].as_object().unwrap().len(), 0);
    assert!(!raw_manifest.contains("secrets/a.txt"));

    // 5) Reading with wrong key must fail with CRYPTO_AUTH_FAILED
    let (ok_wrong, err_wrong) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&wrong_key),
        &["fs", "read", "vault", "/workspace/secrets/a.txt"],
    );
    assert!(!ok_wrong);
    assert_eq!(err_wrong["error"]["code"], "CRYPTO_AUTH_FAILED");

    // 6) Verify 1:1 cross-file ciphertext swap attack is caught immediately by path-bound AAD!
    let backup_a = host_a_bytes.clone();
    let host_b_bytes = fs::read(
        node_a
            .path()
            .join("sandboxes")
            .join(&sbx_id)
            .join("workspace/secrets/b.sh"),
    )
    .unwrap();
    fs::write(&host_a, &host_b_bytes).unwrap();
    let (ok_swap, err_swap) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &["fs", "read", "vault", "/workspace/secrets/a.txt"],
    );
    assert!(!ok_swap, "swapped ciphertext MUST fail GCM AAD authentication");
    assert_eq!(err_swap["error"]["code"], "CRYPTO_AUTH_FAILED");
    // Restore original ciphertext of a.txt
    fs::write(&host_a, &backup_a).unwrap();

    // 7) Create encrypted snapshot, rotate master key (key1 -> key2), verify key1 rejected and key2 works!
    let (ok, _) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &["snapshot", "create", "vault", "snap-enc"],
    );
    assert!(ok);
    let snap_dir = bucket_dir
        .path()
        .join("sandboxes")
        .join(&sbx_id)
        .join("_snapshots/snap-enc");
    let meta_json: serde_json::Value =
        serde_json::from_slice(&fs::read(snap_dir.join("meta.json")).unwrap()).unwrap();
    let snap_gen = meta_json["generation"]
        .as_str()
        .expect("remote snapshot meta must record generational id");
    assert!(
        snap_dir.join("_gens").join(snap_gen).join("entries.enc").is_file(),
        "snapshot index in object storage must be encrypted under generational prefix"
    );
    assert!(
        !snap_dir.join("_gens").join(snap_gen).join("entries.json").exists(),
        "encrypted snapshot must not write plaintext entries.json"
    );

    let (ok, rot_res) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &["key-rotate", "vault", "--new-key-file", key2.to_str().unwrap()],
    );
    assert!(ok, "key-rotate failed: {rot_res}");

    let (ok_old, err_old) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key1),
        &["fs", "read", "vault", "/workspace/secrets/a.txt"],
    );
    assert!(!ok_old);
    assert_eq!(err_old["error"]["code"], "CRYPTO_AUTH_FAILED");

    // 8) Evict Node A and hydrate on fresh stateless Node B using rotated key2!
    let (ok, _) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key2),
        &["sync", "evict", "vault"],
    );
    assert!(ok);
    assert!(!node_a.path().join("sandboxes").join(&sbx_id).exists());

    let (ok, read_b) = run_enc_cli(
        node_b.path(),
        &store_url,
        Some(&key2),
        &[
            "fs",
            "read",
            "vault",
            "/workspace/secrets/a.txt",
            "--start-line",
            "2",
            "--end-line",
            "2",
        ],
    );
    assert!(ok, "cross-node encrypted hydrate failed: {read_b}");
    assert_eq!(read_b["data"]["content"], "SECRET_ALPHA_LINE2\n");

    let (ok, stat_b) = run_enc_cli(
        node_b.path(),
        &store_url,
        Some(&key2),
        &["fs", "stat", "vault", "/workspace/secrets/b.sh"],
    );
    assert!(ok);
    assert_eq!(stat_b["data"]["mode"], "0755");
}

#[test]
fn encrypted_volume_cannot_reinitialize_over_committed_blobs() {
    use rsandbox::storage::encrypted_ws::{
        EncryptedWorkspaceIndex, flush_tmpfs_to_encrypted_dir, populate_tmpfs_from_encrypted_dir,
    };
    let tmp = TempDir::new().unwrap();
    let live = tmp.path().join("live");
    let blobs = tmp.path().join("blobs");
    let index = tmp.path().join(".encrypted_index.json");
    let saved = tmp.path().join("saved");
    let dek = Dek::generate().unwrap();
    fs::create_dir(&live).unwrap();
    fs::write(live.join("data"), b"committed").unwrap();
    let flush = |dir: &Path, prev: &EncryptedWorkspaceIndex| flush_tmpfs_to_encrypted_dir("vol", &blobs, &index, &dek, dir, prev);
    let mount = |dir: &Path| populate_tmpfs_from_encrypted_dir("vol", &blobs, &index, &dek, dir);
    flush(&live, &EncryptedWorkspaceIndex::default()).unwrap();
    let running = tmp.path().join("running");
    let previous = mount(&running).unwrap();
    fs::write(running.join("new"), b"pending").unwrap();
    for missing in [&index, &blobs] {
        fs::rename(missing, &saved).unwrap();
        assert!(mount(&tmp.path().join("fresh")).is_err());
        assert!(flush(&running, &previous).is_err());
        assert!(!missing.exists());
        fs::rename(&saved, missing).unwrap();
    }
    flush(&running, &previous).unwrap();
    let fresh = tmp.path().join("recovered");
    mount(&fresh).unwrap();
    assert_eq!(fs::read(fresh.join("data")).unwrap(), b"committed");
    assert_eq!(fs::read(fresh.join("new")).unwrap(), b"pending");
}

#[test]
fn encrypted_writeback_preserves_file_directory_replacements() {
    use rsandbox::storage::encrypted_ws::{
        EncryptedWorkspaceIndex, flush_tmpfs_to_encrypted_dir, populate_tmpfs_from_encrypted_dir,
    };
    let tmp = TempDir::new().unwrap();
    let live = tmp.path().join("live");
    let blobs = tmp.path().join("blobs");
    let index = tmp.path().join("index.enc");
    fs::create_dir(&live).unwrap();
    let dek = rsandbox::crypto::Dek::generate().unwrap();
    let mut previous = EncryptedWorkspaceIndex::default();
    for (i, as_dir) in [false, true, false].into_iter().enumerate() {
        let item = live.join("item");
        if item.is_dir() {
            fs::remove_dir_all(&item).unwrap();
        } else if item.exists() {
            fs::remove_file(&item).unwrap();
        }
        let rel = if as_dir {
            fs::create_dir(&item).unwrap();
            "item/child"
        } else {
            "item"
        };
        fs::write(live.join(rel), format!("version {i}")).unwrap();
        flush_tmpfs_to_encrypted_dir("test", &blobs, &index, &dek, &live, &previous).unwrap();
        let clean = tmp.path().join(format!("restore-{i}"));
        previous = populate_tmpfs_from_encrypted_dir("test", &blobs, &index, &dek, &clean).unwrap();
        assert_eq!(
            fs::read_to_string(clean.join(rel)).unwrap(),
            format!("version {i}")
        );
    }
}

#[test]
fn test_pass3_encrypted_cp_out_subtree_symlink_escape_coarse_mtime_and_journal_sync() {
    use rsandbox::config::{AppContext, SyncMode};
    use rsandbox::error::ErrorCode;
    use rsandbox::storage::SandboxLayout;
    use rsandbox::storage::encrypted_ws::{
        EncryptedWorkspaceIndex, enc_fs_cp_out, flush_tmpfs_to_encrypted_dir,
        populate_tmpfs_from_encrypted_dir,
    };
    use std::os::unix::fs::symlink;

    // 1) Subtree `enc_fs_cp_out` must reject symlinks that stay within `/workspace`
    //    (e.g. `sub/link -> ../outside.txt`) but escape the exported `host_dst` directory!
    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().to_path_buf(),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let layout = SandboxLayout::new(&ctx, "sbx_p3_enc");
    layout.ensure_dirs().unwrap();
    let dek = Dek::generate().unwrap();

    let live = tmp.path().join("live");
    fs::create_dir_all(live.join("sub")).unwrap();
    fs::write(live.join("outside.txt"), "top-secret").unwrap();
    symlink("../outside.txt", live.join("sub/escape_link")).unwrap();
    let empty_idx = EncryptedWorkspaceIndex::default();
    flush_tmpfs_to_encrypted_dir(
        &layout.id,
        &layout.workspace_dir(),
        &layout.encrypted_index_path(),
        &dek,
        &live,
        &empty_idx,
    )
    .unwrap();

    let export_dst = tmp.path().join("exported_sub");
    let err = enc_fs_cp_out(&layout, &dek, "/workspace/sub", &export_dst).unwrap_err();
    assert_eq!(
        err.code,
        ErrorCode::PathEscapeDenied,
        "subtree cp-out with escaping symlink must fail with PATH_ESCAPE_DENIED, got {err:?}"
    );
    assert!(!export_dst.join("escape_link").exists());

    // 2) Same-size overwrite inside live tmpfs with identical mtime seconds (different inode /
    //    fresh write) must be detected by `TmpfsFileSig` and re-encrypted cleanly!
    let restored_a = tmp.path().join("restored_a");
    let prev = populate_tmpfs_from_encrypted_dir(
        &layout.id,
        &layout.workspace_dir(),
        &layout.encrypted_index_path(),
        &dek,
        &restored_a,
    )
    .unwrap();
    // Replace file with identical length ("TOP-SECRET") via unlink+create (new inode)
    let p_out = restored_a.join("outside.txt");
    fs::remove_file(&p_out).unwrap();
    fs::write(&p_out, "TOP-SECRET").unwrap();
    flush_tmpfs_to_encrypted_dir(
        &layout.id,
        &layout.workspace_dir(),
        &layout.encrypted_index_path(),
        &dek,
        &restored_a,
        &prev,
    )
    .unwrap();
    let restored_b = tmp.path().join("restored_b");
    populate_tmpfs_from_encrypted_dir(
        &layout.id,
        &layout.workspace_dir(),
        &layout.encrypted_index_path(),
        &dek,
        &restored_b,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(restored_b.join("outside.txt")).unwrap(),
        "TOP-SECRET"
    );

    // 3) Encrypted workspace files ending in `-journal` must NOT be skipped during object store sync!
    let bucket_dir = TempDir::new().unwrap();
    let store_url = format!("file://{}", bucket_dir.path().display());
    let node_a = TempDir::new().unwrap();
    let node_b = TempDir::new().unwrap();
    let key_file = tmp.path().join("sync.key");
    fs::write(&key_file, "pass3-journal-sync-key-material\n").unwrap();
    let mock_rootfs = TempDir::new().unwrap();
    fs::create_dir_all(mock_rootfs.path().join("bin")).unwrap();
    fs::write(mock_rootfs.path().join("bin/sh"), b"\x7fELFmock").unwrap();
    fs::set_permissions(
        mock_rootfs.path().join("bin/sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    for home in [node_a.path(), node_b.path()] {
        let (ok, res) = run_enc_cli(
            home,
            &store_url,
            Some(&key_file),
            &["image", "import", "p3img", "--from", mock_rootfs.path().to_str().unwrap()],
        );
        assert!(ok, "image import failed: {res}");
    }
    let (ok, res) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key_file),
        &["create", "--name", "jbox", "--image", "p3img", "--encrypted"],
    );
    assert!(ok, "create encrypted sandbox failed: {res}");
    let (ok, res) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key_file),
        &[
            "fs",
            "write",
            "jbox",
            "/workspace/app-journal",
            "--content",
            "KEEP_MY_JOURNAL_PAYLOAD",
        ],
    );
    assert!(ok, "write -journal failed: {res}");
    let (ok, res) = run_enc_cli(
        node_a.path(),
        &store_url,
        Some(&key_file),
        &["sync", "evict", "jbox"],
    );
    assert!(ok, "evict failed: {res}");
    let (ok, read_b) = run_enc_cli(
        node_b.path(),
        &store_url,
        Some(&key_file),
        &["fs", "read", "jbox", "/workspace/app-journal"],
    );
    assert!(ok, "hydrate -journal on node_b failed: {read_b}");
    assert_eq!(read_b["data"]["content"], "KEEP_MY_JOURNAL_PAYLOAD");
}

#[test]
fn test_phase2_encrypted_isolated_wal_flush_0000_dir_symlink_db_and_grep_cap() {
    use rsandbox::config::{AppContext, SyncMode};
    use rsandbox::storage::SandboxLayout;
    use rsandbox::storage::encrypted_ws::{
        EncryptedWorkspaceIndex, enc_fs_grep, enc_fs_stat, enc_fs_write,
        flush_tmpfs_to_encrypted_cache, populate_tmpfs_from_encrypted_cache, save_encrypted_index,
    };
    use rsandbox::storage::patch::{FsGrepOptions, MAX_GREP_OUTPUT_BYTES};
    use rsandbox::storage::sqlite::{db_exec, db_query};
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().to_path_buf(),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let layout = SandboxLayout::new(&ctx, "sbx_p2_enc");
    layout.ensure_dirs().unwrap();
    let dek = Dek::generate().unwrap();
    save_encrypted_index(&layout, &dek, &EncryptedWorkspaceIndex::default()).unwrap();

    // 1) ST-01: WAL checkpoint during encrypted flush MUST run in isolated `/dev/shm` stage
    //    without mutating live `tmpfs_dir`, AND `0000` dir + `0000` file flush cleanly via OwnedFd `fchmod`.
    let live = TempDir::new().unwrap();
    let conn = rusqlite::Connection::open(live.path().join("app.db")).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; \
         PRAGMA wal_autocheckpoint = 0; \
         CREATE TABLE items(v TEXT); \
         INSERT INTO items VALUES ('wal_committed_row');",
    )
    .unwrap();
    // Keep WAL file non-empty by closing raw without explicit checkpoint if possible, or verify live WAL stays intact.
    assert!(live.path().join("app.db-wal").is_file());
    let wal_before = fs::read(live.path().join("app.db-wal")).unwrap();
    assert!(!wal_before.is_empty(), "expected non-empty live WAL before flush");

    let locked_dir = live.path().join("locked_dir");
    fs::create_dir(&locked_dir).unwrap();
    let locked_file = locked_dir.join("secret.txt");
    fs::write(&locked_file, b"mode-zero-secret").unwrap();
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o000)).unwrap();

    // Flush while `conn` is still open holding WAL (simulates live guest!)
    flush_tmpfs_to_encrypted_cache(&layout, &dek, live.path(), &EncryptedWorkspaceIndex::default()).unwrap();

    // Live tmpfs WAL was NOT modified in-place by host flush (check BEFORE dropping `conn`,
    // since closing the last SQLite WAL connection checkpoints & deletes `-wal`).
    assert_eq!(
        fs::read(live.path().join("app.db-wal")).unwrap(),
        wal_before,
        "flush must not run SQLite in-place on live guest tmpfs"
    );
    drop(conn);
    // `locked_dir` mode restored to 0000 via fchmod(fd)
    assert_eq!(fs::symlink_metadata(&locked_dir).unwrap().permissions().mode() & 0o777, 0o000);
    // Lift permissions so TempDir cleanup succeeds
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&locked_file, fs::Permissions::from_mode(0o600)).unwrap();

    // Encrypted cache has checkpointed DB (zero `-wal` sidecar) and preserves `0000` file!
    let fresh = TempDir::new().unwrap();
    let idx_fresh = populate_tmpfs_from_encrypted_cache(&layout, &dek, fresh.path()).unwrap();
    assert!(!idx_fresh.entries.contains_key("app.db-wal"));
    let q = db_query(&layout, Some(&dek), "/workspace/app.db", "SELECT v FROM items", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(q.row_count, 1);
    assert_eq!(q.rows[0]["v"], "wal_committed_row");
    assert_eq!(enc_fs_stat(&layout, &dek, "/workspace/locked_dir/secret.txt").unwrap().mode.as_deref(), Some("0000"));

    // 2) ST-06: Symlinked encrypted SQLite DB recovers sidecars at resolved target path!
    let sym_layout = SandboxLayout::new(&ctx, "sbx_p2_symdb");
    sym_layout.ensure_dirs().unwrap();
    save_encrypted_index(&sym_layout, &dek, &EncryptedWorkspaceIndex::default()).unwrap();
    let sym_live = TempDir::new().unwrap();
    fs::create_dir_all(sym_live.path().join("real")).unwrap();
    let sc = rusqlite::Connection::open(sym_live.path().join("real/target.db")).unwrap();
    sc.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE t(x TEXT); INSERT INTO t VALUES ('via_symlink_wal');").unwrap();
    symlink("real/target.db", sym_live.path().join("alias.db")).unwrap();
    // Write raw uncheckpointed DB + WAL directly into encrypted cache to test ST-06 read/write recovery through symlink!
    let db_bytes = fs::read(sym_live.path().join("real/target.db")).unwrap();
    let wal_bytes = fs::read(sym_live.path().join("real/target.db-wal")).unwrap();
    drop(sc);
    let mut sidx = EncryptedWorkspaceIndex::default();
    save_encrypted_index(&sym_layout, &dek, &sidx).unwrap();
    enc_fs_write(&sym_layout, &dek, "/workspace/real/target.db", &db_bytes, false, true, None, 64 * 1024 * 1024).unwrap();
    enc_fs_write(&sym_layout, &dek, "/workspace/real/target.db-wal", &wal_bytes, false, true, None, 64 * 1024 * 1024).unwrap();
    sidx = rsandbox::storage::encrypted_ws::load_encrypted_index(&sym_layout, &dek).unwrap();
    sidx.entries.insert(
        "alias.db".to_string(),
        rsandbox::storage::encrypted_ws::EncryptedEntryMeta::Symlink {
            target: "real/target.db".to_string(),
        },
    );
    save_encrypted_index(&sym_layout, &dek, &sidx).unwrap();
    let q_sym = db_query(&sym_layout, Some(&dek), "/workspace/alias.db", "SELECT x FROM t", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(q_sym.row_count, 1);
    assert_eq!(q_sym.rows[0]["x"], "via_symlink_wal");
    db_exec(&sym_layout, Some(&dek), "/workspace/alias.db", Some("INSERT INTO t VALUES ('second')"), &serde_json::Value::Null, &[], None, 64 * 1024 * 1024).unwrap();
    let q_sym2 = db_query(&sym_layout, Some(&dek), "/workspace/alias.db", "SELECT COUNT(*) AS c FROM t", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(q_sym2.rows[0]["c"], 2);

    // 3) ST-14: `enc_fs_grep` enforces global MAX_GREP_OUTPUT_BYTES across chunks!
    let grep_layout = SandboxLayout::new(&ctx, "sbx_p2_grep");
    grep_layout.ensure_dirs().unwrap();
    save_encrypted_index(&grep_layout, &dek, &EncryptedWorkspaceIndex::default()).unwrap();
    // Create 40 files each with 100 matching 4 KiB lines (~400 KiB/file -> ~16 MiB+ total across 3 chunks)
    let line = format!("MATCH_{}\n", "X".repeat(4000));
    let payload = line.repeat(120);
    for i in 0..40 {
        enc_fs_write(
            &grep_layout,
            &dek,
            &format!("/workspace/f_{i:02}.txt"),
            payload.as_bytes(),
            false,
            true,
            None,
            256 * 1024 * 1024,
        )
        .unwrap();
    }
    let gout = enc_fs_grep(
        &grep_layout,
        &dek,
        &FsGrepOptions {
            pattern: "MATCH_".into(),
            base_path: None,
            glob: None,
            fixed_strings: true,
            case_insensitive: false,
            context_before: 0,
            context_after: 0,
            max_matches: 10_000,
            max_file_bytes: 2 * 1024 * 1024,
        },
    )
    .unwrap();
    assert!(gout.truncated, "enc_fs_grep must truncate at global MAX_GREP_OUTPUT_BYTES");
    let approx_out_bytes: usize = gout.matches.iter().map(|m| m.path.len() + m.text.len() + 64).sum();
    assert!(
        approx_out_bytes <= MAX_GREP_OUTPUT_BYTES,
        "enc_fs_grep output ({approx_out_bytes}) exceeded MAX_GREP_OUTPUT_BYTES ({MAX_GREP_OUTPUT_BYTES})"
    );
}
