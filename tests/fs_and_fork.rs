use rsandbox::cli::CreateArgs;
use rsandbox::config::{AppContext, ResourceLimits, StorageDriverKind, SyncMode};
use rsandbox::crypto::Kek;
use rsandbox::error::ErrorCode;
use rsandbox::image::import::import_image;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::SandboxLayout;
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::patch::{FsGlobOptions, FsGrepOptions, FsPatchSpec, SearchReplaceEdit};
use std::fs;
use tempfile::TempDir;

fn make_ctx(tmp: &TempDir, with_kek: bool) -> AppContext {
    let ctx = AppContext {
        home_dir: tmp.path().join("home"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: if with_kek {
            Some(Kek::from_raw_material(b"phase1-test-master-kek-32-bytes!").unwrap())
        } else {
            None
        },
    };
    let rootfs = tmp.path().join("fake_rootfs");
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::write(rootfs.join("bin/sh"), b"#!/bin/sh\n").unwrap();
    import_image(&ctx, "img", &rootfs, true, None).unwrap();
    ctx
}

fn default_create_args(name: Option<&str>, encrypted: bool) -> CreateArgs {
    let limits_json = serde_json::to_string(&ResourceLimits::default()).unwrap();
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
        quota_mb: 64,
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

#[test]
fn incomplete_snapshot_cannot_replace_live_data_or_create_an_empty_fork() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(&tmp, encrypted);
        let mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (cfg, _) = mgr.create(&default_create_args(None, encrypted)).unwrap();
        let id = &cfg.id;
        let snapshot = SandboxLayout::new(&ctx, id).snapshots_dir().join("backup");
        mgr.fs_write(id, "data", b"backup", false, true, None).unwrap();
        mgr.snapshot_create(id, "backup").unwrap();
        mgr.fs_write(id, "data", b"live", false, true, None).unwrap();
        let options = ForkOptions {
            name: None, from_snapshot: Some("backup".into()), copy_keychain: false,
            quota_bytes_override: None,
        };
        let reject = || {
            assert!(mgr.snapshot_restore(id, "backup").is_err());
            assert!(mgr.fork(id, &options).is_err());
            assert_eq!(mgr.fs_read(id, "data", 128, None, None).unwrap().1.content, "live");
        };
        for name in ["workspace", "workspace/data", "keychain.db.b64", ".encrypted_index.json"] {
            if !encrypted && name == ".encrypted_index.json" { continue; }
            fs::rename(snapshot.join(name), tmp.path().join("saved")).unwrap();
            reject();
            fs::rename(tmp.path().join("saved"), snapshot.join(name)).unwrap();
        }
        let blob = snapshot.join("workspace/data");
        let original = fs::read(&blob).unwrap();
        let moved = snapshot.join("workspace/moved");
        fs::rename(&blob, &moved).unwrap();
        reject();
        fs::rename(moved, &blob).unwrap();
        fs::write(&blob, vec![0; original.len()]).unwrap();
        reject();
        fs::write(&blob, &original).unwrap();
        mgr.snapshot_restore(id, "backup").unwrap();
        assert_eq!(mgr.fs_read(id, "data", 128, None, None).unwrap().1.content, "backup");

        // A v0.5.4 snapshot stores just the public metadata. It still has the legacy size check.
        let old_meta = mgr.snapshot_list(id).unwrap().1.pop().unwrap();
        fs::write(snapshot.join("meta.json"), serde_json::to_vec(&old_meta).unwrap()).unwrap();
        mgr.fs_write(id, "data", b"live", false, true, None).unwrap();
        fs::write(&blob, b"").unwrap();
        reject();
        fs::write(blob, original).unwrap();
        mgr.snapshot_restore(id, "backup").unwrap();
        assert_eq!(mgr.fs_read(id, "data", 128, None, None).unwrap().1.content, "backup");
    }
}

#[test]
fn interrupted_restore_keeps_journal_until_recovery_is_possible() {
    use std::os::unix::fs::MetadataExt;

    let tmp = TempDir::new().unwrap();
    let ctx = make_ctx(&tmp, false);
    let mgr = SandboxManager::new(ctx.clone()).unwrap();
    let (cfg, _) = mgr.create(&default_create_args(None, false)).unwrap();
    let layout = SandboxLayout::new(&ctx, &cfg.id);
    let ws = layout.workspace_dir();
    let journal = layout.restore_txn_path();
    fs::write(ws.join("state"), "committed").unwrap();
    let old_ino = fs::metadata(&ws).unwrap().ino();
    let saved = tmp.path().join("saved");
    fs::rename(&ws, &saved).unwrap();
    fs::create_dir(&ws).unwrap();
    fs::write(ws.join("state"), "uncommitted").unwrap();
    let pending = ".rsbx_txn_commit_pending";
    fs::write(layout.root.join(pending), b"commit\n").unwrap();
    let record = serde_json::json!({
        "version": 2, "commit_pending_name": pending, "commit_done_name": ".rsbx_txn_commit_done",
        "dirs": [{"target_name": "workspace", "stage_name": ".rsbx_txn_stage_workspace",
            "bak_name": ".rsbx_txn_bak_workspace", "old_ino": old_ino,
            "new_ino": fs::metadata(&ws).unwrap().ino()}],
        "files": []
    });
    let mut unknown = record.clone();
    unknown["version"] = 3.into();
    for bytes in [b"{".to_vec(), serde_json::to_vec(&unknown).unwrap(), serde_json::to_vec(&record).unwrap()] {
        fs::write(&journal, &bytes).unwrap();
        assert!(mgr.fs_read(&cfg.id, "state", 128, None, None).is_err());
        assert_eq!(fs::read(&journal).unwrap(), bytes);
        assert!(layout.root.join(pending).exists());
    }
    fs::rename(saved, layout.root.join(".rsbx_txn_bak_workspace")).unwrap();
    assert_eq!(mgr.fs_read(&cfg.id, "state", 128, None, None).unwrap().1.content, "committed");
    assert!(!journal.exists());
}

#[test]
fn plain_and_encrypted_fs_patch_glob_grep_and_binary_mime() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(&tmp, encrypted);
        let mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (cfg, _) = mgr.create(&default_create_args(Some("ws1"), encrypted)).unwrap();
        let id = cfg.id;

        // Write UTF-8 source files + PNG binary artifact
        mgr.fs_write(
            &id,
            "/workspace/src/main.rs",
            b"fn greet() {\n    println!(\"hello world\");\n}\n",
            false,
            true,
            None,
        )
        .unwrap();
        mgr.fs_write(
            &id,
            "/workspace/src/lib.rs",
            b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
            false,
            true,
            None,
        )
        .unwrap();
        let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x01, 0x02];
        mgr.fs_write(&id, "/workspace/chart.png", &png_bytes, false, true, None)
            .unwrap();

        // Binary read returns base64 + detected image/png MIME
        let (_, img_read, _) = mgr.fs_read(&id, "/workspace/chart.png", 4096, None, None).unwrap();
        assert_eq!(img_read.encoding, "base64");
        assert_eq!(img_read.mime_type.as_deref(), Some("image/png"));

        // Glob matches **/*.rs cleanly (zero decryption on encrypted!)
        let (_, glob_out, _) = mgr
            .fs_glob(
                &id,
                &FsGlobOptions {
                    pattern: "**/*.rs".to_string(),
                    base_path: None,
                    include_dirs: false,
                    max_results: 50,
                },
            )
            .unwrap();
        let paths: Vec<&str> = glob_out.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["/workspace/src/lib.rs", "/workspace/src/main.rs"]);

        // Grep finds regex match and skips binary PNG automatically
        let (_, grep_out, _) = mgr
            .fs_grep(
                &id,
                &FsGrepOptions {
                    pattern: "fn [a-z]+\\(".to_string(),
                    fixed_strings: false,
                    case_insensitive: false,
                    base_path: None,
                    glob: Some("*.rs".to_string()),
                    context_before: 0,
                    context_after: 1,
                    max_matches: 20,
                    max_file_bytes: 1024 * 1024,
                },
            )
            .unwrap();
        assert_eq!(grep_out.matches.len(), 2);
        assert_eq!(grep_out.matches[0].path, "/workspace/src/lib.rs");
        assert_eq!(grep_out.matches[1].path, "/workspace/src/main.rs");

        // Dry-run patch previews changes without modifying disk
        let patch_spec = FsPatchSpec::SearchReplace {
            edits: vec![SearchReplaceEdit {
                old_string: "hello world".to_string(),
                new_string: "hello rsandbox".to_string(),
                replace_all: false,
                expected_occurrences: Some(1),
            }],
        };
        let (_, dry, _) = mgr
            .fs_patch(&id, "/workspace/src/main.rs", &patch_spec, true)
            .unwrap();
        assert!(dry.dry_run && !dry.applied);
        assert!(dry.diff_preview.contains("+    println!(\"hello rsandbox\");"));
        let (_, still_orig, _) = mgr
            .fs_read(&id, "/workspace/src/main.rs", 4096, None, None)
            .unwrap();
        assert!(still_orig.content.contains("hello world"));

        // Apply patch atomically
        let (_, applied, _) = mgr
            .fs_patch(&id, "/workspace/src/main.rs", &patch_spec, false)
            .unwrap();
        assert!(applied.applied && !applied.dry_run);
        let (_, updated, _) = mgr
            .fs_read(&id, "/workspace/src/main.rs", 4096, None, None)
            .unwrap();
        assert!(updated.content.contains("hello rsandbox"));

        // Conflict returns ErrorCode::PatchConflict and leaves file untouched
        let err = mgr
            .fs_patch(&id, "/workspace/src/main.rs", &patch_spec, false)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PatchConflict);

        // Zero host plaintext check for encrypted sandbox
        if encrypted {
            let layout = SandboxLayout::new(&ctx, &id);
            let raw_ct = fs::read(layout.workspace_dir().join("src/main.rs")).unwrap();
            assert!(!raw_ct.windows(14).any(|w| w == b"hello rsandbox"));
        }
    }
}

#[test]
fn fork_plain_encrypted_snapshot_and_keychain_isolation() {
    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(&tmp, encrypted);
        let mgr = SandboxManager::new(ctx.clone()).unwrap();
        let (parent_cfg, _) = mgr
            .create(&default_create_args(Some("parent"), encrypted))
            .unwrap();
        let parent_id = parent_cfg.id.clone();

        mgr.fs_write(
            &parent_id,
            "/workspace/state.txt",
            b"v1-baseline",
            false,
            true,
            None,
        )
        .unwrap();
        mgr.keychain_set(
            &parent_id,
            rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
            "API_TOKEN",
            "secret-parent-token",
        )
        .unwrap();
        mgr.snapshot_create(&parent_id, "snap_v1").unwrap();

        // Advance parent past snap_v1
        mgr.fs_write(
            &parent_id,
            "/workspace/state.txt",
            b"v2-live",
            false,
            true,
            None,
        )
        .unwrap();

        // 1) Live fork WITHOUT copy_keychain (default least-privilege)
        let (child_live, _) = mgr
            .fork(
                &parent_id,
                &ForkOptions {
                    name: Some("child_live".to_string()),
                    from_snapshot: None,
                    copy_keychain: false,
                    quota_bytes_override: None,
                },
            )
            .unwrap();
        assert_ne!(child_live.id, parent_id);
        let (_, child_read, _) = mgr
            .fs_read(&child_live.id, "/workspace/state.txt", 4096, None, None)
            .unwrap();
        assert_eq!(child_read.content, "v2-live");

        // Child does NOT inherit parent keychain by default
        let (_, child_kc, _) = mgr
            .keychain_get(
                &child_live.id,
                rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                "API_TOKEN",
            )
            .unwrap();
        assert!(child_kc.is_none());

        // Encrypted child MUST have a completely distinct wrapped DEK (never shares parent DEK)
        if encrypted {
            let p_enc = parent_cfg.encryption.as_ref().unwrap();
            let c_enc = child_live.encryption.as_ref().unwrap();
            assert_ne!(p_enc.wrapped_dek_b64, c_enc.wrapped_dek_b64);
            let child_layout = SandboxLayout::new(&ctx, &child_live.id);
            let raw_ct = fs::read(child_layout.workspace_dir().join("state.txt")).unwrap();
            assert!(!raw_ct.windows(7).any(|w| w == b"v2-live"));
        }

        // Mutating child must NOT mutate parent
        mgr.fs_write(
            &child_live.id,
            "/workspace/state.txt",
            b"child-diverged",
            false,
            true,
            None,
        )
        .unwrap();
        let (_, parent_still, _) = mgr
            .fs_read(&parent_id, "/workspace/state.txt", 4096, None, None)
            .unwrap();
        assert_eq!(parent_still.content, "v2-live");

        // 2) Fork from snapshot WITH copy_keychain = true
        let (child_snap, _) = mgr
            .fork(
                &parent_id,
                &ForkOptions {
                    name: Some("child_snap".to_string()),
                    from_snapshot: Some("snap_v1".to_string()),
                    copy_keychain: true,
                    quota_bytes_override: None,
                },
            )
            .unwrap();
        let (_, snap_read, _) = mgr
            .fs_read(&child_snap.id, "/workspace/state.txt", 4096, None, None)
            .unwrap();
        assert_eq!(snap_read.content, "v1-baseline");
        let (_, copied_kc, _) = mgr
            .keychain_get(
                &child_snap.id,
                rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH,
                "API_TOKEN",
            )
            .unwrap();
        assert_eq!(copied_kc.unwrap().value, "secret-parent-token");
    }
}

#[test]
fn test_phase2_snapshot_swap_recovery_concurrent_0000_fork_and_vfs_base_stats() {
    use rsandbox::config::{AppContext, SandboxConfig, StorageDriverKind, SyncMode};
    use rsandbox::storage::fork::{populate_fork_storage, resolve_fork_source};
    use rsandbox::storage::snapshot::{create_snapshot, restore_snapshot};
    use rsandbox::storage::vfs::prepare_vfs_rootfs;
    use rsandbox::storage::{SandboxLayout, swap_backup_path};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().to_path_buf(),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };

    // 1) ST-15: `restore_snapshot` recovers an interrupted `.snap1.rsbx_swap_bak` while holding `_snap_lock`!
    let layout = SandboxLayout::new(&ctx, "sbx_p2_snap_rec");
    layout.ensure_dirs().unwrap();
    let cfg = SandboxConfig {
        id: layout.id.clone(),
        name: None,
        image: "tiny".into(),
        image_digest: None,
        created_at: chrono::Utc::now(),
        writable_rootfs: false,
        sync_rootfs_upper: false,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Vfs,
        allow_cmds: None,
        env: Default::default(),
        limits: Default::default(),
        network_policy: Default::default(),
        cli_net_bindings: Default::default(),
        encryption: None,
        keychain_encryption: None,
        keychain_db: None,
    };
    layout.save_config(&cfg).unwrap();
    fs::write(layout.workspace_dir().join("hello.txt"), b"from-snap1").unwrap();
    create_snapshot(&layout, "snap1", false, false, None, None).unwrap();
    fs::write(layout.workspace_dir().join("hello.txt"), b"mutated-live").unwrap();

    // Simulate crash right after renaming `snap1 -> .snap1.rsbx_swap_bak`
    let snap_dir = layout.snapshots_dir().join("snap1");
    let bak_dir = swap_backup_path(&snap_dir);
    fs::rename(&snap_dir, &bak_dir).unwrap();
    assert!(!snap_dir.exists() && bak_dir.is_dir());

    restore_snapshot(&layout, "snap1", false, None, None).unwrap();
    assert_eq!(fs::read(layout.workspace_dir().join("hello.txt")).unwrap(), b"from-snap1");
    assert!(snap_dir.is_dir() && !bak_dir.exists());

    // 2) ST-10: Concurrent `fork --from-snapshot` on a snapshot containing `0000` dir & `0000` file
    //    must serialize restricted-mode traversal without `EACCES` races!
    let restricted_parent = SandboxLayout::new(&ctx, "sbx_p2_0000_parent");
    restricted_parent.ensure_dirs().unwrap();
    let mut rcfg = cfg.clone();
    rcfg.id = restricted_parent.id.clone();
    restricted_parent.save_config(&rcfg).unwrap();
    fs::create_dir_all(restricted_parent.workspace_dir().join("zdir")).unwrap();
    fs::write(restricted_parent.workspace_dir().join("zdir/zfile.txt"), b"restricted-payload").unwrap();
    create_snapshot(&restricted_parent, "snap_z", false, false, None, None).unwrap();
    // Apply 0000 permissions inside cached snapshot (as remote pull can materialize)
    let sz_dir = restricted_parent.snapshots_dir().join("snap_z/workspace/zdir");
    let sz_file = sz_dir.join("zfile.txt");
    // Re-save meta.json without `payload_sha256` after chmod so stats match while testing 0000 concurrent fork
    let raw_meta: serde_json::Value = serde_json::from_slice(&fs::read(restricted_parent.snapshots_dir().join("snap_z/meta.json")).unwrap()).unwrap();
    let mut no_hash = raw_meta.as_object().unwrap().clone();
    no_hash.remove("payload_sha256");
    fs::write(restricted_parent.snapshots_dir().join("snap_z/meta.json"), serde_json::to_vec(&no_hash).unwrap()).unwrap();
    fs::set_permissions(&sz_file, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&sz_dir, fs::Permissions::from_mode(0o000)).unwrap();

    let ctx_arc = Arc::new(ctx.clone());
    let mut handles = Vec::new();
    for i in 0..4 {
        let c = Arc::clone(&ctx_arc);
        handles.push(std::thread::spawn(move || {
            let p_layout = SandboxLayout::new(&c, "sbx_p2_0000_parent");
            let c_layout = SandboxLayout::new(&c, &format!("sbx_p2_0000_child_{i}"));
            c_layout.ensure_dirs().unwrap();
            let src = resolve_fork_source(&p_layout, Some("snap_z"), None, None).unwrap();
            populate_fork_storage(&p_layout, &src, false, None, &c_layout, None).unwrap();
            let cz_file = c_layout.workspace_dir().join("zdir/zfile.txt");
            assert_eq!(fs::read(&cz_file).unwrap(), b"restricted-payload");
        }));
    }
    for h in handles {
        h.join().expect("concurrent 0000 snapshot fork must not fail with EACCES");
    }
    // Source snapshot retains its original 0000 permissions after concurrent forks complete
    assert_eq!(fs::symlink_metadata(&sz_dir).unwrap().permissions().mode() & 0o777, 0o000);
    fs::set_permissions(&sz_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(fs::symlink_metadata(&sz_file).unwrap().permissions().mode() & 0o777, 0o000);
    fs::set_permissions(&sz_file, fs::Permissions::from_mode(0o600)).unwrap();

    // 3) ST-13: VFS writable_rootfs fork must preserve edits AND yield `.rsbx_vfs_base_stats.json`!
    let base_rootfs = tmp.path().join("base_rootfs");
    fs::create_dir_all(base_rootfs.join("etc")).unwrap();
    fs::write(base_rootfs.join("etc/base.conf"), b"base-v1").unwrap();

    let vfs_parent = SandboxLayout::new(&ctx, "sbx_p2_vfs_parent");
    vfs_parent.ensure_dirs().unwrap();
    let mut vcfg = cfg;
    vcfg.id = vfs_parent.id.clone();
    vcfg.writable_rootfs = true;
    vcfg.storage_driver = StorageDriverKind::Vfs;
    vfs_parent.save_config(&vcfg).unwrap();
    prepare_vfs_rootfs(&vfs_parent, &base_rootfs, true).unwrap();
    fs::write(vfs_parent.vfs_rootfs_dir().join("etc/custom.conf"), b"parent-vfs-edit").unwrap();

    let vfs_child = SandboxLayout::new(&ctx, "sbx_p2_vfs_child");
    vfs_child.ensure_dirs().unwrap();
    let mut ccfg = vcfg;
    ccfg.id = vfs_child.id.clone();
    vfs_child.save_config(&ccfg).unwrap();
    let src = resolve_fork_source(&vfs_parent, None, None, None).unwrap();
    populate_fork_storage(&vfs_parent, &src, true, None, &vfs_child, None).unwrap();
    prepare_vfs_rootfs(&vfs_child, &base_rootfs, true).unwrap();
    assert!(
        vfs_child.root.join(".rsbx_vfs_base_stats.json").is_file(),
        "forked VFS sandbox must have .rsbx_vfs_base_stats.json after prepare_vfs_rootfs"
    );
    assert_eq!(
        fs::read(vfs_child.vfs_rootfs_dir().join("etc/custom.conf")).unwrap(),
        b"parent-vfs-edit"
    );
}
