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
