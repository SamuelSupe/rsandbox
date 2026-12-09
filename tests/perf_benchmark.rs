//! Reproducible release-mode performance benchmarks (`cargo test --release --test perf_benchmark -- --ignored --nocapture`).
use rsandbox::config::{
    AppContext, NetworkPolicy, ResourceLimits, SandboxConfig, StorageDriverKind, SyncMode,
};
use rsandbox::crypto::{Dek, decrypt_bytes, encrypt_bytes, file_domain_aad};
use rsandbox::image::force_remove_dir_all;
use rsandbox::runtime::SandboxManager;
use rsandbox::storage::SandboxLayout;
use rsandbox::storage::encrypted_ws::{
    enc_fs_grep, enc_fs_write, flush_tmpfs_to_encrypted_dir, populate_tmpfs_from_encrypted_dir,
};
use rsandbox::storage::fs_ops::{fs_grep, fs_write};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox::storage::object_store::sync::{
    CachedFileStat, LocalSyncState, ManifestEntry, WorkspaceManifest,
};
use rsandbox::storage::patch::FsGrepOptions;
use rsandbox::storage::sqlite::{db_exec, init_sqlite_db_if_missing};
use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;
use tempfile::TempDir;

fn make_ctx(home: std::path::PathBuf, sync_mode: SyncMode) -> AppContext {
    AppContext {
        home_dir: home,
        sync_mode,
        object_store_cfg: None,
        master_kek: None,
    }
}

fn make_cfg(id: &str) -> SandboxConfig {
    SandboxConfig {
        id: id.into(),
        name: None,
        image: "default".into(),
        image_digest: None,
        created_at: chrono::Utc::now(),
        writable_rootfs: false,
        sync_rootfs_upper: false,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Vfs,
        allow_cmds: None,
        env: BTreeMap::new(),
        limits: ResourceLimits::default(),
        network_policy: NetworkPolicy::Isolated,
        cli_net_bindings: BTreeMap::new(),
        encryption: None,
        keychain_encryption: None,
        keychain_db: None,
    }
}

#[test]
#[ignore]
fn bench_all_core() {
    println!("=== RSANDBOX CORE BENCHMARKS (release) ===");

    // 1. Encrypted SQLite init_sqlite_db_if_missing on existing 8 MiB DB (50 iterations)
    {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(tmp.path().to_path_buf(), SyncMode::Off);
        let layout = SandboxLayout::new(&ctx, "bench_enc_db");
        layout.ensure_dirs().unwrap();
        let dek = Dek::generate().unwrap();
        let quota = 256 * 1024 * 1024;
        db_exec(
            &layout,
            Some(&dek),
            "/workspace/data.db",
            Some("CREATE TABLE kv(k INTEGER PRIMARY KEY, v BLOB);"),
            &serde_json::Value::Null,
            &[],
            None,
            quota,
        )
        .unwrap();
        let mut stmts = Vec::new();
        for i in 0..256 {
            stmts.push(rsandbox::storage::sqlite::SqliteStatementInput {
                sql: format!("INSERT INTO kv VALUES ({i}, zeroblob(32768));"),
                params: serde_json::Value::Null,
            });
        }
        db_exec(
            &layout,
            Some(&dek),
            "/workspace/data.db",
            None,
            &serde_json::Value::Null,
            &stmts,
            None,
            quota,
        )
        .unwrap();

        let t0 = Instant::now();
        for _ in 0..50 {
            let created =
                init_sqlite_db_if_missing(&layout, Some(&dek), "/workspace/data.db", quota)
                    .unwrap();
            assert!(!created);
        }
        let elapsed = t0.elapsed();
        println!(
            "1. enc_init_sqlite_db_if_missing (50x on 8MiB DB): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 50.0
        );
    }

    // 2. Plain fs_write quota walk O(N^2) with 3,000 existing files (200 writes)
    {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(tmp.path().to_path_buf(), SyncMode::Off);
        let layout = SandboxLayout::new(&ctx, "bench_quota");
        layout.ensure_dirs().unwrap();
        layout.save_config(&make_cfg("bench_quota")).unwrap();
        let ws = layout.workspace_dir();
        for d in 0..30 {
            let sub = ws.join(format!("dir_{d:02}"));
            fs::create_dir_all(&sub).unwrap();
            for f in 0..100 {
                fs::write(sub.join(format!("f_{f:03}.txt")), b"payload-0123456789").unwrap();
            }
        }
        let quota = 512 * 1024 * 1024;
        let t0 = Instant::now();
        for i in 0..200 {
            fs_write(
                &layout,
                &format!("/workspace/write_{i}.txt"),
                b"hello world updated content",
                false,
                false,
                None,
                quota,
            )
            .unwrap();
        }
        let elapsed = t0.elapsed();
        println!(
            "2. plain_fs_write_with_3000_files (200 writes): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 200.0
        );
    }

    // 3. SandboxManager::fs_read with 5,000-entry .sync_state.json (200 reads)
    {
        let tmp = TempDir::new().unwrap();
        let mock_img = TempDir::new().unwrap();
        fs::create_dir_all(mock_img.path().join("bin")).unwrap();
        fs::write(mock_img.path().join("bin/sh"), b"\x7fELFmock").unwrap();
        let ctx = make_ctx(tmp.path().to_path_buf(), SyncMode::Manual);
        rsandbox::image::import::import_image(&ctx, "default", mock_img.path(), true, None)
            .unwrap();
        let layout = SandboxLayout::new(&ctx, "bench_sync_meta");
        layout.ensure_dirs().unwrap();
        layout.save_config(&make_cfg("bench_sync_meta")).unwrap();
        fs::write(layout.workspace_dir().join("target.txt"), b"hello world\n").unwrap();

        let mut entries = BTreeMap::new();
        let mut file_cache = BTreeMap::new();
        for i in 0..5000 {
            let k = format!("src/mod_{:02}/file_{:04}.rs", i / 100, i);
            entries.insert(
                k.clone(),
                ManifestEntry::File {
                    size: 1234,
                    sha256: "a".repeat(64),
                    mode: 0o644,
                },
            );
            file_cache.insert(
                k,
                CachedFileStat {
                    size: 1234,
                    mtime_sec: 1700000000,
                    mtime_nsec: 0,
                    mode: 0o644,
                    ino: i as u64 + 1,
                    ctime_sec: 1700000000,
                    ctime_nsec: 0,
                    cached_at_sec: 1700000000,
                    cached_at_nsec: 0,
                    sha256: "a".repeat(64),
                },
            );
        }
        let state = LocalSyncState {
            synced_revision: 42,
            manifest: WorkspaceManifest {
                sandbox_id: "bench_sync_meta".into(),
                revision: 42,
                lease_epoch: Some(1),
                updated_at: chrono::Utc::now(),
                immutable_objects: true,
                mirror_pending: false,
                volume_write: None,
                owner: None,
                config_sha256: "b".repeat(64),
                sealed_bins_sha256: None,
                upper_sha256: None,
                encrypted: false,
                ciphertext_manifest_b64: None,
                entries,
                blob_gens: Default::default(),
            },
            file_cache,
        };
        fs::write(
            layout.sync_state_path(),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();

        let mgr = SandboxManager::new(ctx).unwrap();
        let t0 = Instant::now();
        for _ in 0..200 {
            let (_id, out, rev) = mgr
                .fs_read("bench_sync_meta", "/workspace/target.txt", 4096, None, None)
                .unwrap();
            assert_eq!(out.content, "hello world\n");
            assert_eq!(rev, Some(42));
        }
        let elapsed = t0.elapsed();
        println!(
            "3. manager_fs_read_with_5000_sync_state (200 reads): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 200.0
        );
    }

    // 4. Encrypted workspace flush: 2,000 files, modify 1 file in tmpfs (10 flushes)
    {
        let tmp = TempDir::new().unwrap();
        let ct_root = tmp.path().join("ct");
        let idx_path = tmp.path().join(".encrypted_index.json");
        let tmpfs = tmp.path().join("tmpfs");
        fs::create_dir_all(&ct_root).unwrap();
        fs::create_dir_all(&tmpfs).unwrap();
        let dek = Dek::generate().unwrap();
        for d in 0..20 {
            let sub = tmpfs.join(format!("d_{d:02}"));
            fs::create_dir_all(&sub).unwrap();
            for f in 0..100 {
                fs::write(sub.join(format!("f_{f:03}.txt")), b"unchanged content").unwrap();
            }
        }
        let empty = rsandbox::storage::encrypted_ws::EncryptedWorkspaceIndex::default();
        flush_tmpfs_to_encrypted_dir("sbx_flush", &ct_root, &idx_path, &dek, &tmpfs, &empty)
            .unwrap();
        let tmpfs2 = tmp.path().join("tmpfs2");
        let prev =
            populate_tmpfs_from_encrypted_dir("sbx_flush", &ct_root, &idx_path, &dek, &tmpfs2)
                .unwrap();

        let t0 = Instant::now();
        for i in 0..10 {
            fs::write(tmpfs2.join("d_00/f_000.txt"), format!("changed-iter-{i}")).unwrap();
            flush_tmpfs_to_encrypted_dir("sbx_flush", &ct_root, &idx_path, &dek, &tmpfs2, &prev)
                .unwrap();
        }
        let elapsed = t0.elapsed();
        println!(
            "4. enc_ws_flush_1_of_2000_files (10 flushes): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 10.0
        );
    }

    // 5. LocalBucketStore::list prefix pruning (500 sandboxes x 20 objects = 10,000 objects, 20 lists)
    {
        let tmp = TempDir::new().unwrap();
        let store = LocalBucketStore::new(tmp.path().to_path_buf(), String::new()).unwrap();
        for s in 0..500 {
            let dir = tmp.path().join(format!("sandboxes/sbx_{s:04}/workspace"));
            fs::create_dir_all(&dir).unwrap();
            for f in 0..20 {
                fs::write(dir.join(format!("obj_{f:02}.dat")), b"x").unwrap();
            }
        }
        let t0 = Instant::now();
        for _ in 0..20 {
            let res = store.list("sandboxes/sbx_0250").unwrap();
            assert_eq!(res.len(), 20);
        }
        let elapsed = t0.elapsed();
        println!(
            "5. local_bucket_list_prefix_10k_objs (20 lists): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 20.0
        );
    }

    // 6. Plain & Encrypted fs_grep on 200 files x 50 KiB (10 MiB total, rare match)
    {
        let tmp = TempDir::new().unwrap();
        let ctx = make_ctx(tmp.path().to_path_buf(), SyncMode::Off);
        let layout = SandboxLayout::new(&ctx, "bench_grep");
        layout.ensure_dirs().unwrap();
        let ws = layout.workspace_dir();
        let mut big = String::with_capacity(50 * 1024);
        for line in 0..1000 {
            big.push_str(&format!(
                "line {line:04}: the quick brown fox jumps over the lazy dog\n"
            ));
        }
        for i in 0..200 {
            let content = if i == 199 {
                format!("{big}UNIQUE_NEEDLE_XYZ_987654321\n")
            } else {
                big.clone()
            };
            fs::write(ws.join(format!("f_{i:03}.txt")), content).unwrap();
        }
        let opts = FsGrepOptions {
            pattern: "UNIQUE_NEEDLE_XYZ_987654321".into(),
            fixed_strings: true,
            case_insensitive: false,
            base_path: None,
            glob: None,
            context_before: 1,
            context_after: 1,
            max_matches: 100,
            max_file_bytes: 2 * 1024 * 1024,
        };
        let t0 = Instant::now();
        for _ in 0..20 {
            let out = fs_grep(&layout, &opts).unwrap();
            assert_eq!(out.matches.len(), 1);
        }
        let elapsed = t0.elapsed();
        println!(
            "6a. plain_fs_grep_10MB_200files (20 runs): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 20.0
        );

        let layout_e = SandboxLayout::new(&ctx, "bench_enc_grep");
        layout_e.ensure_dirs().unwrap();
        let dek = Dek::generate().unwrap();
        let quota = 256 * 1024 * 1024;
        for i in 0..100 {
            let content = if i == 99 {
                format!("{big}UNIQUE_NEEDLE_XYZ_987654321\n")
            } else {
                big.clone()
            };
            enc_fs_write(
                &layout_e,
                &dek,
                &format!("/workspace/f_{i:03}.txt"),
                content.as_bytes(),
                false,
                false,
                None,
                quota,
            )
            .unwrap();
        }
        let t0 = Instant::now();
        for _ in 0..10 {
            let out = enc_fs_grep(&layout_e, &dek, &opts).unwrap();
            assert_eq!(out.matches.len(), 1);
        }
        let elapsed = t0.elapsed();
        println!(
            "6b. enc_fs_grep_5MB_100files (10 runs): {:.3} ms ({:.3} ms/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e3 / 10.0
        );
    }

    // 7. Crypto small blobs: 10,000 x 256B encrypt + decrypt
    {
        let dek = Dek::generate().unwrap();
        let aad = file_domain_aad("sbx_bench", "a/b.txt");
        let payload = [0x42u8; 256];
        let t0 = Instant::now();
        for _ in 0..10_000 {
            let ct = encrypt_bytes(&dek, &aad, &payload).unwrap();
            let pt = decrypt_bytes(&dek, &aad, &ct).unwrap();
            assert_eq!(pt.len(), 256);
        }
        let elapsed = t0.elapsed();
        println!(
            "7. crypto_small_256B_roundtrip (10,000 ops): {:.3} ms ({:.3} us/op)",
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e6 / 10_000.0
        );
    }

    // 8. force_remove_dir_all on 3,000-file tree (5 runs)
    {
        let mut total_ns = 0u128;
        for _ in 0..5 {
            let tmp = TempDir::new().unwrap();
            let target = tmp.path().join("tree");
            for d in 0..30 {
                let sub = target.join(format!("d_{d:02}"));
                fs::create_dir_all(&sub).unwrap();
                for f in 0..100 {
                    fs::write(sub.join(format!("f_{f:03}.txt")), b"x").unwrap();
                }
            }
            let t0 = Instant::now();
            force_remove_dir_all(&target).unwrap();
            total_ns += t0.elapsed().as_nanos();
        }
        println!(
            "8. force_remove_dir_all_3000_files (5 runs): {:.3} ms ({:.3} ms/op)",
            total_ns as f64 / 1e6,
            total_ns as f64 / 5e6
        );
    }
}
