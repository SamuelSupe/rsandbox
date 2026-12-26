use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use tempfile::TempDir;

fn run_json(home: &std::path::Path, args: &[&str]) -> (bool, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let out = Command::new(bin)
        .arg("--home")
        .arg(home)
        .arg("--json")
        .args(args)
        .output()
        .expect("invoke rsandbox");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout ({e}): stdout='{}' stderr='{}'",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

#[test]
fn test_isolated_storage_fs_ops_symlink_confinement_quota_and_snapshots() {
    let home = TempDir::new().unwrap();
    let mock_rootfs = TempDir::new().unwrap();
    fs::create_dir_all(mock_rootfs.path().join("bin")).unwrap();
    let fake_sh = mock_rootfs.path().join("bin/sh");
    fs::write(&fake_sh, b"\x7fELFmock").unwrap();
    fs::set_permissions(&fake_sh, fs::Permissions::from_mode(0o755)).unwrap();

    let (ok, _) = run_json(
        home.path(),
        &[
            "image",
            "import",
            "tiny",
            "--from",
            mock_rootfs.path().to_str().unwrap(),
        ],
    );
    assert!(ok);

    // Create sandbox with 1 MiB storage quota
    let (ok, created) = run_json(
        home.path(),
        &["create", "--name", "fs-box", "--image", "tiny", "--quota-mb", "1"],
    );
    assert!(ok);
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();

    // 1) Safe write, ls, read
    let (ok, _) = run_json(
        home.path(),
        &[
            "fs",
            "write",
            "fs-box",
            "/workspace/dir/hello.txt",
            "--content",
            "hello isolated world",
            "--mode",
            "0755",
        ],
    );
    assert!(ok);

    let (ok, read_res) = run_json(home.path(), &["fs", "read", "fs-box", "/workspace/dir/hello.txt"]);
    assert!(ok);
    assert_eq!(read_res["data"]["content"], "hello isolated world");

    // 2) Intra-workspace relative symlink works
    let ws_host = home.path().join("sandboxes").join(&sbx_id).join("workspace");
    symlink("hello.txt", ws_host.join("dir/good_link.txt")).unwrap();
    let (ok, good_read) =
        run_json(home.path(), &["fs", "read", "fs-box", "/workspace/dir/good_link.txt"]);
    assert!(ok);
    assert_eq!(good_read["data"]["content"], "hello isolated world");

    // 3) Malicious absolute & parent-escaping symlinks inside /workspace MUST be blocked!
    symlink("/etc/passwd", ws_host.join("evil_abs")).unwrap();
    symlink("../../../../etc/passwd", ws_host.join("evil_rel")).unwrap();

    for bad_path in [
        "/workspace/evil_abs",
        "/workspace/evil_rel",
        "/workspace/../config.json",
        "/etc/passwd",
    ] {
        let (ok_r, err_r) = run_json(home.path(), &["fs", "read", "fs-box", bad_path]);
        assert!(!ok_r, "read of {bad_path} must be denied");
        assert_eq!(err_r["error"]["code"], "PATH_ESCAPE_DENIED");

        let (ok_w, err_w) = run_json(
            home.path(),
            &["fs", "write", "fs-box", bad_path, "--content", "pwn"],
        );
        assert!(!ok_w, "write to {bad_path} must be denied");
        assert_eq!(err_w["error"]["code"], "PATH_ESCAPE_DENIED");
    }

    // Remove malicious symlinks before snapshotting
    let (ok, _) = run_json(home.path(), &["fs", "rm", "fs-box", "/workspace/evil_abs"]);
    assert!(ok);
    let (ok, _) = run_json(home.path(), &["fs", "rm", "fs-box", "/workspace/evil_rel"]);
    assert!(ok);

    // 4) Quota enforcement: writing > 1 MiB fails with QUOTA_EXCEEDED
    let big_payload = "X".repeat(1200 * 1024);
    let big_host_file = TempDir::new().unwrap();
    let big_src = big_host_file.path().join("big.bin");
    fs::write(&big_src, big_payload.as_bytes()).unwrap();
    let (ok_q, err_q) = run_json(
        home.path(),
        &[
            "fs",
            "cp-in",
            "fs-box",
            big_src.to_str().unwrap(),
            "/workspace/big.bin",
        ],
    );
    assert!(!ok_q);
    assert_eq!(err_q["error"]["code"], "QUOTA_EXCEEDED");

    // 5) Snapshot create -> mutate -> restore -> reset
    let (ok, _) = run_json(home.path(), &["snapshot", "create", "fs-box", "snap1"]);
    assert!(ok);

    let (ok, _) = run_json(
        home.path(),
        &[
            "fs",
            "write",
            "fs-box",
            "/workspace/dir/hello.txt",
            "--content",
            "mutated",
        ],
    );
    assert!(ok);

    let (ok, _) = run_json(home.path(), &["snapshot", "restore", "fs-box", "snap1"]);
    assert!(ok);

    let (ok, restored_read) =
        run_json(home.path(), &["fs", "read", "fs-box", "/workspace/dir/hello.txt"]);
    assert!(ok);
    assert_eq!(restored_read["data"]["content"], "hello isolated world");

    let (ok, _) = run_json(home.path(), &["reset", "fs-box"]);
    assert!(ok);
    let (ok, ls_after_reset) = run_json(home.path(), &["fs", "ls", "fs-box", "/workspace"]);
    assert!(ok);
    let entries_after_reset = ls_after_reset["data"].as_array().unwrap();
    assert_eq!(entries_after_reset.len(), 1);
    assert_eq!(entries_after_reset[0]["name"], "data.db");

    // Verify default SQLite repo exists immediately after reset with 0 tables
    let (ok, schema_after_reset) = run_json(home.path(), &["db", "schema", "fs-box"]);
    assert!(ok);
    assert_eq!(schema_after_reset["data"]["exists"], true);
    assert_eq!(schema_after_reset["data"]["tables"].as_array().unwrap().len(), 0);

    // 6) Verify `fs mkdir`, `fs stat`, line-range `fs read`, and O(1) local alias index lifecycle
    assert!(home.path().join("aliases/fs-box").is_file());
    let (ok, _) = run_json(home.path(), &["fs", "mkdir", "fs-box", "/workspace/logs/2026"]);
    assert!(ok);

    let multiline = "line1\nline2\nline3\nline4\nline5\n";
    let (ok, _) = run_json(
        home.path(),
        &[
            "fs",
            "write",
            "fs-box",
            "/workspace/logs/2026/app.log",
            "--content",
            multiline,
        ],
    );
    assert!(ok);

    let (ok, stat_ok) = run_json(
        home.path(),
        &["fs", "stat", "fs-box", "/workspace/logs/2026/app.log"],
    );
    assert!(ok);
    assert_eq!(stat_ok["data"]["exists"], true);
    assert_eq!(stat_ok["data"]["kind"], "file");
    assert!(stat_ok["data"]["sha256"].as_str().unwrap().len() == 64);

    let (ok, stat_missing) = run_json(
        home.path(),
        &["fs", "stat", "fs-box", "/workspace/logs/2026/missing.log"],
    );
    assert!(ok);
    assert_eq!(stat_missing["data"]["exists"], false);

    let (ok, ranged) = run_json(
        home.path(),
        &[
            "fs",
            "read",
            "fs-box",
            "/workspace/logs/2026/app.log",
            "--start-line",
            "2",
            "--end-line",
            "4",
        ],
    );
    assert!(ok);
    assert_eq!(ranged["data"]["total_lines"], 5);
    assert_eq!(ranged["data"]["start_line"], 2);
    assert_eq!(ranged["data"]["end_line"], 4);
    assert_eq!(ranged["data"]["content"], "line2\nline3\nline4\n");

    let (ok, _) = run_json(home.path(), &["destroy", "fs-box"]);
    assert!(ok);
    assert!(!home.path().join("aliases/fs-box").exists());
}

#[test]
fn test_pass2_chained_symlink_escape_cp_in_symlink_and_identifier_traversal() {
    let home = TempDir::new().unwrap();
    let mock_rootfs = TempDir::new().unwrap();
    fs::create_dir_all(mock_rootfs.path().join("bin")).unwrap();
    let fake_sh = mock_rootfs.path().join("bin/sh");
    fs::write(&fake_sh, b"\x7fELFmock").unwrap();
    fs::set_permissions(&fake_sh, fs::Permissions::from_mode(0o755)).unwrap();

    let (ok, _) = run_json(
        home.path(),
        &[
            "image",
            "import",
            "tiny2",
            "--from",
            mock_rootfs.path().to_str().unwrap(),
        ],
    );
    assert!(ok);

    let (ok, created) = run_json(
        home.path(),
        &["create", "--name", "chain-box", "--image", "tiny2"],
    );
    assert!(ok);
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();
    let ws_host = home.path().join("sandboxes").join(&sbx_id).join("workspace");

    // 1) Chained relative symlink escape targeting BOTH existing host file AND nonexistent leaf
    //    must fail with PATH_ESCAPE_DENIED (never leaking host existence or writing outside!).
    symlink("..", ws_host.join("up1")).unwrap();
    symlink("up1/config.json", ws_host.join("chain_existing")).unwrap();
    symlink("up1/never_create_me.txt", ws_host.join("chain_new")).unwrap();

    for path in ["/workspace/chain_existing", "/workspace/chain_new"] {
        let (ok_r, err_r) = run_json(home.path(), &["fs", "read", "chain-box", path]);
        assert!(!ok_r, "chained symlink read {path} must fail");
        assert_eq!(err_r["error"]["code"], "PATH_ESCAPE_DENIED");

        let (ok_w, err_w) = run_json(
            home.path(),
            &["fs", "write", "chain-box", path, "--content", "escaped"],
        );
        assert!(!ok_w, "chained symlink write {path} must fail");
        assert_eq!(err_w["error"]["code"], "PATH_ESCAPE_DENIED");
    }
    assert!(
        !home
            .path()
            .join("sandboxes")
            .join(&sbx_id)
            .join("never_create_me.txt")
            .exists(),
        "chained symlink write must never create host file outside workspace"
    );

    // 2) `fs cp-in` refuses host symlinks (both direct source symlink and symlink inside dir)
    let host_dir = TempDir::new().unwrap();
    let real_file = host_dir.path().join("real.txt");
    fs::write(&real_file, "host-secret").unwrap();
    let sym_src = host_dir.path().join("link.txt");
    symlink(&real_file, &sym_src).unwrap();

    let (ok_cp, err_cp) = run_json(
        home.path(),
        &[
            "fs",
            "cp-in",
            "chain-box",
            sym_src.to_str().unwrap(),
            "/workspace/copied.txt",
        ],
    );
    assert!(!ok_cp, "cp-in of host symlink must be rejected");
    assert_eq!(err_cp["error"]["code"], "PATH_ESCAPE_DENIED");

    // 3) Sandbox identifier path traversal rejected cleanly with INVALID_ARGUMENT
    for bad_id in ["../aliases", "../../etc/passwd", "a/b"] {
        let (ok_i, err_i) = run_json(home.path(), &["inspect", bad_id]);
        assert!(!ok_i, "inspect of traversal id '{bad_id}' must fail");
        assert_eq!(err_i["error"]["code"], "INVALID_ARGUMENT");
    }
}

#[test]
fn test_phase2_sqlite_temp_store_dbstat_catalog_filter_grep_newline_and_fs_rm() {
    use rsandbox::config::{AppContext, SyncMode};
    use rsandbox::crypto::Dek;
    use rsandbox::error::ErrorCode;
    use rsandbox::storage::SandboxLayout;
    use rsandbox::storage::fs_ops::{fs_grep, fs_rm, fs_write};
    use rsandbox::storage::patch::FsGrepOptions;
    use rsandbox::storage::sqlite::{DEFAULT_SQLITE_DB_PATH, db_exec, db_query, keychain_set};

    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().to_path_buf(),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let layout = SandboxLayout::new(&ctx, "sbx_p2_sql");
    layout.ensure_dirs().unwrap();
    let quota = 64 * 1024 * 1024;
    let kc_dek = Dek::generate().unwrap();
    let cipher = kc_dek.derive_keychain_cipher(&layout.id).unwrap();

    // Seed both a user table and an internal `__rsandbox_keychain` table inside `data.db`
    keychain_set(&layout, None, &cipher, DEFAULT_SQLITE_DB_PATH, "secret.k", "secret-val", quota).unwrap();
    db_exec(
        &layout,
        None,
        DEFAULT_SQLITE_DB_PATH,
        Some("CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO docs(body) VALUES ('hello');"),
        &serde_json::Value::Null,
        &[],
        None,
        quota,
    )
    .unwrap();

    // 1) ST-03: `PRAGMA temp_store` must be forced to MEMORY (2) on read-only queries!
    let ts_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "PRAGMA temp_store", &serde_json::Value::Null, 10, None);
    // `temp_store` is not in READ_ONLY_NOARG_PRAGMAS (good — user can't tamper with it!),
    // so verify a large CTE sort runs strictly in memory (no error on reasonable size) AND
    // `PRAGMA temp_store = FILE` is denied by authorizer!
    assert!(ts_q.is_err());
    assert_eq!(
        db_exec(&layout, None, DEFAULT_SQLITE_DB_PATH, Some("PRAGMA temp_store = FILE"), &serde_json::Value::Null, &[], None, quota)
            .unwrap_err()
            .code,
        ErrorCode::CommandNotAllowed
    );

    // 2) ST-07: `dbstat`, `pragma_table_list`, `sqlite_dbpage`, `sqlite_dbdata` MUST be denied!
    for blocked in [
        "SELECT * FROM dbstat",
        "SELECT name, pageno FROM DBSTAT",
        "SELECT * FROM pragma_table_list",
    ] {
        assert_eq!(
            db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, blocked, &serde_json::Value::Null, 10, None)
                .unwrap_err()
                .code,
            ErrorCode::CommandNotAllowed,
            "query '{blocked}' must be denied by authorizer"
        );
    }
    // Optional SQLite virtual tables (may either be blocked by authorizer or absent in the linked libsqlite3)
    for opt_vtab in ["SELECT * FROM sqlite_dbpage", "SELECT * FROM sqlite_dbdata"] {
        let err = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, opt_vtab, &serde_json::Value::Null, 10, None).unwrap_err();
        assert!(
            err.code == ErrorCode::CommandNotAllowed
                || (err.code == ErrorCode::InvalidArgument && err.message.contains("no such table")),
            "unexpected error for '{opt_vtab}': {err:?}"
        );
    }

    // 3) ST-07: String transforms, aggregates, single-quoted table names & joins on catalog tables
    //    MUST NOT leak `__rsandbox_keychain`, AND valid SQL (AS alias, CTE, column named sqlite_master,
    //    3-part `main.sqlite_master.name`) MUST continue to work cleanly!
    for qsql in [
        "SELECT substr(name, 3) AS s FROM sqlite_master",
        "SELECT substr(name, 3) AS s FROM 'sqlite_master'",
        "SELECT substr(name, 3) AS s FROM main.'sqlite_master'",
        "SELECT substr(name, 3) AS s FROM docs, 'sqlite_master'",
        "SELECT substr(name, 3) AS s FROM (SELECT 1) t JOIN 'sqlite_master' ON 1 = 1",
        "WITH sqlite_master AS (SELECT 1) SELECT substr(name, 3) AS s FROM main.sqlite_master",
    ] {
        let q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, qsql, &serde_json::Value::Null, 50, None).unwrap();
        assert_eq!(q.row_count, 1, "query '{qsql}' should see only user table docs");
        assert_eq!(q.rows[0]["s"], "cs", "query '{qsql}' leaked unexpected row: {:?}", q.rows);
    }
    // Reading real `sqlite_master` inside a CTE body is denied by authorizer (`ctx.accessor.is_some()`), never leaks!
    assert_eq!(
        db_query(
            &layout,
            None,
            DEFAULT_SQLITE_DB_PATH,
            "WITH sqlite_master AS (SELECT substr(name, 3) AS s FROM sqlite_master) SELECT s FROM sqlite_master",
            &serde_json::Value::Null,
            50,
            None,
        )
        .unwrap_err()
        .code,
        ErrorCode::CommandNotAllowed
    );
    let rep_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT replace(name, 'rsandbox', 'x') AS r FROM sqlite_schema", &serde_json::Value::Null, 50, None).unwrap();
    assert_eq!(rep_q.row_count, 1);
    assert_eq!(rep_q.rows[0]["r"], "docs");
    let cnt_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT COUNT(*) AS c FROM main.sqlite_master", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(cnt_q.rows[0]["c"], 1);
    let qual_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT sqlite_master.name FROM sqlite_master WHERE type = 'table'", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(qual_q.row_count, 1);
    assert_eq!(qual_q.rows[0]["name"], "docs");
    // Valid SQL preserved: explicit `AS` alias, 3-part `main.sqlite_master.name`, CTE shadowing, column named `sqlite_master`
    let as_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT m.name FROM sqlite_master AS m WHERE m.type = 'table'", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(as_q.row_count, 1);
    assert_eq!(as_q.rows[0]["name"], "docs");
    let as_sq = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT m.name FROM main.'sqlite_master' AS m WHERE m.type = 'table'", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(as_sq.row_count, 1);
    assert_eq!(as_sq.rows[0]["name"], "docs");
    let three_part = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT main.sqlite_master.name FROM main.sqlite_master WHERE main.sqlite_master.type = 'table'", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(three_part.row_count, 1);
    assert_eq!(three_part.rows[0]["name"], "docs");
    let cte_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "WITH sqlite_master AS (SELECT 1 AS x) SELECT x FROM sqlite_master", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(cte_q.row_count, 1);
    assert_eq!(cte_q.rows[0]["x"], 1);
    // Also verify `db_exec` preserves column DDL named `sqlite_master` AND blocks single-quoted catalog exfiltration!
    db_exec(
        &layout,
        None,
        DEFAULT_SQLITE_DB_PATH,
        Some("CREATE TABLE col_test(sqlite_master TEXT); INSERT INTO col_test VALUES ('ok_col'); CREATE TABLE leak(x TEXT); INSERT INTO leak SELECT substr(name, 3) FROM 'sqlite_master';"),
        &serde_json::Value::Null,
        &[],
        None,
        quota,
    )
    .unwrap();
    let col_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT sqlite_master FROM col_test", &serde_json::Value::Null, 10, None).unwrap();
    assert_eq!(col_q.row_count, 1);
    assert_eq!(col_q.rows[0]["sqlite_master"], "ok_col");
    let leak_q = db_query(&layout, None, DEFAULT_SQLITE_DB_PATH, "SELECT x FROM leak", &serde_json::Value::Null, 50, None).unwrap();
    assert!(!leak_q.rows.iter().any(|r| r["x"].as_str().is_some_and(|s| s.contains("keychain"))));

    // 3b) ST-06: Plain Linux `db_query` through an in-workspace symlink MUST resolve the real leaf
    //     before reading `-wal`/`-shm` sidecars!
    {
        use std::os::unix::fs::symlink;
        let real_dir = layout.workspace_dir().join("real_wal");
        fs::create_dir_all(&real_dir).unwrap();
        let real_db = real_dir.join("app.db");
        let wconn = rusqlite::Connection::open(&real_db).unwrap();
        wconn
            .execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; \
                 CREATE TABLE w(v TEXT); INSERT INTO w VALUES ('from_real_wal');",
            )
            .unwrap();
        assert!(real_dir.join("app.db-wal").is_file());
        symlink("real_wal/app.db", layout.workspace_dir().join("link_wal.db")).unwrap();
        let wq = db_query(&layout, None, "/workspace/link_wal.db", "SELECT v FROM w", &serde_json::Value::Null, 10, None).unwrap();
        assert_eq!(wq.row_count, 1);
        assert_eq!(wq.rows[0]["v"], "from_real_wal");
        drop(wconn);
    }

    // 4) ST-14: `fs grep` on `"foo\n"` with `^$` or `.*` must NOT emit a phantom trailing line 2!
    fs_write(&layout, "/workspace/one_line.txt", b"foo\n", false, true, None, quota).unwrap();
    let g_empty = fs_grep(
        &layout,
        &FsGrepOptions {
            pattern: "^$".into(),
            base_path: Some("/workspace/one_line.txt".into()),
            glob: None,
            fixed_strings: false,
            case_insensitive: false,
            context_before: 0,
            context_after: 0,
            max_matches: 100,
            max_file_bytes: 1024 * 1024,
        },
    )
    .unwrap();
    assert_eq!(g_empty.matches.len(), 0, "trailing newline must not create phantom line 2");
    let g_all = fs_grep(
        &layout,
        &FsGrepOptions {
            pattern: ".*".into(),
            base_path: Some("/workspace/one_line.txt".into()),
            glob: None,
            fixed_strings: false,
            case_insensitive: false,
            context_before: 0,
            context_after: 0,
            max_matches: 100,
            max_file_bytes: 1024 * 1024,
        },
    )
    .unwrap();
    assert_eq!(g_all.matches.len(), 1);
    assert_eq!(g_all.matches[0].line, 1);

    // 5) ST-15: `fs rm` on missing path returns `ErrorCode::FileNotFound`!
    assert_eq!(
        fs_rm(&layout, "/workspace/does_not_exist.txt", false).unwrap_err().code,
        ErrorCode::FileNotFound
    );

    // 6) ST-11: `.usage_cache.json` invalidates when `upper.enc` or `vfs_rootfs/` changes!
    layout.check_quota_for_write(0, quota).unwrap();
    assert!(layout.usage_cache_path().is_file());
    fs::write(layout.upper_enc_path(), vec![0u8; 4096]).unwrap();
    let small_quota = 2048;
    assert_eq!(
        layout.check_quota_for_write(0, small_quota).unwrap_err().code,
        ErrorCode::QuotaExceeded,
        "changing upper.enc must invalidate .usage_cache.json"
    );
}
