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
