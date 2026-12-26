use rsandbox::storage::object_store::s3::{aws_uri_encode, derive_sigv4_key, hmac_sha256};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

const TEST_ACCESS_KEY: &str = "AKIA_RSANDBOX_TEST";
const TEST_SECRET_KEY: &str = "secret_key_for_rsandbox_sigv4_verification";
const TEST_REGION: &str = "us-east-1";

/// In-memory S3 server that strictly verifies AWS Signature V4 (`AWS4-HMAC-SHA256`) on every request!
struct MockSigV4S3Server {
    addr: String,
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    reject_put_suffix: Arc<Mutex<Option<&'static str>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MockSigV4S3Server {
    fn start() -> Self {
        Self::with_conditional_delete(true)
    }

    fn with_conditional_delete(enforce: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = format!("http://{}", listener.local_addr().unwrap());
        let objects = Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let reject_put_suffix = Arc::new(Mutex::new(None));
        let reject = Arc::clone(&reject_put_suffix);
        let objs_clone = Arc::clone(&objects);
        let stop_clone = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        handle_s3_conn(stream, &objs_clone, &reject, enforce);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            objects,
            reject_put_suffix,
            stop,
            handle: Some(handle),
        }
    }

    fn get_raw_object(&self, bucket_and_key: &str) -> Option<Vec<u8>> {
        self.objects.lock().unwrap().get(bucket_and_key).cloned()
    }
}

impl Drop for MockSigV4S3Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_s3_conn(
    mut stream: TcpStream,
    objects: &Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    reject_put_suffix: &Mutex<Option<&str>>,
    enforce_delete: bool,
) {
    // BSD/macOS accepted sockets inherit O_NONBLOCK from the listener; restore blocking I/O.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0];
    let raw_target = parts[1];
    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_target, ""),
    };

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }

    // Verify AWS Signature V4 (`AWS4-HMAC-SHA256`) and payload hash!
    if !verify_sigv4(method, raw_path, raw_query, &headers, &body) {
        let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 15\r\nConnection: close\r\n\r\nSignatureDenied");
        return;
    }

    let decoded_key = percent_decode(raw_path.trim_start_matches('/'));

    match method {
        "PUT" => {
            let reject = reject_put_suffix
                .lock()
                .unwrap()
                .take_if(|key| decoded_key.ends_with(*key))
                .is_some();
            if reject {
                let _ = stream.write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            let etag = hex::encode(Sha256::digest(&body));
            let mut map = objects.lock().unwrap();
            let existing = map
                .get(&decoded_key)
                .map(|data| format!("\"{}\"", hex::encode(Sha256::digest(data))));
            if (headers.get("if-none-match").is_some_and(|v| v == "*") && existing.is_some())
                || headers
                    .get("if-match")
                    .is_some_and(|v| Some(v) != existing.as_ref())
            {
                let _ = stream.write_all(
                    b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            map.insert(decoded_key, body);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nETag: \"{etag}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        "GET" if raw_query.contains("list-type=2") => {
            let mut prefix_filter = String::new();
            for kv in raw_query.split('&') {
                if let Some(("prefix", v)) = kv.split_once('=') {
                    prefix_filter = percent_decode(v);
                }
            }
            let bucket_prefix = format!("{}/", decoded_key.trim_end_matches('/'));
            let full_filter = format!("{bucket_prefix}{prefix_filter}");

            let store = objects.lock().unwrap();
            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
            );
            for (k, v) in store.iter() {
                if k.starts_with(&full_filter)
                    && let Some(key_in_bucket) = k.strip_prefix(&bucket_prefix)
                {
                    let etag = hex::encode(Sha256::digest(v));
                    xml.push_str(&format!(
                        "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"{etag}\"</ETag></Contents>",
                        xml_escape(key_in_bucket),
                        v.len()
                    ));
                }
            }
            xml.push_str("</ListBucketResult>");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                xml.len(),
                xml
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        "GET" => {
            let store = objects.lock().unwrap();
            if let Some(data) = store.get(&decoded_key) {
                let etag = hex::encode(Sha256::digest(data));
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(data);
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        "HEAD" => {
            let store = objects.lock().unwrap();
            if let Some(data) = store.get(&decoded_key) {
                let etag = hex::encode(Sha256::digest(data));
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
            } else {
                let _ = stream.write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        }
        "DELETE" => {
            let mut map = objects.lock().unwrap();
            if enforce_delete
                && let Some(tag) = headers.get("if-match")
                && map
                    .get(&decoded_key)
                    .map(|b| hex::encode(Sha256::digest(b)))
                    .as_deref()
                    != Some(tag.trim_matches('"'))
            {
                let _ = stream.write_all(
                    b"HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                return;
            }
            map.remove(&decoded_key);
            let _ = stream.write_all(
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        _ => {}
    }
}

fn verify_sigv4(
    method: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(amz_date) = headers.get("x-amz-date") else {
        return false;
    };
    let Some(content_sha) = headers.get("x-amz-content-sha256") else {
        return false;
    };

    // Verify body SHA-256 matches `x-amz-content-sha256`
    let actual_body_sha = hex::encode(Sha256::digest(body));
    if content_sha != &actual_body_sha {
        return false;
    }

    let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
        return false;
    };
    let mut cred = "";
    let mut signed_hdrs = "";
    let mut sig = "";
    for part in rest.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("Credential=") {
            cred = v;
        } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
            signed_hdrs = v;
        } else if let Some(v) = p.strip_prefix("Signature=") {
            sig = v;
        }
    }

    let date_stamp = &amz_date[..8];
    let expected_cred = format!("{TEST_ACCESS_KEY}/{date_stamp}/{TEST_REGION}/s3/aws4_request");
    if cred != expected_cred {
        return false;
    }

    // Rebuild canonical query sorted
    let mut qmap = BTreeMap::new();
    if !raw_query.is_empty() {
        for kv in raw_query.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                qmap.insert(percent_decode(k), percent_decode(v));
            }
        }
    }
    let canonical_query = qmap
        .iter()
        .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
        .collect::<Vec<_>>()
        .join("&");

    let mut canonical_headers = String::new();
    for hname in signed_hdrs.split(';') {
        let Some(val) = headers.get(hname) else {
            return false;
        };
        canonical_headers.push_str(&format!("{hname}:{val}\n"));
    }

    let canonical_req =
        format!("{method}\n{raw_path}\n{canonical_query}\n{canonical_headers}\n{signed_hdrs}\n{content_sha}");
    let req_hash = hex::encode(Sha256::digest(canonical_req.as_bytes()));
    let scope = format!("{date_stamp}/{TEST_REGION}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
    let key = derive_sigv4_key(TEST_SECRET_KEY, date_stamp, TEST_REGION, "s3");
    let expected_sig = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));

    sig == expected_sig
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            )
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[test]
fn stale_delete_never_removes_the_current_object() {
    use rsandbox::error::ErrorCode;
    use rsandbox::storage::object_store::{build_object_store, parse_object_store_config};
    for enforce in [true, false] {
        let server = MockSigV4S3Server::with_conditional_delete(enforce);
        let config = parse_object_store_config(
            "s3://bucket/test",
            Some(server.addr.clone()),
            TEST_REGION.into(),
            Some(TEST_ACCESS_KEY.into()),
            Some(TEST_SECRET_KEY.into()),
            true,
        )
        .unwrap();
        let store = build_object_store(&config).unwrap();
        let old = store
            .put_conditional("data", b"old", None)
            .unwrap()
            .etag
            .unwrap();
        let current = store
            .put_conditional("data", b"new", Some(&old))
            .unwrap()
            .etag
            .unwrap();
        let error = store.delete_conditional("data", &old).unwrap_err();
        assert_eq!(
            error.code,
            if enforce {
                ErrorCode::SyncConflict
            } else {
                ErrorCode::ObjectStoreError
            }
        );
        assert_eq!(
            store.get("data").unwrap().as_deref(),
            Some(b"new".as_slice())
        );
        if enforce {
            store.delete_conditional("data", &current).unwrap();
            assert!(store.head("data").unwrap().is_none());
        }
    }
}

fn run_s3_cli(
    home: &std::path::Path,
    s3_endpoint: &str,
    args: &[&str],
) -> (bool, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let out = Command::new(bin)
        .arg("--home")
        .arg(home)
        .args(["--store-url", "s3://agent-bucket/prod-prefix"])
        .args(["--s3-endpoint", s3_endpoint])
        .args(["--s3-region", TEST_REGION])
        .args(["--s3-access-key", TEST_ACCESS_KEY])
        .args(["--s3-secret-key", TEST_SECRET_KEY])
        .arg("--json")
        .args(args)
        .output()
        .expect("run rsandbox with S3");
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "JSON parse failed ({e}): stdout='{}' stderr='{}'",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.success(), parsed)
}

#[test]
fn conditional_file_upload_refreshes_denied_signing_credentials() {
    use rsandbox::config::{S3ConnectionConfig, S3Credentials};
    use rsandbox::storage::object_store::{ObjectStore, s3::S3ObjectStore};

    let server = MockSigV4S3Server::start();
    let config = S3ConnectionConfig {
        bucket: "bucket".into(), prefix: String::new(), endpoint: Some(server.addr.clone()),
        region: TEST_REGION.into(), access_key: TEST_ACCESS_KEY.into(),
        secret_key: "retired signing key".into(), session_token: None, path_style: true,
    };
    let store = S3ObjectStore::new_with_credentials_provider(config, Some(Arc::new(|| {
        Ok(S3Credentials {
            access_key: TEST_ACCESS_KEY.into(), secret_key: TEST_SECRET_KEY.into(), session_token: None,
        })
    }))).unwrap();
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(b"rotated upload").unwrap();
    store.put_file_conditional("report", file.path(), None).unwrap();
    assert_eq!(server.get_raw_object("bucket/report").unwrap(), b"rotated upload");
    assert_eq!(
        store.put_file_conditional("report", file.path(), None).unwrap_err().code,
        rsandbox::error::ErrorCode::SyncConflict
    );
}

#[test]
fn test_s3_sigv4_1_to_1_plain_mapping_evict_and_cross_node_hydration() {
    let s3 = MockSigV4S3Server::start();
    let node_a = TempDir::new().unwrap();
    let node_b = TempDir::new().unwrap();

    // Prepare a minimal rootfs & import on Node A (auto-pushed to S3!)
    let src_rootfs = TempDir::new().unwrap();
    fs::create_dir_all(src_rootfs.path().join("usr/local/bin")).unwrap();
    let tool = src_rootfs.path().join("usr/local/bin/my-cli");
    fs::write(&tool, b"\x7fELFtestbinary").unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();

    let (ok, _) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "image",
            "import",
            "base-v1",
            "--from",
            src_rootfs.path().to_str().unwrap(),
        ],
    );
    assert!(ok);

    // Create sandbox on Node A with per-CLI network binding
    let (ok, created) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "create",
            "--name",
            "migrating-box",
            "--image",
            "base-v1",
            "--sync-sealed-bins",
            "--bind-cli-net",
            "/usr/local/bin/my-cli=api.github.com:443",
        ],
    );
    assert!(ok);
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();
    assert_eq!(created["sync_revision"], 1);

    // Write 2 files on Node A (one executable script `0755`, one temporary file)
    let (ok, w1) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "fs",
            "write",
            "migrating-box",
            "/workspace/scripts/deploy.sh",
            "--content",
            "#!/bin/sh\necho s3-ok\n",
            "--mode",
            "0755",
        ],
    );
    assert!(ok);
    assert_eq!(w1["sync_revision"], 2);
    let file = node_a
        .path()
        .join("sandboxes")
        .join(&sbx_id)
        .join("workspace/scripts/deploy.sh");
    let previous = fs::read(&file).unwrap();
    let cfg: serde_json::Value = serde_json::from_slice(
        &fs::read(file.ancestors().nth(3).unwrap().join("config.json")).unwrap(),
    )
    .unwrap();
    let old_digest = cfg["image_digest"].as_str().unwrap();
    let publisher = TempDir::new().unwrap();
    fs::write(src_rootfs.path().join("release"), "second generation").unwrap();
    assert!(
        run_s3_cli(
            publisher.path(),
            &s3.addr,
            &[
                "image",
                "import",
                "base-v1",
                "--from",
                src_rootfs.path().to_str().unwrap()
            ]
        )
        .0
    );
    fs::write(&file, "uncommitted revision").unwrap();
    *s3.reject_put_suffix.lock().unwrap() = Some("/_meta/workspace_manifest.json");
    assert!(!run_s3_cli(node_a.path(), &s3.addr, &["sync", "push", &sbx_id]).0);
    let recovery_node = TempDir::new().unwrap();
    assert!(run_s3_cli(recovery_node.path(), &s3.addr, &["sync", "pull", &sbx_id]).0);
    assert_eq!(
        fs::read(
            recovery_node
                .path()
                .join("sandboxes")
                .join(&sbx_id)
                .join("workspace/scripts/deploy.sh")
        )
        .unwrap(),
        previous
    );
    let restored_root = recovery_node
        .path()
        .join("images/.versions")
        .join(old_digest)
        .join("rootfs");
    assert!(restored_root.is_dir() && !restored_root.join("release").exists());
    let (ok, fresh) = run_s3_cli(
        recovery_node.path(),
        &s3.addr,
        &["create", "--image", "base-v1"],
    );
    assert!(ok, "{fresh}");
    let new_cfg: serde_json::Value = serde_json::from_slice(
        &fs::read(
            recovery_node
                .path()
                .join("sandboxes")
                .join(fresh["sandbox_id"].as_str().unwrap())
                .join("config.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_ne!(old_digest, new_cfg["image_digest"].as_str().unwrap());
    fs::write(file, previous).unwrap();

    let (ok, _) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "fs",
            "write",
            "migrating-box",
            "/workspace/temp.txt",
            "--content",
            "ephemeral",
        ],
    );
    assert!(ok);

    // Verify 1:1 plain-object mapping directly inside the raw S3 bucket!
    let s3_plain_key = format!(
        "agent-bucket/prod-prefix/sandboxes/{sbx_id}/workspace/scripts/deploy.sh"
    );
    let raw_s3_bytes = s3
        .get_raw_object(&s3_plain_key)
        .expect("1:1 plain file object must exist in S3 bucket");
    assert_eq!(raw_s3_bytes, b"#!/bin/sh\necho s3-ok\n");

    // Delete `temp.txt` -> verify corresponding 1:1 S3 object is deleted!
    let (ok, _) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &["fs", "rm", "migrating-box", "/workspace/temp.txt"],
    );
    assert!(ok);
    assert!(
        s3.get_raw_object(&format!(
            "agent-bucket/prod-prefix/sandboxes/{sbx_id}/workspace/temp.txt"
        ))
        .is_none(),
        "deleted workspace file must also be deleted from S3"
    );

    // The committed object is readable even when publication of the browsable path fails.
    let workspace = node_a
        .path()
        .join("sandboxes")
        .join(&sbx_id)
        .join("workspace");
    fs::write(workspace.join("mirror-proof.txt"), "committed").unwrap();
    *s3.reject_put_suffix.lock().unwrap() = Some("/workspace/mirror-proof.txt");
    let (ok, error) = run_s3_cli(node_a.path(), &s3.addr, &["sync", "push", &sbx_id]);
    assert!(!ok, "mirror failure must reach the caller: {error}");
    let prefix = format!("agent-bucket/prod-prefix/sandboxes/{sbx_id}");
    let mirror_key = format!("{prefix}/workspace/mirror-proof.txt");
    assert!(s3.get_raw_object(&mirror_key).is_none());
    let manifest: serde_json::Value = serde_json::from_slice(
        &s3.get_raw_object(&format!("{prefix}/_meta/workspace_manifest.json"))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["mirror_pending"], true);
    let cold_node = TempDir::new().unwrap();
    let (ok, read) = run_s3_cli(
        cold_node.path(),
        &s3.addr,
        &["fs", "read", &sbx_id, "/workspace/mirror-proof.txt"],
    );
    assert!(ok, "{read}");
    assert_eq!(read["data"]["content"], "committed");
    let (ok, retry) = run_s3_cli(node_a.path(), &s3.addr, &["sync", "push", &sbx_id]);
    assert!(ok, "{retry}");
    assert_eq!(retry["data"]["revision"], manifest["revision"]);
    assert_eq!(
        s3.get_raw_object(&mirror_key).as_deref(),
        Some(b"committed".as_slice())
    );

    // Evict local cache on Node A -> local sandbox directory is completely freed!
    let (ok, _) = run_s3_cli(node_a.path(), &s3.addr, &["sync", "evict", "migrating-box"]);
    assert!(ok);
    assert!(!node_a.path().join("sandboxes").join(&sbx_id).exists());

    // Node B (completely empty local `$RSANDBOX_HOME` — doesn't even have `base-v1` image locally!)
    // resolves `migrating-box` by alias, auto-pulls base image + sealed CLI + 1:1 workspace!
    let (ok, read_b) = run_s3_cli(
        node_b.path(),
        &s3.addr,
        &["fs", "read", "migrating-box", "/workspace/scripts/deploy.sh"],
    );
    assert!(ok);
    assert_eq!(read_b["data"]["content"], "#!/bin/sh\necho s3-ok\n");

    // Verify `0755` executable mode AND per-CLI network binding survived cross-node hydration!
    let (ok, ls_b) = run_s3_cli(
        node_b.path(),
        &s3.addr,
        &["fs", "ls", "migrating-box", "/workspace/scripts"],
    );
    assert!(ok);
    assert_eq!(ls_b["data"][0]["mode"], "0755");

    let (ok, clis_b) = run_s3_cli(node_b.path(), &s3.addr, &["cli", "list", "migrating-box"]);
    assert!(ok);
    let cli_arr = clis_b["data"].as_array().unwrap();
    assert_eq!(cli_arr.len(), 1);
    assert_eq!(cli_arr[0]["path"], "/usr/local/bin/my-cli");
    assert_eq!(cli_arr[0]["net_bound"], true);

    // Parallel multi-file batch push (16 files) + SHA-256 tamper detection on fresh Node C!
    let ws_b = node_b
        .path()
        .join("sandboxes")
        .join(&sbx_id)
        .join("workspace/batch");
    fs::create_dir_all(&ws_b).unwrap();
    for i in 0..16 {
        fs::write(ws_b.join(format!("file_{i:02}.txt")), format!("payload-{i}")).unwrap();
    }
    let (ok, push_batch) = run_s3_cli(node_b.path(), &s3.addr, &["sync", "push", "migrating-box"]);
    assert!(ok, "{push_batch}");
    assert_eq!(push_batch["data"]["uploaded_files"], 16);

    // Tamper with `file_07.txt` directly inside the S3 bucket without updating manifest SHA-256!
    {
        let prefix = format!(
            "agent-bucket/prod-prefix/sandboxes/{sbx_id}/_objects/files/{}",
            hex::encode(Sha256::digest(b"payload-7"))
        );
        let mut objs = s3.objects.lock().unwrap();
        let target_key = objs
            .keys()
            .find(|k| k.starts_with(&prefix))
            .cloned()
            .expect("uploaded file_07.txt blob must exist in S3 bucket");
        objs.insert(target_key, b"CORRUPTED_BY_MITM".to_vec());
    }

    let node_c = TempDir::new().unwrap();
    let (ok_tamper, tamper_err) = run_s3_cli(
        node_c.path(),
        &s3.addr,
        &["sync", "pull", "migrating-box"],
    );
    assert!(!ok_tamper, "corrupted S3 object must be rejected by SHA-256 check");
    assert_eq!(tamper_err["error"]["code"], "OBJECT_STORE_ERROR");
    assert!(
        !node_c
            .path()
            .join("sandboxes")
            .join(&sbx_id)
            .join("workspace/batch/file_07.txt")
            .exists(),
        "corrupted temp file must never be atomically renamed into workspace"
    );
}

#[test]
fn test_default_sync_only_uploads_workspace_files_and_sqlite_data() {
    let s3 = MockSigV4S3Server::start();
    let img_src = TempDir::new().unwrap();
    let node_a = TempDir::new().unwrap();
    let node_b = TempDir::new().unwrap();

    fs::create_dir_all(img_src.path().join("bin")).unwrap();
    fs::write(img_src.path().join("bin/sh"), b"#!/bin/sh\n").unwrap();

    let (ok, _) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "image",
            "import",
            "ws-only-img",
            "--from",
            img_src.path().to_str().unwrap(),
        ],
    );
    assert!(ok);

    // Create sandbox with `--writable-rootfs` (but WITHOUT `--sync-rootfs-upper` / `--sync-sealed-bins`)
    let (ok, created) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "create",
            "--name",
            "ws-only-box",
            "--image",
            "ws-only-img",
            "--writable-rootfs",
        ],
    );
    assert!(ok);
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();
    let sbx_root = node_a.path().join("sandboxes").join(&sbx_id);

    // Simulate rootfs writes in `upper/` and extra binaries in `sealed_bins/` (outside `/workspace`)
    fs::create_dir_all(sbx_root.join("upper/etc")).unwrap();
    fs::write(sbx_root.join("upper/etc/local_only.conf"), b"DO_NOT_SYNC_UPPER").unwrap();
    fs::create_dir_all(sbx_root.join("sealed_bins/usr/bin")).unwrap();
    fs::write(sbx_root.join("sealed_bins/usr/bin/extra"), b"DO_NOT_SYNC_BIN").unwrap();

    // Write normal file in `/workspace` + SQLite DB (with guest-style WAL frames + transient -shm/-journal!)
    let (ok, _) = run_s3_cli(
        node_a.path(),
        &s3.addr,
        &[
            "fs",
            "write",
            "ws-only-box",
            "/workspace/notes/readme.txt",
            "--content",
            "WORKSPACE_FILE_OK",
        ],
    );
    assert!(ok);

    // Create a WAL-mode SQLite DB directly inside `/workspace/data.db` to test automatic WAL checkpointing
    let local_db = sbx_root.join("workspace/data.db");
    {
        let conn = rusqlite::Connection::open(&local_db).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE records (id INTEGER PRIMARY KEY, body TEXT);
             INSERT INTO records (body) VALUES ('SQLITE_WAL_SYNCED_2026');",
        )
        .unwrap();
    }
    // Also drop transient -shm and -journal clutter files
    fs::write(sbx_root.join("workspace/data.db-shm"), b"transient-shm").unwrap();
    fs::write(sbx_root.join("workspace/data.db-journal"), b"transient-journal").unwrap();

    let (ok, push_res) = run_s3_cli(node_a.path(), &s3.addr, &["sync", "push", "ws-only-box"]);
    assert!(ok, "sync push failed: {push_res}");

    // Inspect EVERY key uploaded to S3 under `sandboxes/{sbx_id}/`
    let prefix = format!("agent-bucket/prod-prefix/sandboxes/{sbx_id}/");
    let keys: Vec<String> = s3
        .objects
        .lock()
        .unwrap()
        .keys()
        .filter(|k| k.starts_with(&prefix))
        .map(|k| k.strip_prefix(&prefix).unwrap().to_string())
        .collect();

    assert!(
        keys.contains(&"workspace/notes/readme.txt".to_string()),
        "workspace file must be synced: {keys:?}"
    );
    assert!(
        keys.contains(&"workspace/data.db".to_string()),
        "SQLite DB in workspace must be synced: {keys:?}"
    );
    for forbidden in [
        "_meta/upper.tar.gz",
        "_meta/upper.enc",
        "_meta/sealed_bins.tar.gz",
        "workspace/data.db-shm",
        "workspace/data.db-journal",
        "workspace/data.db-wal",
    ] {
        assert!(
            !keys.iter().any(|k| k == forbidden),
            "default S3 sync must NOT upload '{forbidden}', got keys={keys:?}"
        );
    }

    // Hydrate on clean Node B -> verify both workspace file AND checkpointed SQLite row survived!
    let (ok, read_b) = run_s3_cli(
        node_b.path(),
        &s3.addr,
        &["fs", "read", "ws-only-box", "/workspace/notes/readme.txt"],
    );
    assert!(ok);
    assert_eq!(read_b["data"]["content"], "WORKSPACE_FILE_OK");

    let (ok, q_b) = run_s3_cli(
        node_b.path(),
        &s3.addr,
        &[
            "db",
            "query",
            "ws-only-box",
            "--db",
            "/workspace/data.db",
            "--sql",
            "SELECT body FROM records",
        ],
    );
    assert!(ok, "db query on Node B failed: {q_b}");
    assert_eq!(q_b["data"]["rows"][0]["body"], "SQLITE_WAL_SYNCED_2026");
}

#[test]
fn test_keychain_s3_sync_zero_plaintext_and_cross_node_restore() {
    let s3 = MockSigV4S3Server::start();
    let node_a = TempDir::new().unwrap();
    let node_b = TempDir::new().unwrap();
    let key_file = node_a.path().join("shared.kek");
    fs::write(&key_file, b"shared-keychain-kek-for-s3-sync-2026").unwrap();

    let src_rootfs = TempDir::new().unwrap();
    fs::create_dir_all(src_rootfs.path().join("bin")).unwrap();
    fs::write(src_rootfs.path().join("bin/sh"), "#!/bin/sh\n").unwrap();

    let run_with_key = |home: &std::path::Path, args: &[&str]| -> (bool, serde_json::Value) {
        let bin = env!("CARGO_BIN_EXE_rsandbox");
        let out = Command::new(bin)
            .arg("--home")
            .arg(home)
            .arg("--key-file")
            .arg(&key_file)
            .args(["--store-url", "s3://agent-bucket/prod-prefix"])
            .args(["--s3-endpoint", &s3.addr])
            .args(["--s3-region", TEST_REGION])
            .args(["--s3-access-key", TEST_ACCESS_KEY])
            .args(["--s3-secret-key", TEST_SECRET_KEY])
            .arg("--json")
            .args(args)
            .output()
            .expect("run rsandbox keychain with S3");
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "JSON parse failed ({e}): stdout='{}' stderr='{}'",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.success(), parsed)
    };

    let (ok, _) = run_with_key(
        node_a.path(),
        &[
            "image",
            "import",
            "kc-base",
            "--from",
            src_rootfs.path().to_str().unwrap(),
        ],
    );
    assert!(ok);

    // Non-encrypted sandbox: keychain MUST still be field-level AES-256-GCM encrypted in S3!
    let (ok, created) = run_with_key(
        node_a.path(),
        &["create", "--name", "kc-sync-box", "--image", "kc-base"],
    );
    assert!(ok);
    let sbx_id = created["sandbox_id"].as_str().unwrap().to_string();

    let (ok, set_res) = run_with_key(
        node_a.path(),
        &[
            "keychain",
            "set",
            "kc-sync-box",
            "gitlab.password",
            "--value",
            "super_secret_abc_2026",
        ],
    );
    assert!(ok, "keychain set failed: {set_res}");

    let raw = s3
        .get_raw_object(&format!(
            "agent-bucket/prod-prefix/sandboxes/{sbx_id}/_meta/config.json"
        ))
        .unwrap();
    let cfg: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    use base64::Engine;
    let db = base64::engine::general_purpose::STANDARD
        .decode(cfg["keychain_db"].as_str().unwrap())
        .unwrap();
    assert!(db.windows(6).any(|v| v == b"RSBKC1"));
    assert!(
        !db.windows(b"super_secret_abc_2026".len())
            .any(|v| v == b"super_secret_abc_2026")
    );

    // Read an actual legacy configuration and embedded encrypted SQLite table before replacing the database.
    let local = node_a.path().join("sandboxes").join(&sbx_id);
    fs::write(local.join("workspace/data.db"), &db).unwrap();
    let mut legacy: serde_json::Value =
        serde_json::from_slice(&fs::read(local.join("config.json")).unwrap()).unwrap();
    legacy.as_object_mut().unwrap().remove("keychain_db");
    fs::write(
        local.join("config.json"),
        serde_json::to_vec_pretty(&legacy).unwrap(),
    )
    .unwrap();
    // Replacing a guest database must preserve both the business data and host-managed secrets.
    let business = node_a.path().join("business.sqlite");
    let conn = rusqlite::Connection::open(&business).unwrap();
    conn.execute_batch("CREATE TABLE notes(body TEXT); INSERT INTO notes VALUES ('survives')")
        .unwrap();
    drop(conn);
    fs::set_permissions(&business, fs::Permissions::from_mode(0o444)).unwrap();
    let (ok, result) = run_with_key(
        node_a.path(),
        &[
            "fs",
            "cp-in",
            "kc-sync-box",
            business.to_str().unwrap(),
            "/workspace/data.db",
        ],
    );
    assert!(ok, "{result}");
    let (ok, result) = run_with_key(
        node_a.path(),
        &[
            "db",
            "query",
            "kc-sync-box",
            "--sql",
            "SELECT body FROM notes",
        ],
    );
    assert!(ok && result.to_string().contains("survives"), "{result}");
    // Ordinary SQLite query & schema cannot read private keychain records.
    let (ok_bad, _) = run_with_key(
        node_a.path(),
        &[
            "db",
            "query",
            "kc-sync-box",
            "--sql",
            "SELECT * FROM __rsandbox_keychain",
        ],
    );
    assert!(!ok_bad, "ordinary db query must be denied on __rsandbox_keychain");

    let (ok_schema, schema_res) = run_with_key(node_a.path(), &["db", "schema", "kc-sync-box"]);
    assert!(ok_schema);
    assert_eq!(schema_res["data"]["tables"].as_array().unwrap().len(), 1);

    // Evict on Node A and hydrate on clean Node B
    let (ok, _) = run_with_key(node_a.path(), &["sync", "evict", "kc-sync-box"]);
    assert!(ok);

    let (ok, got_b) = run_with_key(
        node_b.path(),
        &["keychain", "get", "kc-sync-box", "gitlab.password"],
    );
    assert!(ok, "keychain get on Node B failed: {got_b}");
    assert_eq!(got_b["data"]["value"], "super_secret_abc_2026");

    // Plain sandbox key-rotate rotates `keychain_encryption` KEK seamlessly!
    let new_key_file = node_b.path().join("rotated.kek");
    fs::write(&new_key_file, b"rotated-keychain-kek-2027-strong").unwrap();
    let (ok, rot_res) = run_with_key(
        node_b.path(),
        &[
            "key-rotate",
            "kc-sync-box",
            "--new-key-file",
            new_key_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "key-rotate on plain keychain sandbox failed: {rot_res}");

    // Old KEK can no longer decrypt; new KEK decrypts cleanly!
    let (ok_old, _) = run_with_key(
        node_b.path(),
        &["keychain", "get", "kc-sync-box", "gitlab.password"],
    );
    assert!(!ok_old, "old KEK must fail after key-rotate");

    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let out_new = Command::new(bin)
        .arg("--home")
        .arg(node_b.path())
        .arg("--key-file")
        .arg(&new_key_file)
        .args(["--store-url", "s3://agent-bucket/prod-prefix"])
        .args(["--s3-endpoint", &s3.addr])
        .args(["--s3-region", TEST_REGION])
        .args(["--s3-access-key", TEST_ACCESS_KEY])
        .args(["--s3-secret-key", TEST_SECRET_KEY])
        .args(["--json", "keychain", "get", "kc-sync-box", "gitlab.password"])
        .output()
        .unwrap();
    assert!(out_new.status.success());
    let got_new: serde_json::Value = serde_json::from_slice(&out_new.stdout).unwrap();
    assert_eq!(got_new["data"]["value"], "super_secret_abc_2026");
}

#[test]
fn test_pass5_volume_write_delete_fallback_without_conditional_delete() {
    use rsandbox::error::ErrorCode;
    use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
    use rsandbox::storage::object_store::sync::SyncEngine;
    use rsandbox::storage::object_store::{ObjectMeta, ObjectStore, volume_write};
    use std::path::Path;

    struct NoCondDeleteStore(LocalBucketStore);
    impl ObjectStore for NoCondDeleteStore {
        fn backend_kind(&self) -> &'static str {
            self.0.backend_kind()
        }
        fn describe_uri(&self) -> String {
            self.0.describe_uri()
        }
        fn put(
            &self,
            key: &str,
            data: &[u8],
            content_type: Option<&str>,
        ) -> rsandbox::error::Result<ObjectMeta> {
            self.0.put(key, data, content_type)
        }
        fn put_file(&self, key: &str, local_path: &Path) -> rsandbox::error::Result<ObjectMeta> {
            self.0.put_file(key, local_path)
        }
        fn get(&self, key: &str) -> rsandbox::error::Result<Option<Vec<u8>>> {
            self.0.get(key)
        }
        fn get_to_file(&self, key: &str, local_path: &Path) -> rsandbox::error::Result<bool> {
            self.0.get_to_file(key, local_path)
        }
        fn head(&self, key: &str) -> rsandbox::error::Result<Option<ObjectMeta>> {
            self.0.head(key)
        }
        fn delete(&self, key: &str) -> rsandbox::error::Result<()> {
            self.0.delete(key)
        }
        fn list(&self, prefix: &str) -> rsandbox::error::Result<Vec<ObjectMeta>> {
            self.0.list(prefix)
        }
        fn put_conditional(
            &self,
            key: &str,
            data: &[u8],
            expected_etag: Option<&str>,
        ) -> rsandbox::error::Result<ObjectMeta> {
            self.0.put_conditional(key, data, expected_etag)
        }
        fn put_file_conditional(
            &self,
            key: &str,
            path: &Path,
            expected_etag: Option<&str>,
        ) -> rsandbox::error::Result<ObjectMeta> {
            self.0.put_file_conditional(key, path, expected_etag)
        }
        fn put_file_conditional_with_sha256(
            &self,
            key: &str,
            path: &Path,
            expected_etag: Option<&str>,
            precomputed_sha256: Option<&str>,
        ) -> rsandbox::error::Result<ObjectMeta> {
            self.0
                .put_file_conditional_with_sha256(key, path, expected_etag, precomputed_sha256)
        }
        fn supports_conditional_delete(&self) -> rsandbox::error::Result<bool> {
            Ok(false)
        }
        fn delete_conditional(&self, _key: &str, _etag: &str) -> rsandbox::error::Result<()> {
            Err(rsandbox::error::SandboxError::new(
                ErrorCode::ObjectStoreError,
                "conditional delete unsupported",
            ))
        }
    }

    let tmp = TempDir::new().unwrap();
    let inner = LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap();
    let store = NoCondDeleteStore(inner);
    let sbx_id = "sbx_p5_noconddel";
    SyncEngine::write_fence(sbx_id, "node-a", 1, &store).unwrap();

    // Seed an existing object + manifest
    let f_keep = tmp.path().join("keep.txt");
    fs::write(&f_keep, b"v1").unwrap();
    volume_write::publish(
        sbx_id,
        1,
        &[("vols/v1/old.txt".to_string(), f_keep.clone())],
        &[],
        &store,
    )
    .unwrap();
    assert_eq!(store.get("vols/v1/old.txt").unwrap().unwrap(), b"v1");

    // Now delete `vols/v1/old.txt` on a store without conditional DELETE -> MUST succeed via
    // manifest-fenced fallback and clear `doc["volume_write"]` cleanly!
    volume_write::publish(
        sbx_id,
        1,
        &[],
        &["vols/v1/old.txt".to_string()],
        &store,
    )
    .unwrap();
    assert!(store.get("vols/v1/old.txt").unwrap().is_none());

    // Subsequent upload must not be wedged by a stale `volume_write` reservation.
    let f_new = tmp.path().join("new.txt");
    fs::write(&f_new, b"v2").unwrap();
    volume_write::publish(
        sbx_id,
        1,
        &[("vols/v1/new.txt".to_string(), f_new)],
        &[],
        &store,
    )
    .unwrap();
    assert_eq!(store.get("vols/v1/new.txt").unwrap().unwrap(), b"v2");
}

#[test]
fn test_phase2_s3_403_refresh_after_ttl_no_redirects_and_snapshot_marker_self_heal() {
    use rsandbox::config::{AppContext, S3ConnectionConfig, S3Credentials, SandboxConfig, StorageDriverKind, SyncMode};
    use rsandbox::storage::SandboxLayout;
    use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
    use rsandbox::storage::object_store::s3::S3ObjectStore;
    use rsandbox::storage::object_store::sync::SyncEngine;
    use rsandbox::storage::object_store::ObjectStore;
    use rsandbox::storage::snapshot::create_snapshot;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    // 1) ST-08 + FM-10.1: Routine TTL refresh returning unchanged creds MUST NOT suppress an
    //    immediate 403 forced refresh, and S3 client MUST NOT follow 302 redirects (`.redirects(0)`).
    let rotated = Arc::new(AtomicBool::new(false));
    let redirect_target_hit = Arc::new(AtomicBool::new(false));
    let provider_calls = Arc::new(AtomicUsize::new(0));

    let redirect_trap = TcpListener::bind("127.0.0.1:0").unwrap();
    let trap_addr = redirect_trap.local_addr().unwrap();
    let trap_hit_c = Arc::clone(&redirect_target_hit);
    std::thread::spawn(move || {
        for mut s in redirect_trap.incoming().flatten() {
            trap_hit_c.store(true, Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nTRAP");
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let rot_srv = Arc::clone(&rotated);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 { continue; }
            let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
            let mut auth = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() { break; }
                if let Some((k, v)) = line.split_once(':') && k.trim().eq_ignore_ascii_case("authorization") {
                    auth = v.trim().to_string();
                }
            }
            let resp = if path.contains("redirect-key") {
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else if rot_srv.load(Ordering::SeqCst) && !auth.contains("AK_NEW") {
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
            } else {
                "HTTP/1.1 200 OK\r\nETag: \"abc\"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_string()
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let rot_prov = Arc::clone(&rotated);
    let calls_prov = Arc::clone(&provider_calls);
    let provider: rsandbox::config::S3CredentialsProvider = Arc::new(move || {
        calls_prov.fetch_add(1, Ordering::SeqCst);
        if rot_prov.load(Ordering::SeqCst) {
            Ok(S3Credentials { access_key: "AK_NEW".into(), secret_key: "SK_NEW".into(), session_token: None })
        } else {
            Ok(S3Credentials { access_key: "AK_OLD".into(), secret_key: "SK_OLD".into(), session_token: None })
        }
    });

    let s3 = S3ObjectStore::new_with_credentials_provider_and_ttl(
        S3ConnectionConfig {
            bucket: "bkt".into(),
            prefix: String::new(),
            endpoint: Some(format!("http://{addr}")),
            region: "us-east-1".into(),
            access_key: "AK_OLD".into(),
            secret_key: "SK_OLD".into(),
            session_token: None,
            path_style: true,
        },
        Some(provider),
        Duration::from_millis(60),
    )
    .unwrap();

    // Wait past TTL so a routine TTL refresh fires (returning unchanged AK_OLD).
    std::thread::sleep(Duration::from_millis(80));
    assert_eq!(s3.get("item").unwrap().unwrap(), b"ok");
    let calls_after_ttl = provider_calls.load(Ordering::SeqCst);
    assert!(calls_after_ttl >= 1);

    // IMMEDIATELY (well within 15s backoff window!) rotate credentials on server -> next GET sees 403,
    // MUST trigger forced refresh immediately and succeed with AK_NEW!
    rotated.store(true, Ordering::SeqCst);
    assert_eq!(
        s3.get("item").unwrap().unwrap(),
        b"ok",
        "403 forced refresh right after routine TTL refresh must NOT be suppressed by backoff"
    );
    assert!(provider_calls.load(Ordering::SeqCst) > calls_after_ttl);

    // 302 redirect MUST NOT be followed!
    assert!(s3.get("redirect-key").is_err());
    assert!(!redirect_target_hit.load(Ordering::SeqCst), "S3 client must never follow HTTP redirects");

    // 2) ST-09: Missing `.remote_meta.json` when remote snapshot authoritatively carries `upper`
    //    must self-heal by re-pulling instead of permanently wedging!
    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().join("home"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let store = LocalBucketStore::new(tmp.path().join("bucket"), String::new()).unwrap();
    let layout = SandboxLayout::new(&ctx, "sbx_p2_snap_st09");
    layout.ensure_dirs().unwrap();
    let cfg = SandboxConfig {
        id: layout.id.clone(),
        name: None,
        image: "tiny".into(),
        image_digest: None,
        created_at: chrono::Utc::now(),
        writable_rootfs: true,
        sync_rootfs_upper: true,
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
    fs::write(layout.workspace_dir().join("a.txt"), b"snap-data").unwrap();
    fs::write(layout.upper_dir().join("u.txt"), b"upper-data").unwrap();

    create_snapshot(&layout, "s_up", true, true, Some(&store), None).unwrap();
    let snap_dir = layout.snapshots_dir().join("s_up");
    assert!(snap_dir.join(".remote_meta.json").is_file());
    // Simulate crash before `.remote_meta.json` was written while local `upper/` exists
    fs::remove_file(snap_dir.join(".remote_meta.json")).unwrap();
    assert!(
        SyncEngine::sync_snapshot_from_remote(&layout, "s_up", &store, None).unwrap(),
        "sync_snapshot_from_remote must self-heal when remote snapshot carries upper"
    );
    assert_eq!(fs::read(snap_dir.join("upper/u.txt")).unwrap(), b"upper-data");
}
