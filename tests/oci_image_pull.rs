use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use flate2::Compression;
use flate2::write::GzEncoder;
use rsandbox::cli::{CreateArgs, SchemaFormat};
use rsandbox::config::{AppContext, CgroupMode, StorageDriverKind, SyncMode};
use rsandbox::error::ErrorCode;
use rsandbox::image::ImageManager;
use rsandbox::image::oci::{OciPlatform, OciPullOptions, pull_oci_image};
use rsandbox::runtime::SandboxManager;
use rsandbox::schema::generate_tool_schema;
use rsandbox::storage::object_store::build_object_store;
use rsandbox::storage::object_store::parse_object_store_config;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tempfile::TempDir;

/// Encodes `payload` into a valid multi-frame Zstandard stream prefixed with a Zstandard
/// skippable frame (`0x184D2A50`) so `MultiFrameZstdReader` exercises skippable frames +
/// concatenated frames end-to-end without any C zstd dependency.
fn encode_zstd_multiframe_with_skippable(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // 1) Skippable frame: magic 0x184D2A50 LE, 4-byte length = 5, 5 arbitrary payload bytes
    out.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    out.extend_from_slice(&5u32.to_le_bytes());
    out.extend_from_slice(b"SKIP!");

    // 2) Split payload into two concatenated Zstd frames using raw (uncompressed) blocks
    let split = (payload.len() / 2).max(1).min(payload.len());
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else if split < payload.len() {
        vec![&payload[..split], &payload[split..]]
    } else {
        vec![payload]
    };

    for chunk in chunks {
        // Zstd frame magic: 0xFD2FB528 LE -> [0x28, 0xB5, 0x2F, 0xFD]
        out.extend_from_slice(&0xFD2F_B528u32.to_le_bytes());
        // Frame Header Descriptor: Single_Segment_Flag=0, Content_Checksum=0, FCS=0 -> 0x00
        // Window Descriptor: 0x00 (1 KiB window; raw blocks don't need back-references)
        out.push(0x00);
        out.push(0x00);
        // Emit raw blocks (max 128 KiB per block)
        let max_blk = 64 * 1024;
        if chunk.is_empty() {
            // Empty last raw block: Last_Block=1, Block_Type=0 (Raw), Size=0 -> 0x000001
            out.extend_from_slice(&[0x01, 0x00, 0x00]);
        } else {
            let mut offset = 0usize;
            while offset < chunk.len() {
                let end = (offset + max_blk).min(chunk.len());
                let slice = &chunk[offset..end];
                let is_last = u32::from(end == chunk.len());
                // 3-byte block header LE: bit 0 = Last_Block, bits 1..2 = Block_Type (0=Raw), bits 3..23 = Block_Size
                let hdr: u32 = ((slice.len() as u32) << 3) | is_last;
                out.push((hdr & 0xff) as u8);
                out.push(((hdr >> 8) & 0xff) as u8);
                out.push(((hdr >> 16) & 0xff) as u8);
                out.extend_from_slice(slice);
                offset = end;
            }
        }
    }
    out
}

fn sha256_prefixed(data: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(data)))
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn append_regular(builder: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32, content: &[u8]) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_mode(mode);
    hdr.set_size(content.len() as u64);
    hdr.set_cksum();
    builder.append_data(&mut hdr, path, content).unwrap();
}

fn append_dir(builder: &mut tar::Builder<Vec<u8>>, path: &str, mode: u32) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Directory);
    hdr.set_mode(mode);
    hdr.set_size(0);
    hdr.set_cksum();
    builder.append_data(&mut hdr, path, std::io::empty()).unwrap();
}

fn append_symlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Symlink);
    hdr.set_mode(0o777);
    hdr.set_size(0);
    hdr.set_cksum();
    builder.append_link(&mut hdr, path, target).unwrap();
}

fn append_hardlink(builder: &mut tar::Builder<Vec<u8>>, path: &str, target: &str) {
    let mut hdr = tar::Header::new_gnu();
    hdr.set_entry_type(tar::EntryType::Link);
    hdr.set_mode(0o755);
    hdr.set_size(0);
    hdr.set_cksum();
    builder.append_link(&mut hdr, path, target).unwrap();
}

struct MockServerState {
    expected_basic_b64: Option<String>,
    issued_token: String,
    manifests: HashMap<String, (String, Vec<u8>)>,
    blobs: HashMap<String, Vec<u8>>,
    redirect_blob_digest: Option<String>,
    blob_download_count: AtomicUsize,
    token_requests: AtomicUsize,
    cdn_saw_auth_header: AtomicBool,
    cdn_hits: AtomicUsize,
}

fn spawn_http_server<F>(handler: F) -> SocketAddr
where
    F: Fn(&str, &HashMap<String, String>) -> (u16, Vec<(String, String)>, Vec<u8>)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let h = Arc::clone(&handler);
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let mut headers = HashMap::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let (status, resp_headers, body) = h(&path, &headers);
                let reason = match status {
                    200 => "OK",
                    302 => "Found",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let mut out = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in resp_headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let mut s = stream;
                let _ = s.write_all(out.as_bytes());
                let _ = s.write_all(&body);
                let _ = s.flush();
            });
        }
    });
    addr
}

fn build_mock_oci_fixture(
    expected_basic_b64: Option<String>,
    corrupt_layer_blob: bool,
    corrupt_diff_id: bool,
) -> (SocketAddr, Arc<MockServerState>, String) {
    // Layer 0 (gzip): usrmerge symlinks + files to be whiteout-deleted + symlink escape attempt
    let mut b0 = tar::Builder::new(Vec::new());
    append_dir(&mut b0, "usr", 0o755);
    append_dir(&mut b0, "usr/bin", 0o755);
    append_symlink(&mut b0, "bin", "usr/bin");
    append_symlink(&mut b0, "var/run", "/run");
    append_regular(&mut b0, "usr/bin/base_tool", 0o755, b"#!/bin/sh\necho base\n");
    append_dir(&mut b0, "etc", 0o755);
    append_regular(&mut b0, "etc/secret.txt", 0o644, b"should-be-removed");
    append_dir(&mut b0, "etc/app", 0o755);
    append_regular(&mut b0, "etc/app/old_a.txt", 0o644, b"old-a");
    append_regular(&mut b0, "etc/app/old_b.txt", 0o644, b"old-b");
    append_symlink(&mut b0, "escape_abs", "/tmp");
    append_symlink(&mut b0, "escape_rel", "../../../tmp");
    let layer0_tar = b0.into_inner().unwrap();
    let layer0_gz = gzip_bytes(&layer0_tar);
    let layer0_diff_id = sha256_prefixed(&layer0_tar);
    let layer0_digest = sha256_prefixed(&layer0_gz);

    // Layer 1 (multi-frame + skippable zstd):
    // - directory header over usrmerge `bin/` symlink
    // - writes `bin/mytool` (resolves into `usr/bin/mytool`) + hardlink `usr/bin/mytool_link -> bin/mytool`
    // - writes `var/run/service.pid` (resolves into `run/service.pid`)
    // - `.wh.secret.txt` deletes `etc/secret.txt`
    // - writes `etc/app/new_c.txt` + `etc/app/.wh..wh..opq` (prunes old_a & old_b, keeps new_c!)
    // - writes through `escape_abs` and `escape_rel` (MUST remain strictly inside dest_rootfs/tmp!)
    let mut b1 = tar::Builder::new(Vec::new());
    append_dir(&mut b1, "bin", 0o755);
    append_regular(&mut b1, "bin/mytool", 0o755, b"#!/bin/sh\necho mytool\n");
    append_hardlink(&mut b1, "usr/bin/mytool_link", "bin/mytool");
    append_regular(&mut b1, "var/run/service.pid", 0o644, b"4242\n");
    append_regular(&mut b1, "etc/.wh.secret.txt", 0o644, b"");
    append_regular(&mut b1, "etc/app/new_c.txt", 0o644, b"kept-new-c");
    append_regular(&mut b1, "etc/app/.wh..wh..opq", 0o644, b"");
    append_regular(
        &mut b1,
        "escape_abs/rsbx_oci_escape_abs_probe.txt",
        0o644,
        b"confined-abs",
    );
    append_regular(
        &mut b1,
        "escape_rel/rsbx_oci_escape_rel_probe.txt",
        0o644,
        b"confined-rel",
    );
    let layer1_tar = b1.into_inner().unwrap();
    let layer1_zstd = encode_zstd_multiframe_with_skippable(&layer1_tar);
    let layer1_diff_id = sha256_prefixed(&layer1_tar);
    let layer1_digest = sha256_prefixed(&layer1_zstd);

    // Layer 2 (uncompressed tar): custom PATH tool `/opt/custom/bin/custom-cli`
    let mut b2 = tar::Builder::new(Vec::new());
    append_dir(&mut b2, "opt", 0o755);
    append_dir(&mut b2, "opt/custom", 0o755);
    append_dir(&mut b2, "opt/custom/bin", 0o755);
    append_regular(
        &mut b2,
        "opt/custom/bin/custom-cli",
        0o755,
        b"#!/bin/sh\necho custom-cli\n",
    );
    let layer2_tar = b2.into_inner().unwrap();
    let layer2_diff_id = if corrupt_diff_id {
        format!("sha256:{}", "f".repeat(64))
    } else {
        sha256_prefixed(&layer2_tar)
    };
    let layer2_digest = sha256_prefixed(&layer2_tar);

    let host_plat = OciPlatform::default_linux_host();
    let config_json = serde_json::to_vec(&json!({
        "architecture": host_plat.architecture,
        "os": "linux",
        "config": {
            "Env": [
                "PATH=/opt/custom/bin:/workspace/evil:/tmp/evil:/usr/local/bin:/usr/bin:/bin",
                "PYTHONUNBUFFERED=1",
                "APP_MODE=oci-test",
                "LD_PRELOAD=/tmp/hijack.so",
                "HTTP_PROXY=http://attacker:9999",
                "https_proxy=http://attacker:9999",
                "RSANDBOX_KEYCHAIN_TOKEN=stolen",
                "SANDBOX_ID=spoofed"
            ],
            "WorkingDir": "/app"
        },
        "rootfs": {
            "type": "layers",
            "diff_ids": [layer0_diff_id, layer1_diff_id, layer2_diff_id]
        }
    }))
    .unwrap();
    let config_digest = sha256_prefixed(&config_json);

    let single_manifest_json = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "size": config_json.len(),
            "digest": config_digest
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "size": layer0_gz.len(),
                "digest": layer0_digest
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+zstd",
                "size": layer1_zstd.len(),
                "digest": layer1_digest
            },
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "size": layer2_tar.len(),
                "digest": layer2_digest
            }
        ]
    }))
    .unwrap();
    let single_manifest_digest = sha256_prefixed(&single_manifest_json);

    // Multi-arch OCI Image Index containing a BuildKit attestation + other arch + host arch
    let other_arch = if host_plat.architecture == "amd64" {
        "arm64"
    } else {
        "amd64"
    };
    let index_json = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": 123,
                "digest": format!("sha256:{}", "1".repeat(64)),
                "platform": { "os": "unknown", "architecture": "unknown" },
                "annotations": { "vnd.docker.reference.type": "attestation-manifest" }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": 456,
                "digest": format!("sha256:{}", "2".repeat(64)),
                "platform": { "os": "linux", "architecture": other_arch }
            },
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "size": single_manifest_json.len(),
                "digest": single_manifest_digest,
                "platform": {
                    "os": "linux",
                    "architecture": host_plat.architecture,
                    "variant": if host_plat.architecture == "arm64" { json!("v8") } else { serde_json::Value::Null }
                }
            }
        ]
    }))
    .unwrap();

    let mut manifests = HashMap::new();
    manifests.insert(
        "v1".to_string(),
        (
            "application/vnd.oci.image.index.v1+json".to_string(),
            index_json,
        ),
    );
    manifests.insert(
        single_manifest_digest.clone(),
        (
            "application/vnd.oci.image.manifest.v1+json".to_string(),
            single_manifest_json,
        ),
    );

    let mut blobs = HashMap::new();
    blobs.insert(config_digest, config_json);
    blobs.insert(
        layer0_digest,
        if corrupt_layer_blob {
            b"corrupted-gzip-blob".to_vec()
        } else {
            layer0_gz
        },
    );
    blobs.insert(layer1_digest.clone(), layer1_zstd.clone());
    blobs.insert(layer2_digest, layer2_tar);

    // Spawn a separate cross-origin CDN server for layer1 redirect testing!
    let state = Arc::new(MockServerState {
        expected_basic_b64,
        issued_token: "mock-oci-bearer-token-999".to_string(),
        manifests,
        blobs,
        redirect_blob_digest: Some(layer1_digest.clone()),
        blob_download_count: AtomicUsize::new(0),
        token_requests: AtomicUsize::new(0),
        cdn_saw_auth_header: AtomicBool::new(false),
        cdn_hits: AtomicUsize::new(0),
    });

    let cdn_state2 = Arc::clone(&state);
    let cdn_blob2 = state.blobs.get(&layer1_digest).unwrap().clone();
    let cdn_addr2 = spawn_http_server(move |path, headers| {
        if headers.contains_key("authorization") {
            cdn_state2.cdn_saw_auth_header.store(true, Ordering::SeqCst);
        }
        if path == "/cdn/layer1.zstd" {
            cdn_state2.cdn_hits.fetch_add(1, Ordering::SeqCst);
            (
                200,
                vec![("Content-Type".into(), "application/octet-stream".into())],
                cdn_blob2.clone(),
            )
        } else {
            (404, vec![], b"cdn not found".to_vec())
        }
    });

    let reg_state = Arc::clone(&state);
    let cdn_url_for_reg = format!("http://{cdn_addr2}/cdn/layer1.zstd");
    // Pre-bind registry listener so `/token` realm points to its own exact address.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_addr = listener.local_addr().unwrap();
    let realm_url = format!("http://{reg_addr}/token");
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let st = Arc::clone(&reg_state);
            let realm = realm_url.clone();
            let cdn_redirect_url = cdn_url_for_reg.clone();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let mut headers = HashMap::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }

                let (status, resp_headers, body): (u16, Vec<(String, String)>, Vec<u8>) =
                    if path.starts_with("/token") {
                    st.token_requests.fetch_add(1, Ordering::SeqCst);
                    if let Some(ref want_basic) = st.expected_basic_b64 {
                        let got = headers.get("authorization").map(String::as_str);
                        if got != Some(&format!("Basic {want_basic}")) {
                            (401, vec![], b"bad basic creds".to_vec())
                        } else {
                            let tok = serde_json::to_vec(&json!({ "token": st.issued_token })).unwrap();
                            (200, vec![("Content-Type".into(), "application/json".into())], tok)
                        }
                    } else {
                        let tok = serde_json::to_vec(&json!({ "token": st.issued_token })).unwrap();
                        (200, vec![("Content-Type".into(), "application/json".into())], tok)
                    }
                } else {
                    // Enforce Bearer authentication on all `/v2/*` routes
                    let expected_bearer = format!("Bearer {}", st.issued_token);
                    if headers.get("authorization").map(String::as_str) != Some(expected_bearer.as_str()) {
                        (
                            401,
                            vec![(
                                "WWW-Authenticate".into(),
                                format!(
                                    "Bearer realm=\"{realm}\",service=\"mock-reg\",scope=\"repository:org/app:pull\""
                                ),
                            )],
                            b"unauthorized".to_vec(),
                        )
                    } else if let Some(ref_part) = path.strip_prefix("/v2/org/app/manifests/") {
                        if let Some((mt, data)) = st.manifests.get(ref_part) {
                            (
                                200,
                                vec![
                                    ("Content-Type".into(), mt.clone()),
                                    ("Docker-Content-Digest".into(), sha256_prefixed(data)),
                                ],
                                data.clone(),
                            )
                        } else {
                            (404, vec![], b"manifest not found".to_vec())
                        }
                    } else if let Some(dig) = path.strip_prefix("/v2/org/app/blobs/") {
                        st.blob_download_count.fetch_add(1, Ordering::SeqCst);
                        if st.redirect_blob_digest.as_deref() == Some(dig) {
                            (
                                302,
                                vec![("Location".into(), cdn_redirect_url)],
                                Vec::new(),
                            )
                        } else if let Some(data) = st.blobs.get(dig) {
                            (
                                200,
                                vec![("Content-Type".into(), "application/octet-stream".into())],
                                data.clone(),
                            )
                        } else {
                            (404, vec![], b"blob not found".to_vec())
                        }
                    } else {
                        (404, vec![], b"not found".to_vec())
                    }
                };

                let reason = match status {
                    200 => "OK",
                    302 => "Found",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let mut out = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in resp_headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let mut s = stream;
                let _ = s.write_all(out.as_bytes());
                let _ = s.write_all(&body);
                let _ = s.flush();
            });
        }
    });

    (reg_addr, state, single_manifest_digest)
}

#[test]
fn test_oci_pull_multiarch_auth_redirect_gzip_zstd_usrmerge_whiteout_cache_and_s3_sync() {
    let basic_b64 = BASE64.encode("ci-bot:super-secret-pat");
    let (reg_addr, state, expected_manifest_digest) =
        build_mock_oci_fixture(Some(basic_b64.clone()), false, false);

    let tmp = TempDir::new().unwrap();
    let home_a = tmp.path().join("home_a");
    let home_b = tmp.path().join("home_b");
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();

    // Write a Docker config.json supplying credentials for the mock registry
    let docker_cfg = tmp.path().join("docker_config.json");
    fs::write(
        &docker_cfg,
        serde_json::to_vec(&json!({
            "auths": {
                format!("http://{reg_addr}"): {
                    "auth": basic_b64
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let store_cfg = parse_object_store_config(
        &format!("file://{}", bucket.display()),
        None,
        "us-east-1".to_string(),
        None,
        None,
        true,
    )
    .unwrap();
    let store = build_object_store(&store_cfg).unwrap();

    let ctx_a = AppContext {
        home_dir: home_a.clone(),
        sync_mode: SyncMode::Auto,
        object_store_cfg: Some(store_cfg.clone()),
        master_kek: None,
    };

    let opts = OciPullOptions {
        reference: format!("oci://{reg_addr}/org/app:v1"),
        name: None, // test deterministic auto-derived name!
        platform: None,
        username: None,
        password: None,
        registry_token: None,
        auth_file: Some(docker_cfg.clone()),
        use_docker_config: true,
        insecure_http: true,
        max_unpacked_bytes: 256 * 1024 * 1024,
        use_blob_cache: true,
        force: false,
        shared_blob_cache_dir: None,
        pull_timeout: None,
    };

    let manifest = pull_oci_image(&ctx_a, &opts, Some(store.as_ref())).unwrap();
    assert_eq!(manifest.name, "org-app-v1");
    assert_eq!(
        manifest.oci_digest.as_deref(),
        Some(expected_manifest_digest.as_str())
    );
    assert!(manifest.digest.is_some());
    assert_eq!(manifest.oci_workdir.as_deref(), Some("/app"));

    // Verify Bearer negotiation + cross-origin CDN redirect NEVER leaked Authorization header!
    assert_eq!(state.token_requests.load(Ordering::SeqCst), 1);
    assert_eq!(state.cdn_hits.load(Ordering::SeqCst), 1);
    assert!(
        !state.cdn_saw_auth_header.load(Ordering::SeqCst),
        "cross-origin blob redirect MUST strip Authorization header"
    );

    // Verify usrmerge symlink preservation, whiteouts, opaque dir pruning, and confined escape defense
    let rootfs = ImageManager::rootfs_dir(&ctx_a, &manifest.name).unwrap();
    assert!(
        fs::symlink_metadata(rootfs.join("bin"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "usrmerge /bin -> usr/bin symlink must be preserved across layers"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("usr/bin/mytool")).unwrap(),
        "#!/bin/sh\necho mytool\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("usr/bin/mytool_link")).unwrap(),
        "#!/bin/sh\necho mytool\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("run/service.pid")).unwrap(),
        "4242\n"
    );
    assert!(
        !rootfs.join("etc/secret.txt").exists(),
        ".wh.secret.txt must delete lower-layer file"
    );
    assert!(
        !rootfs.join("etc/.wh.secret.txt").exists(),
        "whiteout marker must not be materialized"
    );
    assert!(
        !rootfs.join("etc/app/old_a.txt").exists() && !rootfs.join("etc/app/old_b.txt").exists(),
        ".wh..wh..opq must prune lower-layer directory entries"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/app/new_c.txt")).unwrap(),
        "kept-new-c",
        ".wh..wh..opq must preserve files added by the same layer"
    );
    assert!(
        fs::metadata("/tmp/rsbx_oci_escape_abs_probe.txt").is_err()
            && fs::metadata("/tmp/rsbx_oci_escape_rel_probe.txt").is_err(),
        "symlink entries pointing to /tmp must NEVER touch host /tmp"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("tmp/rsbx_oci_escape_abs_probe.txt")).unwrap(),
        "confined-abs"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("tmp/rsbx_oci_escape_rel_probe.txt")).unwrap(),
        "confined-rel"
    );
    assert!(
        rootfs.join("opt/custom/bin/custom-cli").is_file()
            && (fs::metadata(rootfs.join("opt/custom/bin/custom-cli"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111)
                != 0
    );

    // Verify sanitized OCI default_env & sandbox inheritance + CLI listing
    assert_eq!(
        manifest.default_env.get("PYTHONUNBUFFERED").map(String::as_str),
        Some("1")
    );
    assert!(!manifest.default_env.contains_key("LD_PRELOAD"));
    assert!(!manifest.default_env.contains_key("HTTP_PROXY"));
    assert!(!manifest.default_env.contains_key("https_proxy"));
    assert!(!manifest.default_env.contains_key("RSANDBOX_KEYCHAIN_TOKEN"));
    assert!(!manifest.default_env.contains_key("SANDBOX_ID"));

    let mgr_a = SandboxManager::new(ctx_a.clone()).unwrap();
    let create_args = CreateArgs {
        name: Some("oci-sbx".to_string()),
        image: manifest.name.clone(),
        writable_rootfs: false,
        sync_rootfs_upper: false,
        sync_sealed_bins: false,
        storage_driver: StorageDriverKind::Auto,
        allow_cmds: None,
        net: None,
        bind_cli_net: Vec::new(),
        max_net_mb: 16,
        allow_private_net: false,
        limits_json: None,
        quota_mb: 128,
        timeout_ms: 10_000,
        memory_mb: None,
        memory_high_mb: None,
        memory_swap_mb: None,
        address_space_mb: None,
        cpu_cores: None,
        cpu_weight: None,
        pids_max: None,
        cgroup_mode: CgroupMode::Auto,
        env: vec!["APP_MODE=user-override".to_string()],
        encrypted: false,
    };
    let (sbx_cfg, _) = mgr_a.create(&create_args).unwrap();
    assert_eq!(
        sbx_cfg.env.get("PYTHONUNBUFFERED").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        sbx_cfg.env.get("APP_MODE").map(String::as_str),
        Some("user-override"),
        "explicit --env must override OCI image default_env"
    );
    let merged_path = sbx_cfg.env.get("PATH").unwrap();
    assert!(merged_path.contains("/opt/custom/bin"));
    assert!(merged_path.contains("/usr/bin"));
    assert!(
        !merged_path.contains("/workspace") && !merged_path.contains("/tmp"),
        "writable paths from OCI PATH must be filtered out: {merged_path}"
    );
    let (_, clis) = mgr_a.cli_list("oci-sbx").unwrap();
    assert!(
        clis.iter()
            .any(|c| c.name == "custom-cli" && c.path == "/opt/custom/bin/custom-cli"),
        "cli list should discover tools in OCI read-only PATH dirs: {clis:?}"
    );

    // Second pull with `--force` MUST reuse local content-addressed `.oci_blobs` cache (zero new layer blob downloads; only 1 config fetch!)
    let blobs_after_first = state.blob_download_count.load(Ordering::SeqCst);
    let cdn_after_first = state.cdn_hits.load(Ordering::SeqCst);
    let mut opts_second = opts.clone();
    opts_second.force = true;
    let manifest2 = pull_oci_image(&ctx_a, &opts_second, Some(store.as_ref())).unwrap();
    assert_eq!(manifest2.name, manifest.name);
    // Config blob is fetched once per pull (1), while all 3 layer blobs hit local `.oci_blobs` cache!
    assert_eq!(
        state.blob_download_count.load(Ordering::SeqCst),
        blobs_after_first + 1,
        "all 3 layer blobs must be served from local .oci_blobs cache"
    );
    assert_eq!(
        state.cdn_hits.load(Ordering::SeqCst),
        cdn_after_first,
        "cached redirected layer blob must not re-hit CDN"
    );

    // Cross-node hydration: fresh RSANDBOX_HOME with ZERO registry access hydrates the published
    // flattened image from Object Storage cleanly via `resolve_generation`!
    let ctx_b = AppContext {
        home_dir: home_b,
        sync_mode: SyncMode::Auto,
        object_store_cfg: Some(store_cfg),
        master_kek: None,
    };
    let (resolved_digest, hydrated_rootfs) = ImageManager::resolve_generation(
        &ctx_b,
        &manifest.name,
        manifest.digest.as_deref(),
        Some(store.as_ref()),
    )
    .unwrap();
    assert_eq!(Some(resolved_digest.as_str()), manifest.digest.as_deref());
    assert!(hydrated_rootfs.join("usr/bin/mytool").is_file());
    assert!(hydrated_rootfs.join("opt/custom/bin/custom-cli").is_file());
    assert!(
        fs::symlink_metadata(hydrated_rootfs.join("bin"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn metadata_only_oci_update_changes_generation_and_reaches_cold_workers() {
    let tmp = TempDir::new().unwrap();
    let store_url = format!("file://{}", tmp.path().join("bucket").display());
    let publisher = tmp.path().join("publisher");
    let warm_worker = tmp.path().join("warm-worker");
    let cold_worker = tmp.path().join("cold-worker");

    let mut tar = tar::Builder::new(Vec::new());
    append_regular(&mut tar, "etc/generation", 0o644, b"identical filesystem\n");
    let layer = tar.into_inner().unwrap();
    let layer_digest = sha256_prefixed(&layer);
    let platform = OciPlatform::default_linux_host();
    let mut objects = HashMap::new();
    objects.insert(
        format!("/v2/team/metadata/blobs/{layer_digest}"),
        ("application/octet-stream", layer.clone()),
    );
    for tag in ["v1", "v2", "race-a", "race-b"] {
        let config = serde_json::to_vec(&json!({
            "architecture": platform.architecture,
            "os": "linux",
            "config": {"Env": [format!("APP_GENERATION={tag}")]},
            "rootfs": {"type": "layers", "diff_ids": [layer_digest]}
        }))
        .unwrap();
        let config_digest = sha256_prefixed(&config);
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "size": config.len(), "digest": config_digest
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "size": layer.len(), "digest": layer_digest
            }]
        }))
        .unwrap();
        objects.insert(
            format!("/v2/team/metadata/blobs/{config_digest}"),
            ("application/octet-stream", config),
        );
        objects.insert(
            format!("/v2/team/metadata/manifests/{tag}"),
            ("application/vnd.oci.image.manifest.v1+json", manifest),
        );
    }
    let race = std::sync::Barrier::new(2);
    let registry = spawn_http_server(move |path, _| {
        if path.contains("/manifests/race-") {
            race.wait();
        }
        match objects.get(path) {
            Some((media_type, body)) => (
                200,
                vec![("Content-Type".into(), (*media_type).into())],
                body.clone(),
            ),
            None => (404, vec![], vec![]),
        }
    });
    let cli = |home: &std::path::Path, argv: &[&str]| {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rsandbox"))
            .arg("--home")
            .arg(home)
            .args(["--store-url", &store_url, "--json"])
            .args(argv)
            .output()
            .unwrap();
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(output.status.success(), "{response}");
        response["data"].clone()
    };
    let pull = |tag: &str, alias: &str, force: bool| {
        let reference = format!("oci://{registry}/team/metadata:{tag}");
        let mut args = vec!["image", "pull", &reference, "--as", alias, "--insecure-http"];
        if force {
            args.push("--force");
        }
        cli(&publisher, &args)
    };
    let create = |home: &std::path::Path, image: &str, name: &str| {
        cli(home, &["create", "--image", image, "--name", name]);
        cli(home, &["inspect", name])
    };

    let first = pull("v1", "app", false);
    let old = create(&warm_worker, "app", "old");
    assert_eq!(old["config"]["env"]["APP_GENERATION"], "v1");
    let second = pull("v2", "app", true);
    assert_ne!(first["digest"], second["digest"]);
    pull("v1", "other", false);

    for (worker, home) in [("warm", &warm_worker), ("cold", &cold_worker)] {
        let new = create(home, "app", &format!("{worker}-new"));
        assert_eq!(new["config"]["image_digest"], second["digest"]);
        assert_eq!(new["config"]["env"]["APP_GENERATION"], "v2");
        let other = create(home, "other", &format!("{worker}-other"));
        assert_eq!(other["config"]["env"]["APP_GENERATION"], "v1");
    }
    let restored = cli(&cold_worker, &["inspect", "old"]);
    assert_eq!(restored["config"]["image_digest"], first["digest"]);
    assert_eq!(restored["config"]["env"]["APP_GENERATION"], "v1");

    // Both processes have passed the remote existence check before the registry responds.
    let contenders = std::thread::scope(|scope| {
        let handles = ["race-a", "race-b"].map(|tag| {
            let store_url = &store_url;
            let home = tmp.path().join(tag);
            scope.spawn(move || {
                let reference = format!("oci://{registry}/team/metadata:{tag}");
                let output = std::process::Command::new(env!("CARGO_BIN_EXE_rsandbox"))
                    .arg("--home")
                    .arg(home)
                    .args(["--store-url", store_url, "--json", "image", "pull"])
                    .args([&reference, "--as", "race", "--insecure-http"])
                    .output()
                    .unwrap();
                let body: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                (tag, output.status.success(), body)
            })
        });
        handles.map(|handle| handle.join().unwrap())
    });
    let winner = contenders.iter().find(|(_, success, _)| *success).unwrap();
    let loser = contenders.iter().find(|(_, success, _)| !*success).unwrap();
    assert_eq!(loser.2["error"]["code"], "IMAGE_ALREADY_EXISTS");
    let published = create(&cold_worker, "race", "race-winner");
    assert_eq!(published["config"]["env"]["APP_GENERATION"], winner.0);
}

#[test]
fn test_oci_pull_security_fail_closed_digest_mismatch_http_refusal_and_platform_error() {
    let tmp = TempDir::new().unwrap();
    let ctx = AppContext {
        home_dir: tmp.path().join("home"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };

    // 1) Plain HTTP registry MUST be refused when `insecure_http == false`
    let (reg_addr, _, _) = build_mock_oci_fixture(None, false, false);
    let err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("{reg_addr}/org/app:v1"),
            insecure_http: false,
            use_docker_config: false,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RegistryError);

    // 2) Unsupported platform MUST return UnsupportedPlatform with available platforms listed
    let err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("{reg_addr}/org/app:v1"),
            platform: Some("linux/riscv64".to_string()),
            insecure_http: true,
            use_docker_config: false,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsupportedPlatform);
    assert!(err.message.contains("linux/riscv64"));

    // 3) Corrupted compressed layer blob MUST fail closed with RegistryError
    let (bad_blob_addr, _, _) = build_mock_oci_fixture(None, true, false);
    let err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("{bad_blob_addr}/org/app:v1"),
            name: Some("bad-blob-img".to_string()),
            insecure_http: true,
            use_docker_config: false,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RegistryError);
    assert!(
        !ImageManager::image_dir(&ctx, "bad-blob-img").unwrap().exists(),
        "failed pull must leave zero partial image directories"
    );

    // 4) Corrupted uncompressed `diff_id` MUST fail closed with RegistryError
    let (bad_diff_addr, _, _) = build_mock_oci_fixture(None, false, true);
    let err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("{bad_diff_addr}/org/app:v1"),
            name: Some("bad-diff-img".to_string()),
            insecure_http: true,
            use_docker_config: false,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RegistryError);
    assert!(err.message.contains("diff_id"));

    // 5) `credsStore` in docker config.json is never executed; 401 surfaces clear guidance
    let (auth_addr, _, _) =
        build_mock_oci_fixture(Some(BASE64.encode("alice:secret")), false, false);
    let helper_cfg = tmp.path().join("helper_docker_config.json");
    fs::write(
        &helper_cfg,
        serde_json::to_vec(&json!({
            "auths": {},
            "credsStore": "osxkeychain"
        }))
        .unwrap(),
    )
    .unwrap();
    let err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("{auth_addr}/org/app:v1"),
            auth_file: Some(helper_cfg),
            use_docker_config: true,
            insecure_http: true,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::RegistryError);
    assert!(err.message.contains("osxkeychain"));

    // 6) Tool schema security boundary: `--agent-safe` excludes image pull, `--include-admin` includes it
    let safe_schema = generate_tool_schema(SchemaFormat::Openai, false);
    let safe_names: Vec<&str> = safe_schema["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["function"]["name"].as_str())
        .collect();
    assert!(!safe_names.contains(&"rsandbox_admin_image_pull"));

    let admin_schema = generate_tool_schema(SchemaFormat::Openai, true);
    let admin_names: Vec<&str> = admin_schema["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["function"]["name"].as_str())
        .collect();
    assert!(admin_names.contains(&"rsandbox_admin_image_pull"));
}

#[test]
fn test_pass7_oci_security_symlink_scan_bomb_multigz_diff_ids_and_determinism() {
    let tmp = TempDir::new().unwrap();

    // 1) `scan_commands_with_extra_dirs` MUST stay confined inside rootfs and never escape
    //    via absolute symlink `/bin -> /usr/bin` to read host binaries outside rootfs.
    let fake_rootfs = tmp.path().join("fake_rootfs");
    fs::create_dir_all(fake_rootfs.join("usr/bin")).unwrap();
    fs::write(fake_rootfs.join("usr/bin/only-in-rootfs"), b"#!/bin/sh\n").unwrap();
    fs::set_permissions(
        fake_rootfs.join("usr/bin/only-in-rootfs"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("/usr/bin", fake_rootfs.join("bin")).unwrap();
    let cmds = ImageManager::scan_commands_with_extra_dirs(std::slice::from_ref(&fake_rootfs), &[]);
    assert_eq!(
        cmds,
        vec![(
            "only-in-rootfs".to_string(),
            "/usr/bin/only-in-rootfs".to_string()
        )],
        "absolute symlink /bin -> /usr/bin must remain confined inside rootfs and never leak host /usr/bin"
    );

    // 2) Trailing gzip decompression bomb appended after tar EOF MUST be rejected fail-closed!
    let mut small_tar = tar::Builder::new(Vec::new());
    let mut hdr = tar::Header::new_ustar();
    let body = b"hello\n";
    hdr.set_size(body.len() as u64);
    hdr.set_mode(0o644);
    hdr.set_cksum();
    small_tar
        .append_data(&mut hdr, "etc/hello.txt", &body[..])
        .unwrap();
    let small_tar_bytes = small_tar.into_inner().unwrap();

    let mut bomb_gz = Vec::new();
    {
        let mut enc = GzEncoder::new(&mut bomb_gz, Compression::fast());
        enc.write_all(&small_tar_bytes).unwrap();
        enc.finish().unwrap();
    }
    {
        // Append a second gzip member expanding to 3 MiB of trailing zeroes (> 1 MiB trailer cap)
        let mut enc = GzEncoder::new(&mut bomb_gz, Compression::fast());
        enc.write_all(&vec![0u8; 3 * 1024 * 1024]).unwrap();
        enc.finish().unwrap();
    }
    let bomb_file = tmp.path().join("bomb.tar.gz");
    fs::write(&bomb_file, &bomb_gz).unwrap();
    let bomb_dest = tmp.path().join("bomb_dest");
    let bomb_err =
        rsandbox::image::import::unpack_archive_rootless(&bomb_file, &bomb_dest).unwrap_err();
    assert_eq!(
        bomb_err.code,
        ErrorCode::InvalidArgument,
        "trailing gzip bomb must fail closed: {bomb_err:?}"
    );

    // 3) Multi-member concatenated gzip OCI layer MUST unpack completely via MultiGzDecoder!
    let split = small_tar_bytes.len() / 2;
    let mut multi_gz = Vec::new();
    {
        let mut enc1 = GzEncoder::new(&mut multi_gz, Compression::fast());
        enc1.write_all(&small_tar_bytes[..split]).unwrap();
        enc1.finish().unwrap();
        let mut enc2 = GzEncoder::new(&mut multi_gz, Compression::fast());
        enc2.write_all(&small_tar_bytes[split..]).unwrap();
        enc2.finish().unwrap();
    }
    let multi_dest = tmp.path().join("multi_dest");
    fs::create_dir_all(&multi_dest).unwrap();
    let mut budget = rsandbox::image::import::OciUnpackBudget::new(16 * 1024 * 1024);
    let mut gz_reader = flate2::read::MultiGzDecoder::new(&multi_gz[..]);
    rsandbox::image::import::unpack_oci_layer_reader(&mut gz_reader, &multi_dest, &mut budget)
        .unwrap();
    assert_eq!(
        fs::read_to_string(multi_dest.join("etc/hello.txt")).unwrap(),
        "hello\n"
    );

    // 4) Missing/empty `diff_ids` in OCI config MUST fail closed with `RegistryError`!
    let layer_gz = {
        let mut out = Vec::new();
        let mut enc = GzEncoder::new(&mut out, Compression::fast());
        enc.write_all(&small_tar_bytes).unwrap();
        enc.finish().unwrap();
        out
    };
    let layer_dig = format!("sha256:{}", hex::encode(Sha256::digest(&layer_gz)));
    let host_plat = OciPlatform::default_linux_host();
    let empty_diff_cfg = serde_json::to_vec(&json!({
        "architecture": host_plat.architecture,
        "os": "linux",
        "rootfs": { "type": "layers", "diff_ids": [] }
    }))
    .unwrap();
    let cfg_dig = format!("sha256:{}", hex::encode(Sha256::digest(&empty_diff_cfg)));
    let man_bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "size": empty_diff_cfg.len(),
            "digest": cfg_dig
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
            "size": layer_gz.len(),
            "digest": layer_dig
        }]
    }))
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let man_c = man_bytes.clone();
    let cfg_c = empty_diff_cfg.clone();
    let lyr_c = layer_gz.clone();
    let cfg_d = cfg_dig.clone();
    let lyr_d = layer_dig.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                    break;
                }
            }
            let (st, ct, body) = if path == "/v2/test/empty-diff/manifests/v1" {
                (200, "application/vnd.oci.image.manifest.v1+json", &man_c[..])
            } else if path == format!("/v2/test/empty-diff/blobs/{cfg_d}") {
                (200, "application/vnd.oci.image.config.v1+json", &cfg_c[..])
            } else if path == format!("/v2/test/empty-diff/blobs/{lyr_d}") {
                (200, "application/octet-stream", &lyr_c[..])
            } else {
                (404, "text/plain", b"not found".as_slice())
            };
            let hdr = format!(
                "HTTP/1.1 {st} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut s = stream;
            let _ = s.write_all(hdr.as_bytes());
            let _ = s.write_all(body);
        }
    });
    let ctx = AppContext {
        home_dir: tmp.path().join("home_empty_diff"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let diff_err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("oci://{addr}/test/empty-diff:v1"),
            insecure_http: true,
            use_docker_config: false,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(diff_err.code, ErrorCode::RegistryError);
    assert!(
        diff_err.message.contains("diff_ids"),
        "expected diff_ids error, got: {}",
        diff_err.message
    );

    // 5) Deterministic `pack_dir_targz_with_sha256` produces identical SHA-256 across separate trees!
    let tree1 = tmp.path().join("det1");
    let tree2 = tmp.path().join("det2");
    for t in [&tree1, &tree2] {
        fs::create_dir_all(t.join("a/b")).unwrap();
        fs::write(t.join("a/b/file1.txt"), b"deterministic-1").unwrap();
        fs::write(t.join("a/file2.txt"), b"deterministic-2").unwrap();
    }
    let sha1 = rsandbox::image::pack_dir_targz_with_sha256(&tree1, &tmp.path().join("d1.tar.gz"))
        .unwrap();
    let sha2 = rsandbox::image::pack_dir_targz_with_sha256(&tree2, &tmp.path().join("d2.tar.gz"))
        .unwrap();
    assert_eq!(sha1, sha2, "deterministic tar.gz packing must yield identical digests");
}

#[test]
fn test_phase2_tar_nonzero_nonfile_stream_budget_layer_cap_and_hydrated_cleanup() {
    let tmp = TempDir::new().unwrap();

    // 1) ST-04: Reject non-zero size on Directory and Fifo tar entries!
    for (entry_type, name) in [
        (tar::EntryType::Directory, "evil_dir"),
        (tar::EntryType::Fifo, "evil_fifo"),
    ] {
        let mut tar_buf = Vec::new();
        {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(entry_type);
            hdr.set_mode(0o755);
            hdr.set_size(4096);
            hdr.set_path(name).unwrap();
            hdr.set_cksum();
            tar_buf.extend_from_slice(hdr.as_bytes());
            tar_buf.extend_from_slice(&vec![0u8; 4096]);
            tar_buf.extend_from_slice(&[0u8; 1024]);
        }
        let dst = tmp.path().join(format!("dst_{name}"));
        let mut budget = rsandbox::image::import::OciUnpackBudget::new(1024 * 1024);
        let err = rsandbox::image::import::unpack_oci_layer_reader(&tar_buf[..], &dst, &mut budget)
            .unwrap_err();
        assert_eq!(
            err.code,
            ErrorCode::InvalidArgument,
            "non-zero payload on {name} must be rejected: {err:?}"
        );
    }

    // 2) ST-04: Cross-layer shared `stream_bytes_used` enforces cumulative stream cap!
    let mut small_budget = rsandbox::image::import::OciUnpackBudget::new(64 * 1024);
    small_budget.max_stream_bytes = 8 * 1024;
    let mut b_layer = tar::Builder::new(Vec::new());
    append_regular(&mut b_layer, "a.txt", 0o644, &vec![b'A'; 4096]);
    let layer_bytes = b_layer.into_inner().unwrap();
    let cross_dst = tmp.path().join("cross_layer_dst");
    rsandbox::image::import::unpack_oci_layer_reader(&layer_bytes[..], &cross_dst, &mut small_budget)
        .unwrap();
    assert!(small_budget.stream_bytes_used > 4096);
    // Second identical layer pushes cumulative stream_bytes_used over 8 KiB cap!
    assert!(
        rsandbox::image::import::unpack_oci_layer_reader(&layer_bytes[..], &cross_dst, &mut small_budget)
            .is_err(),
        "cross-layer stream_bytes_used must reject cumulative stream overflow"
    );

    // 3) ST-04: OCI manifest with >256 layers MUST be rejected!
    let host_plat = OciPlatform::default_linux_host();
    let cfg_json = serde_json::to_vec(&json!({
        "architecture": host_plat.architecture,
        "os": "linux",
        "rootfs": { "type": "layers", "diff_ids": vec![format!("sha256:{}", "a".repeat(64)); 257] }
    }))
    .unwrap();
    let cfg_dig = sha256_prefixed(&cfg_json);
    let layers: Vec<serde_json::Value> = (0..257)
        .map(|_| json!({
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "size": 1024,
            "digest": format!("sha256:{}", "b".repeat(64))
        }))
        .collect();
    let man_json = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": { "mediaType": "application/vnd.oci.image.config.v1+json", "size": cfg_json.len(), "digest": cfg_dig },
        "layers": layers
    }))
    .unwrap();
    let man_c = man_json.clone();
    let addr = spawn_http_server(move |path, _| {
        if path == "/v2/test/toomany/manifests/v1" {
            (200, vec![("Content-Type".into(), "application/vnd.oci.image.manifest.v1+json".into())], man_c.clone())
        } else {
            (404, vec![], b"not found".to_vec())
        }
    });
    let ctx = AppContext {
        home_dir: tmp.path().join("home_layers"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let layer_err = pull_oci_image(
        &ctx,
        &OciPullOptions {
            reference: format!("oci://{addr}/test/toomany:v1"),
            insecure_http: true,
            use_docker_config: false,
            ..Default::default()
        },
        None,
    )
    .unwrap_err();
    assert_eq!(layer_err.code, ErrorCode::RegistryError);
    assert!(layer_err.message.contains("256"), "got: {}", layer_err.message);

    // 4) ST-16: `ImageManager::remove` cleans up `.hydrated/{name}` alias!
    let img_ctx = AppContext {
        home_dir: tmp.path().join("home_hydrated"),
        sync_mode: SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let src_rootfs = tmp.path().join("src_rootfs");
    fs::create_dir_all(src_rootfs.join("bin")).unwrap();
    fs::write(src_rootfs.join("bin/sh"), b"#!/bin/sh\n").unwrap();
    rsandbox::image::import::import_image(&img_ctx, "hyd_img", &src_rootfs, false, None).unwrap();
    let hyd_dir = img_ctx.images_dir().join(".hydrated");
    fs::create_dir_all(&hyd_dir).unwrap();
    let hyd_alias = hyd_dir.join("hyd_img");
    fs::write(&hyd_alias, "a".repeat(64)).unwrap();
    assert!(hyd_alias.is_file());
    ImageManager::remove(&img_ctx, "hyd_img").unwrap();
    assert!(!hyd_alias.exists(), "ImageManager::remove must delete .hydrated/{{name}} alias");
}
