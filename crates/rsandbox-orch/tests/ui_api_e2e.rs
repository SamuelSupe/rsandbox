mod common;

use common::bin_path;
use chrono::Utc;
use rsandbox_orch::api::{ControllerRouterOptions, build_controller_router_with_options};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{AuditListResponse, AuditOutcome, PtyTicketResponse, UiBootstrapResponse};
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn make_controller_config(
    state_dir: PathBuf,
    api_token: Option<&str>,
    database_url: Option<String>,
) -> ControllerConfig {
    ControllerConfig {
        state_dir,
        store_url: None,
        s3_endpoint: None,
        s3_region: "us-east-1".to_string(),
        s3_access_key: None,
        s3_secret_key: None,
        s3_path_style: true,
        api_token: api_token.map(str::to_string),
        mcp_token: None,
        cluster_token: "test-cluster-token".to_string(),
        node_timeout_secs: 30,
        standalone_direct_url: None,
        max_running_sandboxes: None,
        default_idle_ttl_secs: None,
        database_url,
        db_max_connections: 8,
        controller_id: Some("ctrl-ui-test".to_string()),
        controller_lease_ttl_secs: 6,
    }
}

async fn spawn_router(app: axum::Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn http_call(
    method: &'static str,
    url: String,
    body: Option<Value>,
    headers: Vec<(String, String)>,
) -> (u16, BTreeMap<String, String>, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(15))
            .build();
        let mut req = agent.request(method, &url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let resp = match body {
            Some(v) => req
                .set("Content-Type", "application/json")
                .send_string(&v.to_string()),
            None => req.call(),
        };
        let (status, resp) = match resp {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("http request failed for {url}: {e}"),
        };
        let mut hdrs = BTreeMap::new();
        for name in resp.headers_names() {
            if let Some(val) = resp.header(&name) {
                hdrs.insert(name.to_ascii_lowercase(), val.to_string());
            }
        }
        let text = resp.into_string().unwrap_or_default();
        (status, hdrs, text)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn ui_router_security_headers_spa_fallback_etag_and_disable_flag() {
    let tmp = TempDir::new().unwrap();
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        make_controller_config(tmp.path().join("state"), Some("admin-secret"), None),
        kms,
        None,
    )
    .unwrap();

    // Enabled UI with embedded assets (or placeholder when ui/dist is absent)
    let base = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions {
            expose_mcp: true,
            ui_enabled: true,
            ui_dir: None,
        },
    ))
    .await;

    // 1. Root & /ui redirects
    let (st_root, hdr_root, _) = http_call("GET", format!("{base}/"), None, vec![]).await;
    assert_eq!(st_root, 307);
    assert_eq!(hdr_root.get("location").map(String::as_str), Some("/ui/"));

    let (st_ui, hdr_ui, _) = http_call("GET", format!("{base}/ui"), None, vec![]).await;
    assert_eq!(st_ui, 308);
    assert_eq!(hdr_ui.get("location").map(String::as_str), Some("/ui/"));

    // 2. /ui/ serves HTML with strict CSP, security headers, ETag, and no-cache
    let (st_idx, hdr_idx, body_idx) = http_call("GET", format!("{base}/ui/"), None, vec![]).await;
    assert_eq!(st_idx, 200);
    assert!(body_idx.contains("<!doctype html>") || body_idx.contains("<!DOCTYPE html>"));
    assert!(
        hdr_idx
            .get("content-type")
            .is_some_and(|v| v.contains("text/html"))
    );
    let csp = hdr_idx.get("content-security-policy").expect("CSP header");
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert_eq!(
        hdr_idx.get("x-frame-options").map(String::as_str),
        Some("DENY")
    );
    assert_eq!(
        hdr_idx.get("x-content-type-options").map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        hdr_idx.get("referrer-policy").map(String::as_str),
        Some("no-referrer")
    );
    assert_eq!(
        hdr_idx.get("cache-control").map(String::as_str),
        Some("no-cache")
    );
    let etag = hdr_idx.get("etag").expect("ETag header").clone();

    // 3. ETag conditional request returns 304 Not Modified
    let (st_304, _, body_304) = http_call(
        "GET",
        format!("{base}/ui/"),
        None,
        vec![("If-None-Match".to_string(), etag)],
    )
    .await;
    assert_eq!(st_304, 304);
    assert!(body_304.is_empty());

    // 4. SPA deep route falls back to index.html; missing static asset extension returns 404
    let (st_spa, hdr_spa, body_spa) = http_call(
        "GET",
        format!("{base}/ui/sandboxes/orch_deadbeef"),
        None,
        vec![],
    )
    .await;
    assert_eq!(st_spa, 200);
    assert_eq!(body_spa, body_idx);
    assert!(hdr_spa.contains_key("content-security-policy"));

    // 4b. When built UI bundle is embedded, verify real hashed JS asset is served immutably
    if rsandbox_orch::ui::is_embedded_bundle_built() {
        let marker = "src=\"/ui/assets/";
        let start = body_idx
            .find(marker)
            .expect("embedded index.html should reference /ui/assets/*.js");
        let after = &body_idx[start + "src=\"".len()..];
        let end = after.find('"').expect("closing quote for script src");
        let asset_path = &after[..end];
        let (st_js, hdr_js, body_js) = http_call("GET", format!("{base}{asset_path}"), None, vec![]).await;
        assert_eq!(st_js, 200);
        assert!(!body_js.is_empty());
        assert!(
            hdr_js
                .get("content-type")
                .is_some_and(|v| v.contains("javascript"))
        );
        assert!(
            hdr_js
                .get("cache-control")
                .is_some_and(|v| v.contains("immutable"))
        );
    }

    let (st_404, _, _) = http_call(
        "GET",
        format!("{base}/ui/assets/does-not-exist.js"),
        None,
        vec![],
    )
    .await;
    assert_eq!(st_404, 404);

    // 5. Traversal attempts are rejected
    let (st_trav, _, _) = http_call(
        "GET",
        format!("{base}/ui/..%2F..%2Fetc%2Fpasswd"),
        None,
        vec![],
    )
    .await;
    assert!(st_trav == 400 || st_trav == 404);

    // 6. Bootstrap endpoint is public and exposes only non-sensitive flags
    let (st_boot, _, body_boot) =
        http_call("GET", format!("{base}/v1/ui/bootstrap"), None, vec![]).await;
    assert_eq!(st_boot, 200);
    let boot: UiBootstrapResponse = serde_json::from_str(&body_boot).unwrap();
    assert!(boot.auth_required);
    assert!(boot.token_login_enabled);
    assert!(boot.oidc.is_none());
    assert_eq!(boot.ha_mode, "local");
    assert!(!boot.store_configured);
    assert!(boot.mcp_exposed);

    // 7. Disabled UI returns 404 on / and /ui/
    let base_off = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions {
            expose_mcp: false,
            ui_enabled: false,
            ui_dir: None,
        },
    ))
    .await;
    let (st_off_root, _, _) = http_call("GET", format!("{base_off}/"), None, vec![]).await;
    let (st_off_ui, _, _) = http_call("GET", format!("{base_off}/ui/"), None, vec![]).await;
    assert_eq!(st_off_root, 404);
    assert_eq!(st_off_ui, 404);

    // 8. Disk override (--ui-dir) serves custom assets and blocks symlink escape
    let ui_dir = tmp.path().join("custom_ui");
    fs::create_dir_all(ui_dir.join("assets")).unwrap();
    fs::write(ui_dir.join("index.html"), "<!doctype html><title>Custom</title>").unwrap();
    fs::write(ui_dir.join("assets/app.js"), "console.log('ok');").unwrap();
    let secret = tmp.path().join("secret.txt");
    fs::write(&secret, "TOP_SECRET").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&secret, ui_dir.join("assets/leak.txt")).unwrap();

    let base_disk = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions {
            expose_mcp: true,
            ui_enabled: true,
            ui_dir: Some(ui_dir),
        },
    ))
    .await;

    let (st_d_idx, _, body_d_idx) =
        http_call("GET", format!("{base_disk}/ui/"), None, vec![]).await;
    assert_eq!(st_d_idx, 200);
    assert!(body_d_idx.contains("Custom"));

    let (st_d_js, hdr_d_js, body_d_js) =
        http_call("GET", format!("{base_disk}/ui/assets/app.js"), None, vec![]).await;
    assert_eq!(st_d_js, 200);
    assert_eq!(body_d_js, "console.log('ok');");
    assert!(
        hdr_d_js
            .get("cache-control")
            .is_some_and(|v| v.contains("immutable"))
    );

    let (st_leak, _, body_leak) = http_call(
        "GET",
        format!("{base_disk}/ui/assets/leak.txt"),
        None,
        vec![],
    )
    .await;
    assert_eq!(st_leak, 404);
    assert!(!body_leak.contains("TOP_SECRET"));
}

#[tokio::test]
async fn ctl_ready_exits_cleanly_when_output_consumer_closes() {
    let base = spawn_router(axum::Router::new().route("/v1/readyz",
        axum::routing::get(|| async { axum::Json(json!({"ok": true})) }))).await;
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = tokio::process::Command::new(bin_path("rsandboxd"))
        .args(["ctl", "--url", &base, "ready"]).stdout(writer)
        .stderr(std::process::Stdio::piped()).spawn().unwrap().wait_with_output().await.unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

async fn assert_access_denial_audited(base: &str, auth: &[(String, String)]) {
    let query = |suffix: &str| format!("{base}/v1/audit?action=auth.denied&outcome=failure{suffix}");
    let (status, _, _) = http_call(
        "GET", format!("{base}/v1/profiles/private-path-sentinel?param=query-sentinel"), None,
        vec![("Authorization".into(), "Bearer secret-header-sentinel".into())],
    ).await;
    assert_eq!(status, 401);
    for _ in 0..40 {
        let (status, _, body) = http_call("GET", query(""), None, auth.to_vec()).await;
        assert_eq!(status, 200);
        let page: AuditListResponse = serde_json::from_str(&body).unwrap();
        if let Some(event) = page.events.iter().find(|e| e.detail == "GET /v1/profiles/{name} status=401") {
            assert_eq!(event.outcome, AuditOutcome::Failure);
            assert!(!body.contains("sentinel"));
            let ts = event.timestamp.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
            let (_, _, body) = http_call("GET", query(&format!("&since_ts={ts}")), None, auth.to_vec()).await;
            let inclusive: AuditListResponse = serde_json::from_str(&body).unwrap();
            assert!(inclusive.events.iter().any(|e| e.timestamp == event.timestamp));
            let (_, _, body) = http_call("GET", query(&format!("&before_ts={ts}")), None, auth.to_vec()).await;
            let exclusive: AuditListResponse = serde_json::from_str(&body).unwrap();
            assert!(exclusive.events.iter().all(|e| e.timestamp < event.timestamp));
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("missing access denial");
}

#[tokio::test]
async fn audit_endpoint_auth_filtering_and_pagination_local_mode() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        make_controller_config(state_dir.clone(), Some("audit-token"), None),
        kms,
        None,
    )
    .unwrap();

    // Seed audit events directly in chronological order via StateStore
    let store = rsandbox_orch::state::StateStore::new(&state_dir).unwrap();
    let t0 = Utc::now() - chrono::Duration::seconds(30);
    for (idx, (kind, sbx, node, detail)) in [
        ("profile_upsert", None, None, "profile py"),
        ("sandbox_create", Some("orch_a"), None, "created a"),
        ("sandbox_wake", Some("orch_a"), Some("node-1"), "woke a"),
        ("sandbox_create", Some("orch_b"), None, "created b"),
        ("node_drain", None, Some("node-1"), "drained node-1"),
    ]
    .into_iter()
    .enumerate()
    {
        let legacy = json!({
            "timestamp": t0 + chrono::Duration::seconds((idx as i64) * 5),
            "kind": kind, "sandbox_id": sbx, "node_id": node, "detail": detail
        });
        store.append_events_lines(&[legacy.to_string()]);
    }

    let base = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions::default(),
    ))
    .await;

    // 1. Unauthenticated /v1/audit must return 401
    let (st_unauth, _, _) = http_call("GET", format!("{base}/v1/audit"), None, vec![]).await;
    assert_eq!(st_unauth, 401);

    let auth = vec![("Authorization".to_string(), "Bearer audit-token".to_string())];

    // 2. Fetch page 1 (limit=2) -> newest first + has_more=true
    let (st_p1, _, body_p1) = http_call(
        "GET",
        format!("{base}/v1/audit?limit=2&outcome=unknown"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_p1, 200);
    let p1: AuditListResponse = serde_json::from_str(&body_p1).unwrap();
    assert_eq!(p1.events.len(), 2);
    assert!(p1.has_more);
    assert_eq!(p1.events[0].outcome, AuditOutcome::Unknown);
    assert_eq!(p1.events[0].kind, "node_drain");
    assert_eq!(p1.events[1].kind, "sandbox_create");
    assert_eq!(p1.events[1].sandbox_id.as_deref(), Some("orch_b"));

    // 3. Cursor pagination with before_ts (RFC 3339 Z format, safe in query strings)
    let cursor = p1.events[1]
        .timestamp
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    let (st_p2, _, body_p2) = http_call(
        "GET",
        format!("{base}/v1/audit?limit=10&before_ts={cursor}"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_p2, 200);
    let p2: AuditListResponse = serde_json::from_str(&body_p2).unwrap();
    assert_eq!(p2.events.len(), 3);
    assert!(!p2.has_more);
    assert_eq!(p2.events[0].kind, "sandbox_wake");

    // 4. Filter by sandbox_id and node_id
    let (st_f1, _, body_f1) = http_call(
        "GET",
        format!("{base}/v1/audit?sandbox_id=orch_a"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_f1, 200);
    let f1: AuditListResponse = serde_json::from_str(&body_f1).unwrap();
    assert_eq!(f1.events.len(), 2);
    assert!(f1.events.iter().all(|e| e.sandbox_id.as_deref() == Some("orch_a")));

    let (st_f2, _, body_f2) = http_call(
        "GET",
        format!("{base}/v1/audit?node_id=node-1&kind=node_drain"),
        None,
        auth,
    )
    .await;
    assert_eq!(st_f2, 200);
    let f2: AuditListResponse = serde_json::from_str(&body_f2).unwrap();
    assert_eq!(f2.events.len(), 1);
    assert_eq!(f2.events[0].detail, "drained node-1");

    // 5. Verify live profile mutation emits queryable audit event too
    let (st_prof, _, _) = http_call(
        "POST",
        format!("{base}/v1/profiles"),
        Some(json!({ "name": "ui-check" })),
        vec![("Authorization".to_string(), "Bearer audit-token".to_string())],
    )
    .await;
    assert_eq!(st_prof, 200);
    // Give async local audit batch writer a moment to flush
    ctrl.flush_state().await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (st_after, _, body_after) = http_call(
        "GET",
        format!("{base}/v1/audit?action=profile.upsert&outcome=success"),
        None,
        vec![("Authorization".to_string(), "Bearer audit-token".to_string())],
    )
    .await;
    assert_eq!(st_after, 200);
    let after: AuditListResponse = serde_json::from_str(&body_after).unwrap();
    assert!(after.events.iter().any(|e| e.detail.contains("ui-check") && e.outcome == AuditOutcome::Success));
    assert_access_denial_audited(&base, &[("Authorization".into(), "Bearer audit-token".into())]).await;
}

#[tokio::test]
async fn pg_ha_audit_events_query_and_pagination() {
    let Ok(db_url) = std::env::var("RSANDBOXD_TEST_DATABASE_URL") else {
        if matches!(std::env::var("RSANDBOX_REQUIRE_REAL_PG").as_deref(), Ok("1" | "true" | "TRUE")) {
            panic!("RSANDBOX_REQUIRE_REAL_PG=1 is set, but RSANDBOXD_TEST_DATABASE_URL is unset");
        }
        eprintln!("skipping pg_ha_audit_events_query_and_pagination (RSANDBOXD_TEST_DATABASE_URL not set)");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new_async(
        make_controller_config(tmp.path().join("pg_state"), Some("pg-audit-tok"), Some(db_url)),
        kms,
        None,
    )
    .await
    .unwrap();

    let base = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions::default(),
    ))
    .await;

    let auth = vec![("Authorization".to_string(), "Bearer pg-audit-tok".to_string())];
    let unique_prof = format!("ui-pg-audit-{}", Utc::now().timestamp_millis());

    let (st_p, _, _) = http_call(
        "POST",
        format!("{base}/v1/profiles"),
        Some(json!({ "name": unique_prof })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_p, 200);

    // Wait briefly for PG async audit batch flush
    let mut found = false;
    for _ in 0..20 {
        let (st, _, body) = http_call(
            "GET",
            format!("{base}/v1/audit?action=profile.upsert&outcome=success&limit=20"),
            None,
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        let resp: AuditListResponse = serde_json::from_str(&body).unwrap();
        if resp.events.iter().any(|e| e.detail.contains(&unique_prof) && e.id.is_some()) {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(found, "expected PG audit event for {unique_prof}");
    assert_access_denial_audited(&base, &auth).await;

    // Bootstrap reflects postgres_active_active HA mode
    let (st_b, _, body_b) = http_call("GET", format!("{base}/v1/ui/bootstrap"), None, vec![]).await;
    assert_eq!(st_b, 200);
    let boot: UiBootstrapResponse = serde_json::from_str(&body_b).unwrap();
    assert_eq!(boot.ha_mode, "postgres_active_active");
    assert!(boot.auth_required);

    let _ = ctrl.flush_state().await;
}

#[cfg(target_os = "linux")]
fn copy_elf_with_libs(src: &Path, rootfs: &Path) {
    let dest = rootfs.join(src.strip_prefix("/").unwrap());
    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    if !dest.exists() {
        fs::copy(src, &dest).unwrap();
    }
    if let Ok(out) = Command::new("ldd").arg(src).output() {
        let txt = String::from_utf8_lossy(&out.stdout);
        for tok in txt.split_whitespace() {
            if tok.starts_with('/') && Path::new(tok).is_file() {
                let lib_dst = rootfs.join(tok.trim_start_matches('/'));
                if !lib_dst.exists() {
                    fs::create_dir_all(lib_dst.parent().unwrap()).unwrap();
                    let _ = fs::copy(tok, &lib_dst);
                }
            }
        }
    }
}

fn import_minimal_image(worker_home: &Path, store_url: &str, name: &str, scratch: &Path) {
    let rootfs = scratch.join(format!("rootfs_{name}"));
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::create_dir_all(rootfs.join("workspace")).unwrap();
    #[cfg(target_os = "linux")]
    {
        for tool in ["/bin/sh", "/bin/echo", "/usr/bin/uname", "/bin/cat"] {
            let p = Path::new(tool);
            if p.is_file() {
                copy_elf_with_libs(p, &rootfs);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();
    }
    let out = Command::new(bin_path("rsandbox"))
        .args([
            "--home",
            worker_home.to_str().unwrap(),
            "--store-url",
            store_url,
            "--log-enabled=false",
            "image",
            "import",
            name,
            "--from",
            rootfs.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "image import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(target_os = "linux")]
async fn run_raw_ws_pty_roundtrip(host_port: &str, path_and_query: &str, ticket: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let mut stream = TcpStream::connect(host_port).await.unwrap();
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    // Read HTTP 101 response headers
    let mut hdr_buf = Vec::new();
    let mut tmp = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF during WS handshake");
        hdr_buf.push(tmp[0]);
    }
    let hdr_str = String::from_utf8_lossy(&hdr_buf);
    assert!(
        hdr_str.starts_with("HTTP/1.1 101"),
        "expected 101 Switching Protocols, got: {hdr_str}"
    );

    fn encode_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | opcode);
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else {
            assert!(payload.len() <= u16::MAX as usize);
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        frame
    }

    // Send first-frame JSON auth message (text opcode 0x1), then resize & shell command.
    let auth_msg = serde_json::json!({ "type": "auth", "ticket": ticket }).to_string();
    stream
        .write_all(&encode_client_frame(0x1, auth_msg.as_bytes()))
        .await
        .unwrap();
    let resize_msg = br#"{"type":"resize","cols":96,"rows":28}"#;
    stream
        .write_all(&encode_client_frame(0x1, resize_msg))
        .await
        .unwrap();
    let cmd_msg = b"printf 'PTY_%s_OK\\n' E2E; exit 0\n";
    stream
        .write_all(&encode_client_frame(0x2, cmd_msg))
        .await
        .unwrap();

    // Read server frames until close or marker observed
    let mut captured = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        let mut b2 = [0u8; 2];
        match tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut b2)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let opcode = b2[0] & 0x0f;
        let len_byte = b2[1] & 0x7f;
        let len: usize = match len_byte {
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).await.unwrap();
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                stream.read_exact(&mut ext).await.unwrap();
                u64::from_be_bytes(ext) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).await.unwrap();
        }
        if opcode == 0x8 {
            break;
        }
        if opcode == 0x1 || opcode == 0x2 {
            captured.extend_from_slice(&payload);
            if String::from_utf8_lossy(&captured).contains("PTY_E2E_OK") {
                break;
            }
        }
    }
    String::from_utf8_lossy(&captured).into_owned()
}

#[tokio::test]
async fn new_control_plane_apis_image_delete_stream_mkdir_snapshots_net_events_and_pty() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    fs::create_dir_all(&bucket_dir).unwrap();
    fs::create_dir_all(&worker_home).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());

    import_minimal_image(&worker_home, &store_url, "img-keep", tmp.path());
    import_minimal_image(&worker_home, &store_url, "img-del", tmp.path());
    import_minimal_image(&worker_home, &store_url, "_versions", tmp.path());

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "standalone-test".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home.clone(),
            store: Some(WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 8,
            cache_budget_bytes: 512 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );

    let mut cfg = make_controller_config(tmp.path().join("ctrl_state"), Some("cp-tok"), None);
    cfg.store_url = Some(store_url.clone());
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(cfg, kms, Some(Arc::clone(&worker))).unwrap();

    // Refresh local standalone worker node registration with imported images
    let hb = worker.snapshot_heartbeat_request().await;
    let _ = ctrl.heartbeat_node(hb).await;

    let base = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions::default(),
    ))
    .await;
    let auth = vec![("Authorization".to_string(), "Bearer cp-tok".to_string())];

    // 1. Upsert profiles referencing img-keep and img-del
    let (st_p1, _, _) = http_call(
        "POST",
        format!("{base}/v1/profiles"),
        Some(json!({ "name": "prof-keep", "image": "img-keep" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_p1, 200);
    let (st_p2, _, _) = http_call(
        "POST",
        format!("{base}/v1/profiles"),
        Some(json!({ "name": "prof-del", "image": "img-del" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_p2, 200);

    // 2. DELETE /v1/images/img-del rejects with 409 when referenced, succeeds with ?force=true
    let (st_del_conflict, _, _) = http_call(
        "DELETE",
        format!("{base}/v1/images/img-del"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_del_conflict, 409);

    let (st_del_ok, _, _) = http_call(
        "DELETE",
        format!("{base}/v1/images/img-del?force=true"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_del_ok, 200);

    let (st_del_404, _, _) = http_call(
        "DELETE",
        format!("{base}/v1/images/img-del?force=true"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_del_404, 404);

    let (status, _, body) = http_call(
        "DELETE",
        format!("{base}/v1/images/_versions"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let output = std::process::Command::new(bin_path("rsandbox"))
        .arg("--home")
        .arg(tmp.path().join("cold-worker"))
        .args(["--store-url", &store_url, "create", "--image", "img-keep"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "removing an alias must preserve other image generations: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 3. POST /v1/images/pull/stream returns NDJSON progress events (`resolving` -> `error` on closed port)
    let (st_stream, hdr_stream, body_stream) = http_call(
        "POST",
        format!("{base}/v1/images/pull/stream"),
        Some(json!({
            "reference": "127.0.0.1:1/test/nonexistent:v1",
            "insecure_http": true
        })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_stream, 200);
    assert!(
        hdr_stream
            .get("content-type")
            .is_some_and(|v| v.contains("application/x-ndjson"))
    );
    let lines: Vec<Value> = body_stream
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .collect();
    assert!(
        lines.iter().any(|v| v.get("stage").and_then(|s| s.as_str()) == Some("resolving")),
        "expected resolving stage in stream: {body_stream}"
    );
    assert!(
        lines.iter().any(|v| v.get("stage").and_then(|s| s.as_str()) == Some("error")),
        "expected error stage in stream: {body_stream}"
    );

    // 4. Create sandbox + fs/mkdir + snapshots roundtrip
    let (st_sbx, _, body_sbx) = http_call(
        "POST",
        format!("{base}/v1/sandboxes"),
        Some(json!({ "profile": "prof-keep", "name": "cp-sbx" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_sbx, 201, "create sandbox failed: {body_sbx}");
    let sbx: Value = serde_json::from_str(&body_sbx).unwrap();
    let sbx_id = sbx["id"].as_str().unwrap().to_string();

    // 4a. Default SQLite repository (/workspace/data.db) MUST already be initialized upon startup!
    let (st_db_s, _, body_db_s) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/db/schema"),
        Some(json!({})),
        auth.clone(),
    )
    .await;
    assert_eq!(st_db_s, 200, "db/schema failed: {body_db_s}");
    let db_schema_val: Value = serde_json::from_str(&body_db_s).unwrap();
    assert_eq!(db_schema_val["db_path"], "/workspace/data.db");
    assert_eq!(db_schema_val["exists"], true);
    assert_eq!(db_schema_val["tables"].as_array().unwrap().len(), 0);

    let (st_db_q, _, body_db_q) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/db/query"),
        Some(json!({ "sql": "SELECT 1 AS ready" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_db_q, 200, "immediate db/query on fresh sandbox failed: {body_db_q}");
    let db_q_val: Value = serde_json::from_str(&body_db_q).unwrap();
    assert_eq!(db_q_val["rows"][0]["ready"], 1);

    // Older sandboxes can wake with a saved workspace that has no default database.
    for (operation, request) in [
        ("fs/delete", json!({ "path": "/workspace/data.db" })),
        ("shutdown", json!({ "mode": "stop" })),
        ("start", json!({})),
    ] {
        let (status, _, body) = http_call(
            "POST",
            format!("{base}/v1/sandboxes/{sbx_id}/{operation}"),
            Some(request),
            auth.clone(),
        )
        .await;
        assert_eq!(status, 200, "{operation}: {body}");
    }
    let (status, _, body) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/db/query"),
        Some(json!({ "sql": "SELECT 1 AS ready", "auto_wake": false })),
        auth.clone(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let reopened: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(reopened["rows"][0]["ready"], 1);

    let (st_mkdir, _, body_mkdir) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/fs/mkdir"),
        Some(json!({ "path": "/workspace/nested/dir" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_mkdir, 200, "fs/mkdir failed: {body_mkdir}");

    let (st_w1, _, _) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/fs/write"),
        Some(json!({ "path": "/workspace/nested/dir/state.txt", "content": "version-1" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_w1, 200);

    // Snapshot create
    let (st_snap_c, _, body_snap_c) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/snapshots"),
        Some(json!({ "name": "v1" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_snap_c, 201, "snapshot create failed: {body_snap_c}");

    // Snapshot list
    let (st_snap_l, _, body_snap_l) = http_call(
        "GET",
        format!("{base}/v1/sandboxes/{sbx_id}/snapshots"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_snap_l, 200);
    let snap_list: Value = serde_json::from_str(&body_snap_l).unwrap();
    assert_eq!(snap_list["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(snap_list["snapshots"][0]["name"], "v1");

    // Mutate file, then restore snapshot and verify rollback!
    let (st_w2, _, _) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/fs/write"),
        Some(json!({ "path": "/workspace/nested/dir/state.txt", "content": "version-2-mutated" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_w2, 200);

    let (st_snap_r, _, body_snap_r) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/snapshots/v1/restore"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_snap_r, 200, "snapshot restore failed: {body_snap_r}");

    let (st_read, _, body_read) = http_call(
        "POST",
        format!("{base}/v1/sandboxes/{sbx_id}/fs/read"),
        Some(json!({ "path": "/workspace/nested/dir/state.txt" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st_read, 200);
    let read_val: Value = serde_json::from_str(&body_read).unwrap();
    assert_eq!(read_val["content"], "version-1");

    // Snapshot delete
    let (st_snap_d, _, _) = http_call(
        "DELETE",
        format!("{base}/v1/sandboxes/{sbx_id}/snapshots/v1"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_snap_d, 200);

    // 5. Net events endpoint
    let (st_net, _, body_net) = http_call(
        "GET",
        format!("{base}/v1/sandboxes/{sbx_id}/net-events?limit=50"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_net, 200, "net-events failed: {body_net}");
    let net_val: Value = serde_json::from_str(&body_net).unwrap();
    assert!(net_val["events"].is_array());

    let (st_net_bad, _, _) = http_call(
        "GET",
        format!("{base}/v1/sandboxes/{sbx_id}/net-events?action=invalid"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st_net_bad, 400);

    // 6. TicketSigner domain isolation (LeaseTicket != PtyTicket)
    let signer = TicketSigner::new("domain-test-secret");
    let (lease_tok, _) = signer.sign("sbx1", "r1", "n1", 1, 60).unwrap();
    let (pty_tok, _) = signer.sign_pty("sbx1", "r1", "n1", 1, 30).unwrap();
    assert!(signer.verify_pty(&lease_tok).is_err());
    assert!(signer.verify(&pty_tok).is_err());
    assert_eq!(signer.verify_pty(&pty_tok).unwrap().purpose, "pty");

    // 7. Live interactive PTY WebSocket test on Linux!
    #[cfg(target_os = "linux")]
    {
        let (st_pt, _, body_pt) = http_call(
            "POST",
            format!("{base}/v1/sandboxes/{sbx_id}/pty/ticket"),
            Some(json!({ "auto_wake": true })),
            auth.clone(),
        )
        .await;
        assert_eq!(st_pt, 200, "pty ticket failed: {body_pt}");
        let pt: PtyTicketResponse = serde_json::from_str(&body_pt).unwrap();
        assert_eq!(pt.sandbox_id, sbx_id);
        let host_port = base.strip_prefix("http://").unwrap();
        // Query-string ?ticket=... must be rejected with 400 Bad Request before upgrade.
        let (st_q, _, body_q) = http_call(
            "GET",
            format!("{base}{}?ticket={}&cols=80&rows=24", pt.ws_path, pt.ticket),
            None,
            vec![],
        )
        .await;
        assert_eq!(st_q, 400, "query ?ticket= must be rejected: {body_q}");
        assert!(body_q.contains("initial WebSocket auth message"));

        let ws_path = format!("{}?cols=80&rows=24&shell=/bin/sh", pt.ws_path);
        let output = run_raw_ws_pty_roundtrip(host_port, &ws_path, &pt.ticket).await;
        assert!(
            output.contains("PTY_E2E_OK"),
            "expected PTY_E2E_OK in live PTY output, got: {output:?}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = std::marker::PhantomData::<PtyTicketResponse>;
    }
}
