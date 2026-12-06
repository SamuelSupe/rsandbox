use axum::Router;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::post;
use rsandbox::config::{NetworkPolicy, ResourceLimits, StorageDriverKind};
use rsandbox::telemetry::{LogFormat, ObservabilityConfig, OtlpProtocol, init_tracing};
use rsandbox_orch::api::{build_controller_router, build_worker_router};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    CreateSandboxRequest, FsReadRequest, FsWriteRequest, SandboxInstance, SandboxProfile,
    SandboxState, SyncStrategy, WorkerRegisterRequest,
};
use rsandbox_orch::telemetry::{PROMETHEUS_CONTENT_TYPE, init_prometheus_recorder};
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn bin_path(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let target_dir = exe.parent().unwrap().parent().unwrap();
    let candidate = target_dir.join(name);
    assert!(
        candidate.is_file(),
        "expected binary at {} (run `cargo build --workspace` first)",
        candidate.display()
    );
    candidate
}

fn prepare_minimal_image(worker_home: &Path, store_url: &str, image_name: &str, scratch: &Path) {
    let rootfs = scratch.join(format!("img_{image_name}"));
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::create_dir_all(rootfs.join("workspace")).unwrap();
    fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();

    let out = Command::new(bin_path("rsandbox"))
        .args([
            "--home",
            worker_home.to_str().unwrap(),
            "--store-url",
            store_url,
            "--log-enabled=false",
            "--json",
            "image",
            "import",
            image_name,
            "--from",
            rootfs.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "image import failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn http_call_raw(
    method: &'static str,
    url: String,
    body: Option<Value>,
    headers: Vec<(String, String)>,
) -> (u16, BTreeMap<String, String>, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        let mut req = agent.request(method, &url);
        if body.is_some() {
            req = req.set("Content-Type", "application/json");
        }
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let resp_res = match body {
            Some(v) => req.send_string(&serde_json::to_string(&v).unwrap()),
            None => req.call(),
        };
        let (status, resp) = match resp_res {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(status, r)) => (status, r),
            Err(e) => panic!("{method} {url} transport error: {e}"),
        };
        let mut resp_headers = BTreeMap::new();
        for name in resp.headers_names() {
            if let Some(val) = resp.header(&name) {
                resp_headers.insert(name.to_ascii_lowercase(), val.to_string());
            }
        }
        let text = resp.into_string().unwrap_or_default();
        (status, resp_headers, text)
    })
    .await
    .unwrap()
}

fn find_span_attr<'a>(span: &'a Value, key: &str) -> Option<&'a Value> {
    span.get("attributes")?
        .as_array()?
        .iter()
        .find(|a| a.get("key").and_then(Value::as_str) == Some(key))
        .and_then(|a| a.get("value"))
}

#[tokio::test]
async fn test_observability_prometheus_metrics_toggle_request_id_and_otlp_propagation() {
    // 0) Verify production defaults: metrics ON, logs ON at info, OTLP tracing OFF.
    let defaults = ObservabilityConfig::default();
    assert!(defaults.metrics_enabled);
    assert!(defaults.log_enabled);
    assert!(defaults.log_level.is_none());
    assert_eq!(defaults.default_log_level, "info");
    assert!(!defaults.otlp_enabled);

    // 1) Spin up local mock OTLP HTTP/JSON collector capturing exported span batches.
    let captured_batches: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured_batches);
    let collector_app = Router::new().route(
        "/v1/traces",
        post(move |body: Bytes| {
            let cap = Arc::clone(&cap_clone);
            async move {
                if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                    cap.lock().unwrap().push(v);
                }
                (StatusCode::OK, "{}")
            }
        }),
    );
    let collector_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let collector_addr = collector_listener.local_addr().unwrap();
    let collector_url = format!("http://{collector_addr}/v1/traces");
    let _collector_task = tokio::spawn(async move {
        let _ = axum::serve(collector_listener, collector_app).await;
    });

    // 2) Initialize global Prometheus recorder (enabled by default) + OTLP HTTP/JSON tracing.
    assert!(init_prometheus_recorder(true).is_some());
    let obs_cfg = ObservabilityConfig {
        service_name: "rsandboxd-obs-e2e".to_string(),
        log_enabled: true,
        log_level: Some("info".to_string()),
        default_log_level: "info".to_string(),
        log_format: LogFormat::Json,
        metrics_enabled: true,
        otlp_enabled: true,
        otlp_endpoint: Some(collector_url),
        otlp_protocol: OtlpProtocol::HttpJson,
        otlp_sample_ratio: 1.0,
        otlp_headers: BTreeMap::new(),
        async_runtime: true,
    };
    let telemetry_guard = init_tracing(&obs_cfg).unwrap();
    assert!(telemetry_guard.otlp_enabled());

    // 3) Boot remote Worker + Controller over real loopback HTTP.
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("controller");
    let store_url = format!("file://{}", bucket_dir.display());
    prepare_minimal_image(&worker_home, &store_url, "obsimg", tmp.path());

    let api_token = "obs-admin-token-2026".to_string();
    let cluster_token = "obs-cluster-token-2026".to_string();

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "obs-worker-1".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: Some(WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 8,
            cache_budget_bytes: 256 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );
    let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wk_addr = wk_listener.local_addr().unwrap();
    let wk_url = format!("http://{wk_addr}");
    let wk_router = build_worker_router(
        Arc::clone(&worker),
        cluster_token.clone(),
        TicketSigner::new(&cluster_token),
    );
    let _wk_task = tokio::spawn(async move {
        let _ = axum::serve(wk_listener, wk_router).await;
    });

    let kms = Arc::new(LocalKeyProvider::from_sources(None, Some("obs-master-kek")).unwrap());
    let ctrl = ControllerEngine::new_async(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some(api_token.clone()),
            mcp_token: None,
            cluster_token: cluster_token.clone(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-obs-1".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .await
    .unwrap();
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = ctrl_listener.local_addr().unwrap();
    let ctrl_url = format!("http://{ctrl_addr}");
    let ctrl_router = build_controller_router(Arc::clone(&ctrl));
    let _ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, ctrl_router).await;
    });

    let auth_header = ("Authorization".to_string(), format!("Bearer {api_token}"));
    let cluster_header = ("X-Cluster-Token".to_string(), cluster_token.clone());

    // 4) Auto-generated X-Request-Id on /v1/healthz when omitted.
    let (st, hdrs, _) = http_call_raw("GET", format!("{ctrl_url}/v1/healthz"), None, vec![]).await;
    assert_eq!(st, 200);
    let auto_req_id = hdrs
        .get("x-request-id")
        .expect("expected auto-generated x-request-id response header");
    assert!(
        auto_req_id.starts_with("req_"),
        "expected req_ prefix, got '{auto_req_id}'"
    );

    // 4b) Unmatched 404 route MUST still return X-Request-Id and emit route="unmatched" metric;
    //     arbitrary custom HTTP methods MUST be normalized to method="OTHER" (zero cardinality DoS).
    let (st_404, hdrs_404, _) = http_call_raw(
        "GET",
        format!("{ctrl_url}/v1/nonexistent-pass6-probe"),
        None,
        vec![],
    )
    .await;
    assert_eq!(st_404, 404);
    assert!(
        hdrs_404.contains_key("x-request-id"),
        "404 unmatched response must include X-Request-Id header"
    );
    let (st_weird, hdrs_weird, _) = http_call_raw(
        "ARBITRARYMETH",
        format!("{ctrl_url}/v1/healthz"),
        None,
        vec![],
    )
    .await;
    assert_eq!(st_weird, 405);
    assert!(hdrs_weird.contains_key("x-request-id"));

    // 5) Register worker + upsert profile + create/start sandbox + fs write/read carrying
    //    explicit X-Request-Id & W3C traceparent.
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let traceparent = format!("00-{trace_id}-00f067aa0ba902b7-01");
    let custom_req_id = "req-e2e-trace-99";

    let reg = WorkerRegisterRequest {
        node_id: "obs-worker-1".to_string(),
        rpc_url: wk_url.clone(),
        direct_url: Some(wk_url.clone()),
        capabilities: worker.capabilities.clone(),
        max_sandboxes: 8,
        cache_budget_bytes: 256 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: worker.list_local_images(),
        image_digests: BTreeMap::new(),
    };
    let (st, _, body) = http_call_raw(
        "POST",
        format!("{ctrl_url}/internal/v2/nodes/register"),
        Some(serde_json::to_value(&reg).unwrap()),
        vec![cluster_header.clone()],
    )
    .await;
    assert_eq!(st, 200, "register failed: {body}");

    let prof = SandboxProfile {
        name: "obs-prof".to_string(),
        image: "obsimg".to_string(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Auto,
        allow_cmds: None,
        network_policy: NetworkPolicy::Isolated,
        bind_cli_net: Vec::new(),
        max_net_mb: 64,
        allow_private_net: false,
        limits: ResourceLimits::default(),
        encrypted: false,
        key_ref: None,
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 60,
        idle_ttl_secs: 0,
        min_warm_pool: 0,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    };
    let (st, _, body) = http_call_raw(
        "POST",
        format!("{ctrl_url}/v1/profiles"),
        Some(serde_json::to_value(&prof).unwrap()),
        vec![auth_header.clone()],
    )
    .await;
    assert_eq!(st, 200, "upsert profile failed: {body}");

    let create_req = CreateSandboxRequest {
        profile: "obs-prof".to_string(),
        name: Some("obs-sbx".to_string()),
        sandbox_type: None,
        mounts: Vec::new(),
        env: BTreeMap::new(),
        node_selector: BTreeMap::new(),
        idle_ttl_secs: Some(0),
        auto_start: true,
        require_linux_exec: false,
    };
    let (st, hdrs, body) = http_call_raw(
        "POST",
        format!("{ctrl_url}/v1/sandboxes"),
        Some(serde_json::to_value(&create_req).unwrap()),
        vec![
            auth_header.clone(),
            ("X-Request-Id".to_string(), custom_req_id.to_string()),
            ("traceparent".to_string(), traceparent.clone()),
        ],
    )
    .await;
    assert_eq!(st, 201, "create sandbox failed: {body}");
    assert_eq!(
        hdrs.get("x-request-id").map(String::as_str),
        Some(custom_req_id),
        "controller must echo inbound X-Request-Id"
    );
    let sbx: SandboxInstance = serde_json::from_str(&body).unwrap();
    assert_eq!(sbx.state, SandboxState::Running);
    assert_eq!(sbx.assigned_node.as_deref(), Some("obs-worker-1"));
    assert_eq!(sbx.lease_epoch, 1);

    let (st, hdrs, body) = http_call_raw(
        "POST",
        format!("{ctrl_url}/v1/sandboxes/{}/fs/write", sbx.id),
        Some(
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/hello.txt".to_string(),
                content: "observability-ok".to_string(),
                encoding: Default::default(),
                append: false,
                auto_wake: true,
            })
            .unwrap(),
        ),
        vec![
            auth_header.clone(),
            ("X-Request-Id".to_string(), custom_req_id.to_string()),
            ("traceparent".to_string(), traceparent.clone()),
        ],
    )
    .await;
    assert_eq!(st, 200, "fs/write failed: {body}");
    assert_eq!(
        hdrs.get("x-request-id").map(String::as_str),
        Some(custom_req_id)
    );

    let (st, _, body) = http_call_raw(
        "POST",
        format!("{ctrl_url}/v1/sandboxes/{}/fs/read", sbx.id),
        Some(
            serde_json::to_value(FsReadRequest {
                path: "/workspace/hello.txt".to_string(),
                max_bytes: 1024,
                auto_wake: true,
            })
            .unwrap(),
        ),
        vec![auth_header.clone()],
    )
    .await;
    assert_eq!(st, 200, "fs/read failed: {body}");
    assert!(body.contains("observability-ok"));

    // Exercise active-stream RAII gauge tracking (`inc` on open, `dec` back to 0 on drop).
    {
        let _stream_guard = rsandbox_orch::telemetry::track_active_stream("mcp_sse");
    }

    // 6) Scrape Controller Prometheus `/metrics` (enabled by default).
    let (st, hdrs, prom_ctrl) = http_call_raw(
        "GET",
        format!("{ctrl_url}/metrics"),
        None,
        vec![auth_header.clone()],
    )
    .await;
    assert_eq!(st, 200, "controller /metrics failed: {prom_ctrl}");
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    assert!(
        prom_ctrl.contains("# TYPE rsandboxd_http_requests_total counter"),
        "missing http counter in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("rsandboxd_http_request_duration_seconds_bucket"),
        "missing http duration histogram in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("rsandboxd_sandboxes_state{state=\"running\"} 1"),
        "missing running sandbox gauge in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("rsandboxd_nodes_state{state=\"ready\"} 1"),
        "missing ready node gauge in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("rsandboxd_wake_total{outcome=\"ok\"} 1"),
        "missing wake counter in:\n{prom_ctrl}"
    );
    // Low-cardinality route label check: must use Axum template `{id}`, NEVER concrete sandbox ID!
    assert!(
        prom_ctrl.contains("route=\"/v1/sandboxes/{id}/fs/write\""),
        "expected templated route label in:\n{prom_ctrl}"
    );
    assert!(
        !prom_ctrl.contains(&format!("route=\"/v1/sandboxes/{}", sbx.id)),
        "cardinality leak: raw sandbox_id appeared in Prometheus route label!"
    );
    assert!(
        prom_ctrl.contains("route=\"unmatched\",status=\"404\""),
        "expected unmatched 404 route metric in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("method=\"OTHER\""),
        "expected custom HTTP method normalized to OTHER in:\n{prom_ctrl}"
    );
    assert!(
        !prom_ctrl.contains("ARBITRARYMETH"),
        "cardinality DoS leak: arbitrary HTTP method appeared in Prometheus output!"
    );
    assert!(
        prom_ctrl.contains("# HELP rsandboxd_reconcile_leader"),
        "missing rsandboxd_reconcile_leader HELP description in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("# HELP rsandboxd_http_active_streams"),
        "missing rsandboxd_http_active_streams HELP description in:\n{prom_ctrl}"
    );
    assert!(
        prom_ctrl.contains("rsandboxd_http_active_streams{kind=\"mcp_sse\"} 0"),
        "expected dropped StreamGaugeGuard to return active_streams to 0 in:\n{prom_ctrl}"
    );

    // 7) Scrape Worker Prometheus `/metrics` with X-Cluster-Token.
    let (st, hdrs, prom_wk) = http_call_raw(
        "GET",
        format!("{wk_url}/metrics"),
        None,
        vec![cluster_header.clone()],
    )
    .await;
    assert_eq!(st, 200, "worker /metrics failed: {prom_wk}");
    assert_eq!(
        hdrs.get("content-type").map(String::as_str),
        Some(PROMETHEUS_CONTENT_TYPE)
    );
    assert!(
        prom_wk.contains("rsandboxd_worker_active_sandboxes{node_id=\"obs-worker-1\"} 1"),
        "missing worker active gauge in:\n{prom_wk}"
    );
    assert!(
        prom_wk.contains("rsandboxd_worker_fenced{node_id=\"obs-worker-1\"} 0"),
        "missing worker fenced gauge in:\n{prom_wk}"
    );

    // 8) Verify metrics can be disabled cleanly at runtime while /v1/healthz and JSON /v1/metrics stay up.
    ctrl.set_metrics_enabled(false);
    worker.set_metrics_enabled(false);
    let (st, _, _) = http_call_raw(
        "GET",
        format!("{ctrl_url}/metrics"),
        None,
        vec![auth_header.clone()],
    )
    .await;
    assert_eq!(st, 404, "controller /metrics should return 404 when disabled");
    let (st, _, _) = http_call_raw(
        "GET",
        format!("{wk_url}/metrics"),
        None,
        vec![cluster_header.clone()],
    )
    .await;
    assert_eq!(st, 404, "worker /metrics should return 404 when disabled");
    let (st, _, _) = http_call_raw(
        "GET",
        format!("{ctrl_url}/v1/metrics"),
        None,
        vec![auth_header.clone()],
    )
    .await;
    assert_eq!(st, 200, "existing JSON /v1/metrics must stay backwards-compatible");

    // 9) Flush OTLP exporter and verify BOTH Controller and Worker spans arrived over HTTP/JSON
    //    sharing the exact W3C `traceId` and carrying `request_id`, `sandbox_id`, `node_id`, `lease_epoch`!
    tokio::task::spawn_blocking(move || {
        telemetry_guard.shutdown();
    })
    .await
    .unwrap();

    let batches = captured_batches.lock().unwrap().clone();
    assert!(
        !batches.is_empty(),
        "expected mock OTLP collector to receive at least one ExportTraceServiceRequest batch"
    );
    let mut all_spans: Vec<Value> = Vec::new();
    for batch in &batches {
        if let Some(res_spans) = batch.get("resourceSpans").and_then(Value::as_array) {
            for rs in res_spans {
                if let Some(scope_spans) = rs.get("scopeSpans").and_then(Value::as_array) {
                    for ss in scope_spans {
                        if let Some(spans) = ss.get("spans").and_then(Value::as_array) {
                            all_spans.extend(spans.iter().cloned());
                        }
                    }
                }
            }
        }
    }
    let trace_spans: Vec<&Value> = all_spans
        .iter()
        .filter(|s| s.get("traceId").and_then(Value::as_str) == Some(trace_id))
        .collect();
    assert!(
        trace_spans.len() >= 2,
        "expected >= 2 correlated spans for traceId {trace_id}, got {}: {trace_spans:?}",
        trace_spans.len()
    );

    let has_controller_span = trace_spans.iter().any(|s| {
        find_span_attr(s, "role") == Some(&json!({"stringValue": "controller"}))
            && find_span_attr(s, "request_id") == Some(&json!({"stringValue": custom_req_id}))
    });
    assert!(
        has_controller_span,
        "expected controller http.request span with request_id={custom_req_id}; spans={trace_spans:?}"
    );

    let has_worker_span = trace_spans.iter().any(|s| {
        find_span_attr(s, "role") == Some(&json!({"stringValue": "worker"}))
            && find_span_attr(s, "request_id") == Some(&json!({"stringValue": custom_req_id}))
            && find_span_attr(s, "sandbox_id") == Some(&json!({"stringValue": sbx.id}))
            && find_span_attr(s, "node_id") == Some(&json!({"stringValue": "obs-worker-1"}))
            && find_span_attr(s, "lease_epoch").is_some()
    });
    assert!(
        has_worker_span,
        "expected worker http.request span propagated via W3C traceparent with request_id/sandbox_id/node_id/lease_epoch; spans={trace_spans:?}"
    );

    // 10) Verify CLI observability flags on `rsandbox` & `rsandboxd` and clean stdout JSON separation.
    let rsbx_out = Command::new(bin_path("rsandbox"))
        .args([
            "--home",
            tmp.path().join("cli_smoke").to_str().unwrap(),
            "--log-level",
            "info",
            "--log-format",
            "json",
            "--otlp-enabled=false",
            "--json",
            "list",
        ])
        .output()
        .unwrap();
    assert!(
        rsbx_out.status.success(),
        "rsandbox CLI smoke failed: stderr={}",
        String::from_utf8_lossy(&rsbx_out.stderr)
    );
    let stdout_json: Value = serde_json::from_slice(&rsbx_out.stdout).expect(
        "rsandbox --json stdout must stay strictly valid JSON with zero log contamination",
    );
    assert_eq!(stdout_json.get("ok"), Some(&json!(true)));

    let help_out = Command::new(bin_path("rsandboxd"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(help_out.status.success());
    let help_txt = String::from_utf8_lossy(&help_out.stdout);
    for flag in [
        "--metrics-enabled",
        "--log-enabled",
        "--log-level",
        "--log-format",
        "--otlp-enabled",
        "--otlp-endpoint",
        "--otlp-protocol",
        "--otlp-service-name",
        "--otlp-sample-ratio",
        "--otlp-header",
    ] {
        assert!(
            help_txt.contains(flag),
            "rsandboxd --help missing observability flag {flag}:\n{help_txt}"
        );
    }
}
