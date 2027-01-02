mod common;

use common::bin_path;
use rsandbox::config::{NetworkPolicy, ResourceLimits, StorageDriverKind};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox_orch::api::build_controller_router;
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    CreateSandboxRequest, MetricsSnapshot, SandboxInstance, SandboxProfile, SandboxState,
    SandboxToolSpec, SandboxType, ShutdownMode, ShutdownSandboxRequest, SyncStrategy, ToolBinding,
    TypeSessionMode, VolumeKind, VolumeMountRequest,
};
#[cfg(target_os = "linux")]
use rsandbox_orch::model::{ArgSpec, ToolOutputFormat};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn prepare_test_image(worker_home: &Path, store_url: &str, image_name: &str, scratch: &Path) {
    let rootfs = scratch.join(format!("img_{image_name}"));
    fs::create_dir_all(rootfs.join("bin")).unwrap();
    fs::create_dir_all(rootfs.join("usr/bin")).unwrap();
    fs::create_dir_all(rootfs.join("workspace")).unwrap();
    fs::create_dir_all(rootfs.join("data")).unwrap();

    #[cfg(target_os = "linux")]
    {
        for tool in [
            "/bin/sh",
            "/bin/cat",
            "/bin/echo",
            "/bin/ls",
            "/bin/sleep",
            "/usr/bin/sleep",
            "/bin/touch",
            "/bin/mkdir",
            "/usr/bin/mkdir",
            "/usr/bin/printf",
            "/bin/printf",
            "/bin/rm",
            "/usr/bin/curl",
        ] {
            let src = Path::new(tool);
            if src.is_file() {
                copy_linux_elf_with_libs(src, &rootfs);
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

#[cfg(target_os = "linux")]
fn copy_linux_elf_with_libs(host_bin: &Path, rootfs: &Path) {
    let rel = host_bin.strip_prefix("/").unwrap();
    let dst = rootfs.join(rel);
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).unwrap();
    }
    if !dst.exists() {
        fs::copy(host_bin, &dst).unwrap();
    }
    if let Ok(out) = Command::new("ldd").arg(host_bin).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            for tok in line.split_whitespace() {
                if tok.starts_with('/') && Path::new(tok).is_file() {
                    let lib_rel = Path::new(tok).strip_prefix("/").unwrap();
                    let lib_dst = rootfs.join(lib_rel);
                    if !lib_dst.exists() {
                        if let Some(p) = lib_dst.parent() {
                            fs::create_dir_all(p).unwrap();
                        }
                        let _ = fs::copy(tok, &lib_dst);
                    }
                }
            }
        }
    }
}

fn make_profile(name: &str, image: &str, encrypted: bool, min_warm: usize) -> SandboxProfile {
    SandboxProfile {
        name: name.to_string(),
        image: image.to_string(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Auto,
        allow_cmds: None,
        network_policy: NetworkPolicy::Isolated,
        bind_cli_net: Vec::new(),
        max_net_mb: 64,
        allow_private_net: false,
        limits: ResourceLimits::default(),
        encrypted,
        key_ref: None,
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 60,
        idle_ttl_secs: 300,
        min_warm_pool: min_warm,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    }
}

async fn http_post_raw(
    url: String,
    body: Value,
    headers: Vec<(String, String)>,
) -> (u16, Option<String>, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        let mut r = agent.post(&url).set("Content-Type", "application/json");
        for (k, v) in headers {
            r = r.set(&k, &v);
        }
        match r.send_string(&serde_json::to_string(&body).unwrap()) {
            Ok(resp) => {
                let status = resp.status();
                let sid = resp.header("mcp-session-id").map(str::to_string);
                let txt = resp.into_string().unwrap_or_default();
                (status, sid, txt)
            }
            Err(ureq::Error::Status(status, resp)) => {
                let sid = resp.header("mcp-session-id").map(str::to_string);
                let txt = resp.into_string().unwrap_or_default();
                (status, sid, txt)
            }
            Err(e) => panic!("POST {url} failed: {e}"),
        }
    })
    .await
    .unwrap()
}

async fn http_delete_json(url: String, headers: Vec<(String, String)>) -> (u16, Value) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        let mut r = agent.delete(&url);
        for (k, v) in headers {
            r = r.set(&k, &v);
        }
        match r.call() {
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.into_string().unwrap_or_default();
                (st, serde_json::from_str(&txt).unwrap_or(Value::Null))
            }
            Err(ureq::Error::Status(st, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                (st, serde_json::from_str(&txt).unwrap_or(Value::Null))
            }
            Err(e) => panic!("DELETE {url} failed: {e}"),
        }
    })
    .await
    .unwrap()
}

async fn http_get_json<T: serde::de::DeserializeOwned + Send + 'static>(
    url: String,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        let mut r = agent.get(&url);
        for (k, v) in headers {
            r = r.set(&k, &v);
        }
        match r.call() {
            Ok(resp) => {
                let st = resp.status();
                let txt = resp.into_string().unwrap();
                (st, serde_json::from_str(&txt).unwrap())
            }
            Err(ureq::Error::Status(st, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                (st, serde_json::from_str(&txt).unwrap())
            }
            Err(e) => panic!("GET {url} failed: {e}"),
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn test_native_mcp_server_types_isolation_sse_ephemeral_and_stdio_bridge() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());

    // Seed read-only knowledge base dataset in object storage
    let store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    store
        .put("datasets/docs/q4.txt", b"REVENUE_Q4_999M", None)
        .unwrap();

    prepare_test_image(&worker_home, &store_url, "mcpimg", tmp.path());

    let kms = Arc::new(
        LocalKeyProvider::from_sources(None, Some("mcp-master-kek-2026")).unwrap(),
    );
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "mcp-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home.clone(),
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 16,
            cache_budget_bytes: 512 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: Some("api-tok-mcp".to_string()),
            cluster_token: "cluster-sec-mcp".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer api-tok-mcp".to_string())];

    // 0) Verify Bearer auth enforcement on /mcp
    let (unauth_st, _, _) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
        Vec::new(),
    )
    .await;
    assert_eq!(unauth_st, 401);

    // 1) Register Profiles: encrypted stateful profile + warm-pooled ephemeral profile
    for prof in [
        make_profile("prof-enc", "mcpimg", true, 0),
        make_profile("prof-ephem", "mcpimg", false, 1),
    ] {
        let (st, _, body) = http_post_raw(
            format!("{base_url}/v1/profiles"),
            serde_json::to_value(&prof).unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200, "profile upsert failed: {body}");
    }

    // Replenish Warm Pool for ephemeral profile
    ctrl.run_reconcile_tick().await;
    let (_, m_pre): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert_eq!(m_pre.sandboxes_warm_pooled, 1);

    // 2) Connect SSE client to GET /mcp BEFORE registering types to verify live `listChanged`!
    let sse_url = format!("{base_url}/mcp");
    let (sse_ready_tx, sse_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let sse_handle = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_read(Duration::from_secs(10))
            .build();
        let resp = agent
            .get(&sse_url)
            .set("Authorization", "Bearer api-tok-mcp")
            .set("Accept", "text/event-stream")
            .call()
            .expect("GET /mcp SSE failed");
        assert_eq!(resp.status(), 200);
        let reader = BufReader::new(resp.into_reader());
        let mut ready_tx = Some(sse_ready_tx);
        let mut saw_list_changed = false;
        for line in reader.lines().take(12) {
            let line = line.unwrap();
            if line.starts_with(": connected")
                && let Some(tx) = ready_tx.take()
            {
                let _ = tx.send(());
            }
            if line.contains("notifications/tools/list_changed") {
                saw_list_changed = true;
                break;
            }
        }
        saw_list_changed
    });
    tokio::time::timeout(Duration::from_secs(5), sse_ready_rx)
        .await
        .expect("timed out waiting for GET /mcp SSE :connected handshake")
        .expect("SSE ready sender dropped");

    // 3) Register Stateful SandboxType `doc_analyst` (with FsWrite/FsRead/FsList + Linux ExecArgv)
    #[allow(unused_mut)]
    let mut doc_tools = vec![
        SandboxToolSpec {
            name: "save_summary".to_string(),
            description: "Save a markdown report inside /workspace/reports".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "minLength": 1 },
                    "content": { "type": "string" }
                },
                "required": ["filename", "content"],
                "additionalProperties": false
            }),
            binding: ToolBinding::FsWrite {
                path_template: "/workspace/reports/{{filename}}".to_string(),
                base_dir: "/workspace/reports".to_string(),
                content_param: "content".to_string(),
                append: false,
                append_param: None,
                encoding_param: None,
                allow_subpaths: false,
            },
        },
        SandboxToolSpec {
            name: "read_summary".to_string(),
            description: "Read a markdown report from /workspace/reports".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "filename": { "type": "string", "minLength": 1 }
                },
                "required": ["filename"],
                "additionalProperties": false
            }),
            binding: ToolBinding::FsRead {
                path_template: "/workspace/reports/{{filename}}".to_string(),
                base_dir: "/workspace/reports".to_string(),
                max_bytes: 16_384,
                allow_subpaths: false,
                multimodal: false,
            },
        },
    ];

    #[cfg(target_os = "linux")]
    {
        doc_tools.push(SandboxToolSpec {
            name: "safe_echo".to_string(),
            description: "Echo a literal argument safely without shell interpolation".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "msg": { "type": "string", "minLength": 1 },
                    "no_newline": { "type": "boolean" }
                },
                "required": ["msg"],
                "additionalProperties": false
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/echo".to_string(),
                args: vec![
                    ArgSpec::FlagIfTrue {
                        name: "no_newline".to_string(),
                        flag: "-n".to_string(),
                    },
                    ArgSpec::Param {
                        name: "msg".to_string(),
                        prefix: None,
                        omit_if_empty: false,
                    },
                ],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: BTreeMap::new(),
                workdir: "/workspace".to_string(),
                timeout_ms: Some(10_000),
                output_format: ToolOutputFormat::Text,
            },
        });
        doc_tools.push(SandboxToolSpec {
            name: "read_dataset_doc".to_string(),
            description: "Read Q4 dataset mounted read-only at /data/docs/q4.txt".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/cat".to_string(),
                args: vec![ArgSpec::Literal {
                    value: "/data/docs/q4.txt".to_string(),
                }],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: BTreeMap::new(),
                workdir: "/workspace".to_string(),
                timeout_ms: Some(10_000),
                output_format: ToolOutputFormat::Text,
            },
        });
    }

    let doc_type = SandboxType {
        name: "doc_analyst".to_string(),
        description: "Encrypted document analyst workspace".to_string(),
        profile: "prof-enc".to_string(),
        session_mode: TypeSessionMode::Stateful,
        default_mounts: vec![VolumeMountRequest {
            name: "docs".to_string(),
            kind: VolumeKind::ObjectStoreRo,
            source: "datasets/docs".to_string(),
            target: None,
            mode: None,
            allow_exec: false,
            plaintext: false,
        }],
        tools: doc_tools,
        updated_at: chrono::Utc::now(),
    };
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&doc_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert doc_analyst failed: {body}");

    // Verify SSE stream received live `notifications/tools/listChanged`!
    assert!(
        sse_handle.await.unwrap(),
        "SSE stream did not receive notifications/tools/list_changed"
    );

    // Register a second Stateful type `other_type` (to verify cross-type isolation)
    let other_type = SandboxType {
        name: "other_type".to_string(),
        description: "Separate domain type".to_string(),
        profile: "prof-enc".to_string(),
        session_mode: TypeSessionMode::Stateful,
        default_mounts: Vec::new(),
        tools: vec![SandboxToolSpec {
            name: "list_ws".to_string(),
            description: "List workspace files".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
            binding: ToolBinding::FsList {
                path_template: "/workspace".to_string(),
                base_dir: "/workspace".to_string(),
                allow_subpaths: false,
            },
        }],
        updated_at: chrono::Utc::now(),
    };
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&other_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert other_type failed: {body}");

    // Register an Ephemeral SandboxType (uses WarmPool + auto-destroys after tool call!)
    let ephem_tool = {
        #[cfg(target_os = "linux")]
        {
            SandboxToolSpec {
                name: "json_echo".to_string(),
                description: "Return structured JSON from ephemeral sandbox".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "tag": { "type": "string", "minLength": 1 }
                    },
                    "required": ["tag"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::ExecArgv {
                    executable: "/bin/echo".to_string(),
                    args: vec![ArgSpec::Param {
                        name: "tag".to_string(),
                        prefix: None,
                        omit_if_empty: false,
                    }],
                    stdin_param: None,
                    env_params: BTreeMap::new(),
                    keychain_env: BTreeMap::new(),
                    workdir: "/workspace".to_string(),
                    timeout_ms: Some(10_000),
                    output_format: ToolOutputFormat::Json,
                },
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            SandboxToolSpec {
                name: "ephem_write".to_string(),
                description: "Write a scratch note in an ephemeral sandbox".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "text": { "type": "string", "minLength": 1 }
                    },
                    "required": ["text"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsWrite {
                    path_template: "/workspace/ephem.txt".to_string(),
                    base_dir: "/workspace".to_string(),
                    content_param: "text".to_string(),
                    append: false,
                    append_param: None,
                    encoding_param: None,
                    allow_subpaths: false,
                },
            }
        }
    };
    let ephem_type = SandboxType {
        name: "quick_runner".to_string(),
        description: "Stateless ephemeral tool runner".to_string(),
        profile: "prof-ephem".to_string(),
        session_mode: TypeSessionMode::Ephemeral,
        default_mounts: Vec::new(),
        tools: vec![ephem_tool],
        updated_at: chrono::Utc::now(),
    };
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&ephem_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert quick_runner failed: {body}");

    // 4) MCP Handshake (`initialize` + `notifications/initialized` + `tools/list`) on `/mcp`
    let (st, sid_opt, body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-agent", "version": "1.0" }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(sid_opt.is_some(), "expected Mcp-Session-Id header");
    let init_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(init_json["result"]["capabilities"]["tools"]["listChanged"], true);

    let (notif_st, _, notif_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        auth.clone(),
    )
    .await;
    assert_eq!(notif_st, 202);
    assert!(notif_body.is_empty());

    let (st, _, list_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let list_json: Value = serde_json::from_str(&list_body).unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    let tool_names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

    // Must expose ONLY business tools — ZERO lifecycle/admin/raw-exec tools!
    assert!(tool_names.contains(&"doc_analyst__save_summary"));
    assert!(tool_names.contains(&"doc_analyst__read_summary"));
    assert!(tool_names.contains(&"other_type__list_ws"));
    for forbidden in [
        "up", "start", "shutdown", "hibernate", "destroy", "migrate", "exec", "profile", "node",
    ] {
        assert!(
            !tool_names.contains(&forbidden),
            "MCP must NOT expose lifecycle/admin tool '{forbidden}'"
        );
    }

    // Verify Stateful tool injects required `sandbox_id`, Ephemeral tool does NOT
    let save_tool = tools
        .iter()
        .find(|t| t["name"] == "doc_analyst__save_summary")
        .unwrap();
    assert!(save_tool["inputSchema"]["properties"]["sandbox_id"].is_object());
    assert!(
        save_tool["inputSchema"]["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "sandbox_id")
    );
    let ephem_schema = tools
        .iter()
        .find(|t| t["name"].as_str().unwrap().starts_with("quick_runner__"))
        .unwrap();
    assert!(ephem_schema["inputSchema"]["properties"].get("sandbox_id").is_none());

    // 5) Create Stateful sandboxes via external REST API (omitting `profile` to verify type->profile resolution!)
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: String::new(),
            sandbox_type: Some("doc_analyst".to_string()),
            name: Some("session-doc-1".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create doc_analyst sandbox failed: {body}");
    let doc_sbx: SandboxInstance = serde_json::from_str(&body).unwrap();
    assert_eq!(doc_sbx.profile, "prof-enc");
    assert_eq!(doc_sbx.sandbox_type.as_deref(), Some("doc_analyst"));

    // Deleting referenced type without `?force=true` must return 409 Conflict
    let (del_st, _) =
        http_delete_json(format!("{base_url}/v1/types/doc_analyst"), auth.clone()).await;
    assert_eq!(del_st, 409);

    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: String::new(),
            sandbox_type: Some("other_type".to_string()),
            name: Some("session-other-1".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create other_type sandbox failed: {body}");
    let other_sbx: SandboxInstance = serde_json::from_str(&body).unwrap();

    // 6) Verify Pinned `/mcp/sandboxes/{id}` exposes local tool names with NO `sandbox_id`
    let (st, _, pinned_list_body) = http_post_raw(
        format!("{base_url}/mcp/sandboxes/{}", doc_sbx.id),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let pinned_list: Value = serde_json::from_str(&pinned_list_body).unwrap();
    let pinned_tools = pinned_list["result"]["tools"].as_array().unwrap();
    assert!(pinned_tools.iter().any(|t| t["name"] == "save_summary"));
    assert!(pinned_tools.iter().all(|t| !t["name"].as_str().unwrap().contains("__")));
    assert!(pinned_tools
        .iter()
        .all(|t| t["inputSchema"]["properties"].get("sandbox_id").is_none()));

    // 7) Invoke `save_summary` via pinned endpoint, then externally HIBERNATE, then auto-wake via MCP!
    let (st, _, save_body) = http_post_raw(
        format!("{base_url}/mcp/sandboxes/{}", doc_sbx.id),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "save_summary",
                "arguments": {
                    "filename": "q4.md",
                    "content": "CONFIDENTIAL_MCP_REPORT_2026"
                }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let save_resp: Value = serde_json::from_str(&save_body).unwrap();
    assert_eq!(save_resp["result"]["isError"], false, "save_summary failed: {save_resp}");

    // Hibernate via external REST API
    let (st, _, hib_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{}/shutdown", doc_sbx.id),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 3_000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "hibernate failed: {hib_body}");
    let hib_sbx: SandboxInstance = serde_json::from_str(&hib_body).unwrap();
    assert_eq!(hib_sbx.state, SandboxState::Hibernated);

    // Verify encrypted ciphertext in object storage (ZERO plaintext!)
    let rsbx_id = doc_sbx.rsandbox_id.as_ref().unwrap();
    let remote_blob = store
        .get(&format!("sandboxes/{rsbx_id}/workspace/reports/q4.md"))
        .unwrap()
        .expect("encrypted report object must exist in bucket");
    assert!(remote_blob.starts_with(b"RSBXENC1"));
    assert!(
        !remote_blob
            .windows(b"CONFIDENTIAL_MCP_REPORT_2026".len())
            .any(|w| w == b"CONFIDENTIAL_MCP_REPORT_2026")
    );

    // Now invoke `doc_analyst__read_summary` on global `/mcp` while Hibernated -> transparent auto-wake!
    let (st, _, read_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "doc_analyst__read_summary",
                "arguments": {
                    "sandbox_id": doc_sbx.id,
                    "filename": "q4.md"
                }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let read_resp: Value = serde_json::from_str(&read_body).unwrap();
    assert_eq!(read_resp["result"]["isError"], false, "auto-wake read failed: {read_resp}");
    assert_eq!(
        read_resp["result"]["content"][0]["text"],
        "CONFIDENTIAL_MCP_REPORT_2026"
    );

    // 8) Cross-type isolation check: calling `doc_analyst__read_summary` with `other_sbx.id` MUST fail!
    let (st, _, cross_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "doc_analyst__read_summary",
                "arguments": {
                    "sandbox_id": other_sbx.id,
                    "filename": "q4.md"
                }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let cross_resp: Value = serde_json::from_str(&cross_body).unwrap();
    assert_eq!(cross_resp["result"]["isError"], true);
    assert!(
        cross_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("does not match required sandbox type")
    );

    // 9) Path traversal check on FsRead -> blocked with `isError: true`
    let (st, _, trav_body) = http_post_raw(
        format!("{base_url}/mcp/sandboxes/{}", doc_sbx.id),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "read_summary",
                "arguments": { "filename": "../secret.txt" }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let trav_resp: Value = serde_json::from_str(&trav_body).unwrap();
    assert_eq!(trav_resp["result"]["isError"], true);

    // 10) Linux real execution checks: mounted RO dataset + shell injection immunity!
    #[cfg(target_os = "linux")]
    {
        let (st, _, ds_body) = http_post_raw(
            format!("{base_url}/mcp/sandboxes/{}", doc_sbx.id),
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": "read_dataset_doc", "arguments": {} }
            }),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        let ds_resp: Value = serde_json::from_str(&ds_body).unwrap();
        assert_eq!(ds_resp["result"]["isError"], false, "read_dataset_doc failed: {ds_resp}");
        assert!(
            ds_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("REVENUE_Q4_999M")
        );

        let payload = "$(touch /workspace/pwned); id";
        let (st, _, inj_body) = http_post_raw(
            format!("{base_url}/mcp/sandboxes/{}", doc_sbx.id),
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "safe_echo",
                    "arguments": { "msg": payload, "no_newline": true }
                }
            }),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        let inj_resp: Value = serde_json::from_str(&inj_body).unwrap();
        assert_eq!(inj_resp["result"]["isError"], false);
        assert_eq!(inj_resp["result"]["content"][0]["text"], payload);
        assert!(
            !worker_home
                .join("sandboxes")
                .join(rsbx_id)
                .join("workspace/pwned")
                .exists(),
            "shell injection payload must NEVER execute!"
        );
    }

    // 11) Ephemeral tool call -> hits Warm Pool, returns structuredContent, and auto-destroys!
    let (_, m_before_ephem): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    let running_before = m_before_ephem.sandboxes_running;

    #[cfg(target_os = "linux")]
    let ephem_call = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "quick_runner__json_echo",
            "arguments": { "tag": "{\"status\":\"ok\",\"count\":42}" }
        }
    });
    #[cfg(not(target_os = "linux"))]
    let ephem_call = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "quick_runner__ephem_write",
            "arguments": { "text": "ephemeral-run" }
        }
    });

    let (st, _, ephem_body) = http_post_raw(format!("{base_url}/mcp"), ephem_call, auth.clone()).await;
    assert_eq!(st, 200);
    let ephem_resp: Value = serde_json::from_str(&ephem_body).unwrap();
    assert_eq!(ephem_resp["result"]["isError"], false, "ephemeral call failed: {ephem_resp}");
    assert!(
        ephem_resp["result"]["structuredContent"].is_object(),
        "expected structuredContent in ephemeral response: {ephem_resp}"
    );
    #[cfg(target_os = "linux")]
    assert_eq!(ephem_resp["result"]["structuredContent"]["count"], 42);

    let (_, m_after_ephem): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert!(
        m_after_ephem.warm_pool_claims_total >= 1,
        "ephemeral call should have claimed Warm Pool"
    );
    assert_eq!(
        m_after_ephem.sandboxes_running, running_before,
        "ephemeral sandbox must be destroyed immediately after tool call"
    );

    // 12) Real `rsandboxd mcp-stdio` subprocess E2E (pinned to `doc_sbx.id`)
    let stdio_base = base_url.clone();
    let stdio_sbx = doc_sbx.id.clone();
    let stdio_results = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin_path("rsandboxd"))
            .args([
                "mcp-stdio",
                "--url",
                &stdio_base,
                "--sandbox",
                &stdio_sbx,
                "--token",
                "api-tok-mcp",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rsandboxd mcp-stdio");

        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": 100,
                    "method": "initialize",
                    "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "stdio-test", "version": "1.0" } }
                })
            )
            .unwrap();
            // Notification must produce ZERO stdout lines
            writeln!(
                stdin,
                "{}",
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                json!({ "jsonrpc": "2.0", "id": 101, "method": "tools/list" })
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": { "name": "read_summary", "arguments": { "filename": "q4.md" } }
                })
            )
            .unwrap();
            stdin.flush().unwrap();
        }

        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "mcp-stdio exited with {:?}, stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line"))
            .collect();
        lines
    })
    .await
    .unwrap();

    assert_eq!(
        stdio_results.len(),
        3,
        "expected exactly 3 responses (notification must be silent): {stdio_results:?}"
    );
    assert_eq!(stdio_results[0]["id"], 100);
    assert_eq!(stdio_results[0]["result"]["serverInfo"]["name"], "rsandbox-orchestrator");
    assert_eq!(stdio_results[1]["id"], 101);
    assert!(stdio_results[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["name"] == "read_summary"));
    assert_eq!(stdio_results[2]["id"], 102);
    assert_eq!(stdio_results[2]["result"]["isError"], false);
    assert_eq!(
        stdio_results[2]["result"]["content"][0]["text"],
        "CONFIDENTIAL_MCP_REPORT_2026"
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_mcp_strict_protocol_security_concurrency_and_cancellation() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();

    prepare_test_image(&worker_home, &store_url, "strictimg", tmp.path());

    let kms = Arc::new(
        LocalKeyProvider::from_sources(None, Some("strict-master-kek-2026")).unwrap(),
    );
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "strict-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home.clone(),
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 16,
            cache_budget_bytes: 512 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: state_dir.clone(),
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: Some("strict-tok".to_string()),
            cluster_token: "strict-cluster".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer strict-tok".to_string())];

    // 1) Register profiles
    for prof in [
        make_profile("strict-enc", "strictimg", true, 0),
        make_profile("strict-ephem", "strictimg", false, 2),
    ] {
        let (st, _, body) = http_post_raw(
            format!("{base_url}/v1/profiles"),
            serde_json::to_value(&prof).unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200, "upsert profile failed: {body}");
    }
    ctrl.run_reconcile_tick().await;

    // 2) Registration-time security rejections on POST /v1/types
    let escaping_type = SandboxType {
        name: "bad_escape".to_string(),
        description: "Must fail static confinement".to_string(),
        profile: "strict-enc".to_string(),
        session_mode: TypeSessionMode::Stateful,
        default_mounts: Vec::new(),
        tools: vec![SandboxToolSpec {
            name: "read_any".to_string(),
            description: "Escapes base_dir".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "f": { "type": "string" } },
                "required": ["f"]
            }),
            binding: ToolBinding::FsRead {
                base_dir: "/workspace/reports".to_string(),
                path_template: "/workspace/other/{{f}}".to_string(),
                max_bytes: 1024,
                allow_subpaths: false,
                multimodal: false,
            },
        }],
        updated_at: chrono::Utc::now(),
    };
    let (st, _, _) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&escaping_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 400, "escaping template must be rejected at registration");

    // Register valid Stateful type `notes_app` + valid Ephemeral type `ephem_app`
    let notes_type = SandboxType {
        name: "notes_app".to_string(),
        description: "Notes workspace".to_string(),
        profile: "strict-enc".to_string(),
        session_mode: TypeSessionMode::Stateful,
        default_mounts: Vec::new(),
        tools: vec![
            SandboxToolSpec {
                name: "put_note".to_string(),
                description: "Put note".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": {
                        "key": { "type": "string", "minLength": 1 },
                        "val": { "type": "string" }
                    },
                    "required": ["key", "val"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsWrite {
                    base_dir: "/workspace/notes".to_string(),
                    path_template: "/workspace/notes/{{key}}".to_string(),
                    content_param: "val".to_string(),
                    append: false,
                    append_param: None,
                    encoding_param: None,
                    allow_subpaths: false,
                },
            },
            SandboxToolSpec {
                name: "get_note".to_string(),
                description: "Get note".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "key": { "type": "string", "minLength": 1 } },
                    "required": ["key"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsRead {
                    base_dir: "/workspace/notes".to_string(),
                    path_template: "/workspace/notes/{{key}}".to_string(),
                    max_bytes: 8192,
                    allow_subpaths: false,
                    multimodal: false,
                },
            },
        ],
        updated_at: chrono::Utc::now(),
    };
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&notes_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert notes_app failed: {body}");

    // Profile still referenced by `notes_app` MUST NOT be deletable (409 Conflict)!
    let (del_prof_st, _) =
        http_delete_json(format!("{base_url}/v1/profiles/strict-enc"), auth.clone()).await;
    assert_eq!(
        del_prof_st, 409,
        "deleting profile referenced by SandboxType must return 409"
    );

    #[allow(unused_mut)]
    let mut ephem_tools = vec![SandboxToolSpec {
        name: "scratch_write".to_string(),
        description: "Write scratch in ephemeral sandbox".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": { "msg": { "type": "string", "minLength": 1 } },
            "required": ["msg"],
            "additionalProperties": false
        }),
        binding: ToolBinding::FsWrite {
            base_dir: "/workspace".to_string(),
            path_template: "/workspace/out.txt".to_string(),
            content_param: "msg".to_string(),
            append: false,
            append_param: None,
            encoding_param: None,
            allow_subpaths: false,
        },
    }];
    #[cfg(target_os = "linux")]
    ephem_tools.push(SandboxToolSpec {
        name: "slow_sleep".to_string(),
        description: "Sleep inside ephemeral sandbox for cancellation test".to_string(),
        input_schema: json!({ "type": "object", "properties": {}, "additionalProperties": false }),
        binding: ToolBinding::ExecArgv {
            executable: "/bin/sleep".to_string(),
            args: vec![ArgSpec::Literal {
                value: "5".to_string(),
            }],
            stdin_param: None,
            env_params: BTreeMap::new(),
            keychain_env: BTreeMap::new(),
            workdir: "/workspace".to_string(),
            timeout_ms: Some(15_000),
            output_format: ToolOutputFormat::Text,
        },
    });
    let ephem_type = SandboxType {
        name: "ephem_app".to_string(),
        description: "Ephemeral app".to_string(),
        profile: "strict-ephem".to_string(),
        session_mode: TypeSessionMode::Ephemeral,
        default_mounts: Vec::new(),
        tools: ephem_tools,
        updated_at: chrono::Utc::now(),
    };
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&ephem_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert ephem_app failed: {body}");

    // 3) JSON-RPC 2.0 & MCP protocol torture tests
    // 3a) Malformed JSON -> -32700
    let bad_json_url = format!("{base_url}/mcp");
    let parse_err: Value = tokio::task::spawn_blocking(move || {
        let resp = ureq::post(&bad_json_url)
            .set("Authorization", "Bearer strict-tok")
            .set("Content-Type", "application/json")
            .send_string("{not valid json")
            .unwrap();
        assert_eq!(resp.status(), 200);
        serde_json::from_str(&resp.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(parse_err["error"]["code"], -32700);

    // 3b) Empty batch -> -32600; oversized batch (33 items > 32) -> -32600
    let (_, _, empty_batch_body) =
        http_post_raw(format!("{base_url}/mcp"), json!([]), auth.clone()).await;
    let empty_batch_json: Value = serde_json::from_str(&empty_batch_body).unwrap();
    assert_eq!(empty_batch_json["error"]["code"], -32600);

    let big_batch: Vec<Value> = (0..33)
        .map(|i| json!({"jsonrpc":"2.0","id":i,"method":"ping"}))
        .collect();
    let (_, _, big_batch_body) =
        http_post_raw(format!("{base_url}/mcp"), Value::Array(big_batch), auth.clone()).await;
    let big_batch_json: Value = serde_json::from_str(&big_batch_body).unwrap();
    assert_eq!(big_batch_json["error"]["code"], -32600);

    // 3c) Unknown method -> -32601; non-object params/arguments -> -32602
    let (_, _, unk_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({"jsonrpc":"2.0","id":1,"method":"unknown/method"}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&unk_body).unwrap()["error"]["code"], -32601);

    let (_, _, bad_params_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":"not_an_object"}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&bad_params_body).unwrap()["error"]["code"], -32602);

    let (_, _, bad_args_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"notes_app__get_note","arguments":[1,2]}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&bad_args_body).unwrap()["error"]["code"], -32602);

    // 3d) Protocol version negotiation (2024-11-05, 2025-06-18, fallback -> 2025-03-26)
    for (req_ver, exp_ver) in [
        ("2024-11-05", "2024-11-05"),
        ("2025-06-18", "2025-06-18"),
        ("1999-01-01", "2025-03-26"),
    ] {
        let (_, _, init_body) = http_post_raw(
            format!("{base_url}/mcp"),
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":req_ver}}),
            auth.clone(),
        )
        .await;
        let v: Value = serde_json::from_str(&init_body).unwrap();
        assert_eq!(v["result"]["protocolVersion"], exp_ver);
    }

    // 3e) tools/list exposes standard MCP annotations
    let (_, _, list_body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/list"}),
        auth.clone(),
    )
    .await;
    let list_v: Value = serde_json::from_str(&list_body).unwrap();
    let get_note_tool = list_v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "notes_app__get_note")
        .unwrap();
    assert_eq!(get_note_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(get_note_tool["annotations"]["idempotentHint"], true);

    // 3f) DELETE /mcp returns 200 ok
    let (del_mcp_st, del_mcp_body) = http_delete_json(format!("{base_url}/mcp"), auth.clone()).await;
    assert_eq!(del_mcp_st, 200);
    assert_eq!(del_mcp_body["ok"], true);

    // 3g) Pinned SSE for nonexistent sandbox returns 404!
    let bad_sse_url = format!("{base_url}/mcp/sandboxes/does-not-exist");
    let bad_sse_status = tokio::task::spawn_blocking(move || {
        match ureq::get(&bad_sse_url)
            .set("Authorization", "Bearer strict-tok")
            .call()
        {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(e) => panic!("unexpected err: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(bad_sse_status, 404);

    // 4) Create `notes_app` sandbox + verify Pinned SSE filters unrelated type changes!
    let (st, _, sbx_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: String::new(),
            sandbox_type: Some("notes_app".to_string()),
            name: Some("notes-1".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create notes-1 failed: {sbx_body}");
    let notes_sbx: SandboxInstance = serde_json::from_str(&sbx_body).unwrap();

    // Open pinned SSE on notes-1; mutate `ephem_app` (should NOT trigger), then mutate `notes_app` (MUST trigger!)
    let pinned_sse_url = format!("{base_url}/mcp/sandboxes/{}", notes_sbx.id);
    let (pinned_ready_tx, pinned_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (pinned_ev_tx, mut pinned_ev_rx) = tokio::sync::mpsc::channel::<String>(8);
    let pinned_sse_task = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_read(Duration::from_secs(10))
            .build();
        let resp = agent
            .get(&pinned_sse_url)
            .set("Authorization", "Bearer strict-tok")
            .call()
            .expect("pinned SSE connect");
        assert_eq!(resp.status(), 200);
        let reader = BufReader::new(resp.into_reader());
        let mut ready_tx = Some(pinned_ready_tx);
        let mut events = 0usize;
        for line in reader.lines().take(12) {
            let l = line.unwrap();
            if l.starts_with(": connected")
                && let Some(tx) = ready_tx.take()
            {
                let _ = tx.send(());
            }
            if l.contains("notifications/tools/list_changed") {
                events += 1;
                let _ = pinned_ev_tx.blocking_send(l);
                break;
            }
        }
        events
    });
    tokio::time::timeout(Duration::from_secs(5), pinned_ready_rx)
        .await
        .expect("timed out waiting for pinned SSE :connected handshake")
        .expect("pinned SSE ready sender dropped");
    // Trigger unrelated type update first and assert NO event is emitted for it!
    let (st, _, _) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&ephem_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), pinned_ev_rx.recv()).await.is_err(),
        "updating unrelated ephem_type must NOT emit tools/list_changed on notes-1 pinned SSE"
    );
    // Now trigger matching type update
    let (st, _, _) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&notes_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let ev = tokio::time::timeout(Duration::from_secs(5), pinned_ev_rx.recv())
        .await
        .expect("timed out waiting for notes_type list_changed event")
        .expect("pinned SSE event channel closed");
    assert!(ev.contains("notifications/tools/list_changed"));
    assert_eq!(pinned_sse_task.await.unwrap(), 1);

    // 5) Parallel ordered JSON-RPC batch write -> Hibernate -> 8-way concurrent MCP Singleflight wake storm!
    let batch_writes = json!([
        {"jsonrpc":"2.0","id":"w1","method":"tools/call","params":{"name":"put_note","arguments":{"key":"k1.txt","val":"VAL_1"}}},
        {"jsonrpc":"2.0","id":"w2","method":"tools/call","params":{"name":"put_note","arguments":{"key":"k2.txt","val":"VAL_2"}}},
        {"jsonrpc":"2.0","method":"notifications/cancelled"},
        {"jsonrpc":"2.0","id":"w3","method":"tools/call","params":{"name":"put_note","arguments":{"key":"k3.txt","val":"VAL_3"}}},
        {"jsonrpc":"2.0","id":"w4","method":"tools/call","params":{"name":"put_note","arguments":{"key":"k4.txt","val":"VAL_4"}}}
    ]);
    let (st, _, batch_body) = http_post_raw(
        format!("{base_url}/mcp/sandboxes/{}", notes_sbx.id),
        batch_writes,
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let batch_arr: Vec<Value> = serde_json::from_str(&batch_body).unwrap();
    // Exact order preserved & notification omitted!
    let ids: Vec<&str> = batch_arr.iter().map(|v| v["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec!["w1", "w2", "w3", "w4"]);
    assert!(batch_arr.iter().all(|v| v["result"]["isError"] == false));

    // Hibernate externally via REST
    let (st, _, _) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{}/shutdown", notes_sbx.id),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 3_000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    // Burst 8 concurrent MCP tools/call against the hibernated sandbox -> Singleflight wake!
    let mut wake_handles = Vec::new();
    for i in 0..8 {
        let u = format!("{base_url}/mcp/sandboxes/{}", notes_sbx.id);
        let a = auth.clone();
        let key = format!("k{}.txt", (i % 4) + 1);
        let expected = format!("VAL_{}", (i % 4) + 1);
        wake_handles.push(tokio::spawn(async move {
            let (st, _, body) = http_post_raw(
                u,
                json!({
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": { "name": "get_note", "arguments": { "key": key } }
                }),
                a,
            )
            .await;
            assert_eq!(st, 200);
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["result"]["isError"], false, "storm read {i} failed: {v}");
            assert_eq!(v["result"]["content"][0]["text"], expected);
        }));
    }
    for h in wake_handles {
        h.await.unwrap();
    }

    // 6) Ephemeral 6-way concurrent burst -> Zero Running Leak & Zero state.json Terminated bloat!
    let (_, m_pre): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    let mut ephem_handles = Vec::new();
    for i in 0..6 {
        let u = format!("{base_url}/mcp");
        let a = auth.clone();
        ephem_handles.push(tokio::spawn(async move {
            let (st, _, body) = http_post_raw(
                u,
                json!({
                    "jsonrpc": "2.0",
                    "id": 500 + i,
                    "method": "tools/call",
                    "params": { "name": "ephem_app__scratch_write", "arguments": { "msg": format!("burst-{i}") } }
                }),
                a,
            )
            .await;
            assert_eq!(st, 200);
            let v: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(v["result"]["isError"], false, "ephemeral burst {i} failed: {v}");
        }));
    }
    for h in ephem_handles {
        h.await.unwrap();
    }

    ctrl.flush_state().await.unwrap();
    let (_, m_post): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert_eq!(m_post.sandboxes_running, m_pre.sandboxes_running);
    assert_eq!(m_post.sandbox_types_total, 2);
    assert!(m_post.mcp_tool_calls_total >= 18);
    assert!(m_post.singleflight_coalesced_total >= 1);

    // Verify `state.json` has ZERO accumulated Terminated ephemeral sandboxes!
    let raw_state: Value =
        serde_json::from_str(&fs::read_to_string(state_dir.join("state.json")).unwrap()).unwrap();
    let terminated_count = raw_state["sandboxes"]
        .as_object()
        .unwrap()
        .values()
        .filter(|s| s["state"] == "terminated")
        .count();
    assert_eq!(
        terminated_count, 0,
        "ephemeral sandboxes must be purged from state.json to prevent unbounded state bloat"
    );

    // 7) Linux-only: Ephemeral Mid-Flight Cancellation Drop Guard (abort client future mid-sleep!)
    #[cfg(target_os = "linux")]
    {
        let ctrl_clone = Arc::clone(&ctrl);
        let cancel_task = tokio::spawn(async move {
            let _ = ctrl_clone
                .invoke_type_tool(None, "ephem_app", "slow_sleep", json!({}))
                .await;
        });
        // Wait briefly so the ephemeral sandbox starts executing `/bin/sleep 5`, then abort!
        tokio::time::sleep(Duration::from_millis(400)).await;
        cancel_task.abort();
        let _ = cancel_task.await;

        // Wait up to 5s for EphemeralCleanupGuard async drop task to destroy & purge the aborted sandbox
        let mut cleaned = false;
        for _ in 0..50 {
            let m = ctrl.metrics().await;
            if m.sandboxes_running == m_pre.sandboxes_running {
                cleaned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            cleaned,
            "EphemeralCleanupGuard failed to clean up aborted ephemeral sandbox"
        );
    }

    // 8) `rsandboxd mcp-stdio` fault resilience: unreachable endpoint + single & batch JSON-RPC
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let fault_lines = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(bin_path("rsandboxd"))
            .args([
                "mcp-stdio",
                "--url",
                &format!("http://127.0.0.1:{dead_port}"),
                "--timeout-secs",
                "3",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp-stdio");
        {
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({"jsonrpc":"2.0","id":701,"method":"ping"})
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                json!([
                    {"jsonrpc":"2.0","id":702,"method":"ping"},
                    {"jsonrpc":"2.0","method":"notifications/initialized"},
                    {"jsonrpc":"2.0","id":703,"method":"tools/list"}
                ])
            )
            .unwrap();
            stdin.flush().unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .collect::<Vec<_>>()
    })
    .await
    .unwrap();

    assert_eq!(fault_lines.len(), 2);
    assert_eq!(fault_lines[0]["id"], 701);
    assert_eq!(fault_lines[0]["error"]["code"], -32603);
    let batch_errs = fault_lines[1].as_array().unwrap();
    assert_eq!(batch_errs.len(), 2);
    assert_eq!(batch_errs[0]["id"], 702);
    assert_eq!(batch_errs[0]["error"]["code"], -32603);
    assert_eq!(batch_errs[1]["id"], 703);
    assert_eq!(batch_errs[1]["error"]["code"], -32603);

    server_handle.abort();
}

#[tokio::test]
async fn test_standard_sqlite_mcp_read_write_encrypted_hibernate_and_security() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();

    let store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    prepare_test_image(&worker_home, &store_url, "sqlimg", tmp.path());

    let kms = Arc::new(
        LocalKeyProvider::from_sources(None, Some("sqlite-master-kek-2026")).unwrap(),
    );
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "sqlite-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home.clone(),
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 16,
            cache_budget_bytes: 512 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: Some("sql-tok".to_string()),
            cluster_token: "sql-cluster".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer sql-tok".to_string())];

    // 1) Register encrypted profile & standard read/write SQLite SandboxType (plus a fixed-SQL tool!)
    let prof = make_profile("sqlite-enc", "sqlimg", true, 0);
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert profile failed: {body}");

    let mut sqlite_type = SandboxType::standard_sqlite(
        "sqlite_rw",
        "sqlite-enc",
        "/workspace/app.db",
        TypeSessionMode::Stateful,
        false,
    );
    // Also add a zero-SQL-exposure fixed prepared query tool on the same DB!
    sqlite_type.tools.push(SandboxToolSpec {
        name: "top_users".to_string(),
        description: "Fetch users with score >= min_score (fixed prepared SQL)".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": { "min_score": { "type": "integer" } },
            "required": ["min_score"],
            "additionalProperties": false
        }),
        binding: ToolBinding::SqliteQuery {
            db_path: "/workspace/app.db".to_string(),
            sql: Some("SELECT name, score FROM users WHERE score >= :min_score ORDER BY score DESC".to_string()),
            sql_param: None,
            params_param: None,
            max_rows: 50,
            timeout_ms: Some(5_000),
        },
    });
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&sqlite_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert sqlite_rw failed: {body}");

    // 2) Create encrypted SQLite sandbox via external REST API
    let (st, _, sbx_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: String::new(),
            sandbox_type: Some("sqlite_rw".to_string()),
            name: Some("sql-session-1".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create sqlite sandbox failed: {sbx_body}");
    let sbx: SandboxInstance = serde_json::from_str(&sbx_body).unwrap();
    let mcp_url = format!("{base_url}/mcp/sandboxes/{}", sbx.id);

    // 3) Verify tools/list exposes standard SQLite tools with accurate annotations
    let (_, _, list_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
        auth.clone(),
    )
    .await;
    let list_json: Value = serde_json::from_str(&list_body).unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    let q_tool = tools.iter().find(|t| t["name"] == "sqlite_query").unwrap();
    let e_tool = tools.iter().find(|t| t["name"] == "sqlite_exec").unwrap();
    assert_eq!(q_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(e_tool["annotations"]["readOnlyHint"], false);
    assert_eq!(e_tool["annotations"]["destructiveHint"], true);

    // 4) Custom db_path (`/workspace/app.db`) before init -> exists=false,
    //    while default SQLite repo (`/workspace/data.db`) is already initialized!
    let (_, _, s0_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sqlite_schema","arguments":{}}}),
        auth.clone(),
    )
    .await;
    let s0: Value = serde_json::from_str(&s0_body).unwrap();
    assert_eq!(s0["result"]["isError"], false);
    assert_eq!(s0["result"]["structuredContent"]["exists"], false);

    let (st_def, _, def_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{}/db/schema", sbx.id),
        json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st_def, 200);
    let def_schema: Value = serde_json::from_str(&def_body).unwrap();
    assert_eq!(def_schema["db_path"], "/workspace/data.db");
    assert_eq!(def_schema["exists"], true);
    assert_eq!(def_schema["tables"].as_array().unwrap().len(), 0);

    // 5) Write DDL + parameterized rows via atomic transaction in `sqlite_exec`
    let (_, _, ex_body) = http_post_raw(
        mcp_url.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "sqlite_exec",
                "arguments": {
                    "statements": [
                        { "sql": "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, score INTEGER NOT NULL)" },
                        { "sql": "INSERT INTO users (name, score) VALUES (?1, ?2)", "params": ["alice_secret_999", 95] },
                        { "sql": "INSERT INTO users (name, score) VALUES (:name, :score)", "params": {"name": "bob", "score": 60} }
                    ]
                }
            }
        }),
        auth.clone(),
    )
    .await;
    let ex: Value = serde_json::from_str(&ex_body).unwrap();
    assert_eq!(ex["result"]["isError"], false, "sqlite_exec failed: {ex}");
    assert_eq!(ex["result"]["structuredContent"]["statements_executed"], 3);
    assert_eq!(ex["result"]["structuredContent"]["changes"], 2);

    // 6) Verify schema now reports `users` table + 3 columns
    let (_, _, s1_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sqlite_schema","arguments":{}}}),
        auth.clone(),
    )
    .await;
    let s1: Value = serde_json::from_str(&s1_body).unwrap();
    assert_eq!(s1["result"]["structuredContent"]["exists"], true);
    assert_eq!(s1["result"]["structuredContent"]["tables"][0]["name"], "users");
    assert_eq!(
        s1["result"]["structuredContent"]["tables"][0]["columns"]
            .as_array()
            .unwrap()
            .len(),
        3
    );

    // 7) Security checks: read-only mutation blocked, ATTACH blocked, atomic rollback verified!
    let (_, _, del_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"sqlite_query","arguments":{"sql":"DELETE FROM users"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&del_body).unwrap()["result"]["isError"], true);

    let (_, _, att_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"sqlite_exec","arguments":{"sql":"ATTACH DATABASE '/tmp/pwn.db' AS pwn"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&att_body).unwrap()["result"]["isError"], true);

    // Atomic transaction rollback: statement 2 violates UNIQUE(name), so statement 1 ("charlie") MUST NOT persist!
    let (_, _, rb_body) = http_post_raw(
        mcp_url.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "sqlite_exec",
                "arguments": {
                    "statements": [
                        { "sql": "INSERT INTO users (name, score) VALUES (?1, ?2)", "params": ["charlie", 88] },
                        { "sql": "INSERT INTO users (name, score) VALUES (?1, ?2)", "params": ["bob", 77] }
                    ]
                }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&rb_body).unwrap()["result"]["isError"], true);

    // 8) Hibernate sandbox -> verify ZERO plaintext SQLite DB in Object Storage -> auto-wake via MCP!
    let (st, _, hib_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{}/shutdown", sbx.id),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 3_000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "hibernate failed: {hib_body}");

    let rsbx_id = sbx.rsandbox_id.as_ref().unwrap();
    let remote_db = store
        .get(&format!("sandboxes/{rsbx_id}/workspace/app.db"))
        .unwrap()
        .expect("encrypted app.db must exist in object storage");
    assert!(remote_db.starts_with(b"RSBXENC1"));
    assert!(
        !remote_db
            .windows(b"alice_secret_999".len())
            .any(|w| w == b"alice_secret_999"),
        "ZERO plaintext allowed in encrypted SQLite object storage!"
    );

    // Auto-wake via fixed-SQL prepared tool `top_users` + parameterized `sqlite_query`!
    let (_, _, top_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"top_users","arguments":{"min_score":80}}}),
        auth.clone(),
    )
    .await;
    let top: Value = serde_json::from_str(&top_body).unwrap();
    assert_eq!(top["result"]["isError"], false, "top_users auto-wake failed: {top}");
    assert_eq!(top["result"]["structuredContent"]["row_count"], 1);
    assert_eq!(
        top["result"]["structuredContent"]["rows"][0]["name"],
        "alice_secret_999"
    );

    // Confirm rollback worked: only 2 rows exist (charlie was rolled back!)
    let (_, _, cnt_body) = http_post_raw(
        mcp_url.clone(),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"sqlite_query","arguments":{"sql":"SELECT COUNT(*) AS cnt FROM users"}}}),
        auth.clone(),
    )
    .await;
    let cnt: Value = serde_json::from_str(&cnt_body).unwrap();
    assert_eq!(cnt["result"]["structuredContent"]["rows"][0]["cnt"], 2);

    // 9) Verify CLI `rsandboxd ctl type init-sqlite --read-only` registers read-only preset cleanly!
    let cli_url = base_url.clone();
    let cli_out = tokio::task::spawn_blocking(move || {
        Command::new(bin_path("rsandboxd"))
            .args([
                "ctl",
                "--url",
                &cli_url,
                "--token",
                "sql-tok",
                "type",
                "init-sqlite",
                "--name",
                "cli_sqlite_ro",
                "--profile",
                "sqlite-enc",
                "--db",
                "/workspace/analytics.db",
                "--read-only",
            ])
            .output()
            .expect("run ctl type init-sqlite")
    })
    .await
    .unwrap();
    assert!(
        cli_out.status.success(),
        "ctl type init-sqlite failed: stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let ro_type: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    let ro_tool_names: Vec<&str> = ro_type["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(ro_tool_names, vec!["sqlite_schema", "sqlite_query"]);

    // 10) Verify CLI `rsandboxd ctl type init-standard` registers full /workspace FS + SQLite MCP!
    let cli_url2 = base_url.clone();
    let std_out = tokio::task::spawn_blocking(move || {
        Command::new(bin_path("rsandboxd"))
            .args([
                "ctl",
                "--url",
                &cli_url2,
                "--token",
                "sql-tok",
                "type",
                "init-standard",
                "--name",
                "standard_ws",
                "--profile",
                "sqlite-enc",
                "--db",
                "/workspace/data.db",
            ])
            .output()
            .expect("run ctl type init-standard")
    })
    .await
    .unwrap();
    assert!(
        std_out.status.success(),
        "ctl type init-standard failed: stderr={}",
        String::from_utf8_lossy(&std_out.stderr)
    );
    let std_type_json: Value = serde_json::from_slice(&std_out.stdout).unwrap();
    let std_tool_names: Vec<&str> = std_type_json["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        std_tool_names,
        vec![
            "fs_list",
            "fs_read",
            "fs_write",
            "fs_delete",
            "sqlite_schema",
            "sqlite_query",
            "sqlite_exec"
        ]
    );

    // Spawn an encrypted sandbox of `standard_ws` and verify nested /workspace FS + SQLite over MCP!
    let (st, _, ws_sbx_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: String::new(),
            sandbox_type: Some("standard_ws".to_string()),
            name: Some("std-ws-1".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create standard_ws failed: {ws_sbx_body}");
    let ws_sbx: SandboxInstance = serde_json::from_str(&ws_sbx_body).unwrap();
    let ws_mcp = format!("{base_url}/mcp/sandboxes/{}", ws_sbx.id);

    // Write nested file + append + list + read + delete + escape defense
    let (_, _, w1) = http_post_raw(
        ws_mcp.clone(),
        json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"docs/2026/plan.md","content":"LINE1\n"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&w1).unwrap()["result"]["isError"], false);

    let (_, _, w2) = http_post_raw(
        ws_mcp.clone(),
        json!({"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"/workspace/docs/2026/plan.md","content":"LINE2\n","append":true}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&w2).unwrap()["result"]["isError"], false);

    let (_, _, r1) = http_post_raw(
        ws_mcp.clone(),
        json!({"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"docs/2026/plan.md"}}}),
        auth.clone(),
    )
    .await;
    let r1_v: Value = serde_json::from_str(&r1).unwrap();
    assert_eq!(r1_v["result"]["isError"], false);
    assert_eq!(r1_v["result"]["content"][0]["text"], "LINE1\nLINE2\n");

    let (_, _, l1) = http_post_raw(
        ws_mcp.clone(),
        json!({"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"fs_list","arguments":{"path":"docs/2026"}}}),
        auth.clone(),
    )
    .await;
    let l1_v: Value = serde_json::from_str(&l1).unwrap();
    assert_eq!(l1_v["result"]["isError"], false);
    assert!(l1_v["result"]["content"][0]["text"].as_str().unwrap().contains("plan.md"));

    // Escape & root-delete MUST be rejected!
    for bad_call in [
        json!({"jsonrpc":"2.0","id":24,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/etc/passwd"}}}),
        json!({"jsonrpc":"2.0","id":25,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"docs/../../etc/passwd"}}}),
        json!({"jsonrpc":"2.0","id":26,"method":"tools/call","params":{"name":"fs_delete","arguments":{"path":"/workspace","recursive":true}}}),
    ] {
        let (_, _, bad_res) = http_post_raw(ws_mcp.clone(), bad_call, auth.clone()).await;
        assert_eq!(serde_json::from_str::<Value>(&bad_res).unwrap()["result"]["isError"], true);
    }

    // Delete file & verify it's gone
    let (_, _, d1) = http_post_raw(
        ws_mcp.clone(),
        json!({"jsonrpc":"2.0","id":27,"method":"tools/call","params":{"name":"fs_delete","arguments":{"path":"docs/2026/plan.md"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&d1).unwrap()["result"]["isError"], false);

    let (_, _, r_gone) = http_post_raw(
        ws_mcp.clone(),
        json!({"jsonrpc":"2.0","id":28,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"docs/2026/plan.md"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&r_gone).unwrap()["result"]["isError"], true);

    server_handle.abort();
}

async fn http_put_raw(
    url: String,
    body: Value,
    headers: Vec<(String, String)>,
) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        let mut r = agent.put(&url).set("Content-Type", "application/json");
        for (k, v) in headers {
            r = r.set(&k, &v);
        }
        match r.send_string(&serde_json::to_string(&body).unwrap()) {
            Ok(resp) => (resp.status(), resp.into_string().unwrap_or_default()),
            Err(ureq::Error::Status(st, resp)) => (st, resp.into_string().unwrap_or_default()),
            Err(e) => panic!("PUT {url} failed: {e}"),
        }
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn test_keychain_rest_api_mcp_exclusion_injection_redaction_and_insandbox_http() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();

    prepare_test_image(&worker_home, &store_url, "kcimg", tmp.path());

    // Intentionally use default KMS (no explicit RSANDBOX_MASTER_KEY) to verify automatic
    // persistent fallback KEK on plain sandboxes across hibernation & auto-wake!
    let kms = Arc::new(LocalKeyProvider::default());
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "kc-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home.clone(),
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 16,
            cache_budget_bytes: 512 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: state_dir.clone(),
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: Some("kc-api-tok".to_string()),
            cluster_token: "kc-cluster-tok".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer kc-api-tok".to_string())];

    // 1) Register plain profile + standard workspace type (FS + SQLite)
    let prof = make_profile("kc-plain", "kcimg", false, 0);
    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "profile upsert failed: {b}");

    #[allow(unused_mut)]
    let mut std_type = SandboxType::standard_workspace(
        "kc_workspace",
        "kc-plain",
        TypeSessionMode::Stateful,
        false,
        true,
        "/workspace/data.db",
    );
    #[cfg(target_os = "linux")]
    {
        let mut kc_env = BTreeMap::new();
        kc_env.insert("GITLAB_SECRET".to_string(), "gitlab.password".to_string());
        kc_env.insert("DEPLOY_SECRET".to_string(), "deploy.token".to_string());
        std_type.tools.push(SandboxToolSpec {
            name: "auth_cli_probe".to_string(),
            description: "Run authorized CLI with declarative multi-secret keychain injection".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "label": { "type": "string", "minLength": 1 }
                },
                "required": ["label"],
                "additionalProperties": false
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/sh".to_string(),
                args: vec![
                    ArgSpec::Literal {
                        value: "-c".to_string(),
                    },
                    ArgSpec::Literal {
                        value: "printf 'label=%s env_len=%s env=%s arg=%s dep=%s pct=tok%%2Fslash%%2B99 b64=dG9rL3NsYXNoKzk5' \"$1\" \"${#GITLAB_SECRET}\" \"$GITLAB_SECRET\" \"$2\" \"$DEPLOY_SECRET\"".to_string(),
                    },
                    ArgSpec::Literal {
                        value: "_".to_string(),
                    },
                    ArgSpec::Param {
                        name: "label".to_string(),
                        prefix: None,
                        omit_if_empty: false,
                    },
                    ArgSpec::Keychain {
                        key: "gitlab.password".to_string(),
                        prefix: Some("--token=".to_string()),
                    },
                ],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: kc_env,
                workdir: "/workspace".to_string(),
                timeout_ms: Some(10_000),
                output_format: ToolOutputFormat::Text,
            },
        });
    }

    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&std_type).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "type upsert failed: {b}");

    // 2) Verify /mcp tools/list exposes ZERO keychain management tools!
    let (st, _, list_raw) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let list_json: Value = serde_json::from_str(&list_raw).unwrap();
    let tool_names: Vec<String> = list_json["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert!(
        !tool_names.iter().any(|n| n.contains("keychain")),
        "keychain MUST NEVER be exposed as an MCP tool! got {tool_names:?}"
    );

    // 3) Create sandbox
    let (st, _, sbx_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: String::new(),
            sandbox_type: Some("kc_workspace".to_string()),
            name: Some("kc-sbx-1".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create sandbox failed: {sbx_body}");
    let sbx: SandboxInstance = serde_json::from_str(&sbx_body).unwrap();
    let sbx_mcp = format!("{base_url}/mcp/sandboxes/{}", sbx.id);

    // 4) Non-MCP REST API: PUT/GET/LIST keychain (including nested slash keys!)
    let (st, put1) = http_put_raw(
        format!("{base_url}/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
        json!({"value": "abc_gitlab_secret_99"}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "PUT gitlab.password failed: {put1}");

    let (st, put2) = http_put_raw(
        format!("{base_url}/v1/sandboxes/{}/keychain/aws/prod/key", sbx.id),
        json!({"value": "AKIA_PROD_SECRET_88"}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "PUT aws/prod/key failed: {put2}");

    let (st, put3) = http_put_raw(
        format!("{base_url}/v1/sandboxes/{}/keychain/deploy.token", sbx.id),
        json!({"value": "tok/slash+99"}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "PUT deploy.token failed: {put3}");

    let (st, kc_list): (u16, Value) = http_get_json(
        format!("{base_url}/v1/sandboxes/{}/keychain", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let kc_list_str = kc_list.to_string();
    assert!(kc_list_str.contains("gitlab.password"));
    assert!(kc_list_str.contains("aws/prod/key"));
    assert!(
        !kc_list_str.contains("abc_gitlab_secret_99") && !kc_list_str.contains("AKIA_PROD_SECRET_88"),
        "GET /keychain list MUST NOT return secret values"
    );

    let (st, kc_got): (u16, Value) = http_get_json(
        format!("{base_url}/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(kc_got["value"], "abc_gitlab_secret_99");

    // 5) Verify MCP sqlite_* tools CANNOT read or see __rsandbox_keychain!
    let (_, _, sch_raw) = http_post_raw(
        sbx_mcp.clone(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sqlite_schema","arguments":{}}}),
        auth.clone(),
    )
    .await;
    let sch_v: Value = serde_json::from_str(&sch_raw).unwrap();
    assert_eq!(sch_v["result"]["isError"], false);
    assert!(
        !sch_raw.contains("__rsandbox_keychain"),
        "MCP sqlite_schema must hide __rsandbox_keychain: {sch_raw}"
    );

    let (_, _, deny_raw) = http_post_raw(
        sbx_mcp.clone(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"sqlite_query","arguments":{"sql":"SELECT * FROM __rsandbox_keychain"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&deny_raw).unwrap()["result"]["isError"],
        true,
        "MCP sqlite_query MUST be denied on __rsandbox_keychain: {deny_raw}"
    );

    for cat_sql in [
        "SELECT name FROM sqlite_master WHERE type='table'",
        "SELECT name FROM pragma_table_list",
    ] {
        let (_, _, cat_raw) = http_post_raw(
            sbx_mcp.clone(),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"sqlite_query","arguments":{"sql":cat_sql}}}),
            auth.clone(),
        )
        .await;
        assert!(
            !cat_raw.contains("__rsandbox_keychain"),
            "MCP sqlite_query `{cat_sql}` must filter __rsandbox_keychain: {cat_raw}"
        );
    }

    // 5b) MCP fs_write (corrupt bytes) and fs_delete on `/workspace/data.db` MUST preserve keychain!
    let (_, _, corrupt_w) = http_post_raw(
        sbx_mcp.clone(),
        json!({"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"data.db","content":"CORRUPT_NON_SQLITE_BYTES"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&corrupt_w).unwrap()["result"]["isError"], false);

    let (st, kc_after_corrupt): (u16, Value) = http_get_json(
        format!("{base_url}/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "keychain must survive MCP fs_write overwrite of data.db");
    assert_eq!(kc_after_corrupt["value"], "abc_gitlab_secret_99");

    let (_, _, del_db) = http_post_raw(
        sbx_mcp.clone(),
        json!({"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"fs_delete","arguments":{"path":"data.db"}}}),
        auth.clone(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&del_db).unwrap()["result"]["isError"], false);

    let (st, kc_after_del): (u16, Value) = http_get_json(
        format!("{base_url}/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "keychain must survive MCP fs_delete of data.db");
    assert_eq!(kc_after_del["value"], "abc_gitlab_secret_99");

    // 5c) Verify 1-hop direct LeaseTicket Worker Keychain API!
    let (st, _, ticket_body) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{}/lease-ticket", sbx.id),
        json!({"ttl_secs": 60}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "lease-ticket failed: {ticket_body}");
    let ticket_v: Value = serde_json::from_str(&ticket_body).unwrap();
    let direct_url = ticket_v["worker_direct_url"].as_str().unwrap();
    let ticket_str = ticket_v["ticket"].as_str().unwrap();
    let (st, direct_kc): (u16, Value) = http_get_json(
        format!("{direct_url}/worker/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
        vec![("X-Lease-Ticket".to_string(), ticket_str.to_string())],
    )
    .await;
    assert_eq!(st, 200, "direct ticket keychain get failed: {direct_kc}");
    assert_eq!(direct_kc["value"], "abc_gitlab_secret_99");

    // 6) Hibernate & auto-wake via Keychain REST API -> persists seamlessly across object storage!
    let (st, _, hb) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{}/shutdown", sbx.id),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 5000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "hibernate failed: {hb}");

    let (st, kc_woke): (u16, Value) = http_get_json(
        format!("{base_url}/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "auto-wake keychain get failed: {kc_woke}");
    assert_eq!(kc_woke["value"], "abc_gitlab_secret_99");

    // 7) Delete aws/prod/key -> verify 404 afterwards
    let (st, del_v) = http_delete_json(
        format!("{base_url}/v1/sandboxes/{}/keychain/aws/prod/key", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(del_v["deleted"], true);
    let (st, _): (u16, Value) = http_get_json(
        format!("{base_url}/v1/sandboxes/{}/keychain/aws/prod/key", sbx.id),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 404);

    // 8) Linux-only E2E: declarative ExecArgv Keychain injection + redaction AND in-sandbox HTTP API!
    #[cfg(target_os = "linux")]
    {
        // 8a) Declarative MCP CLI tool receives real secret in env & argv, while MCP output is REDACTED!
        let (st, _, probe_raw) = http_post_raw(
            sbx_mcp.clone(),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"auth_cli_probe","arguments":{"label":"deploy"}}}),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        let probe_v: Value = serde_json::from_str(&probe_raw).unwrap();
        assert_eq!(probe_v["result"]["isError"], false, "probe failed: {probe_raw}");
        let probe_txt = probe_v["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            probe_txt.contains("label=deploy env_len=20"),
            "CLI inside sandbox must have received real 20-char secret, got: {probe_txt}"
        );
        assert!(
            !probe_txt.contains("abc_gitlab_secret_99"),
            "MCP response MUST NOT leak plaintext secret to LLM, got: {probe_txt}"
        );
        assert!(
            probe_txt.contains("env=[REDACTED:keychain:gitlab.password]")
                && probe_txt.contains("arg=--token=[REDACTED:keychain:gitlab.password]")
                && probe_txt.contains("dep=[REDACTED:keychain:deploy.token]")
                && probe_txt.contains("pct=[REDACTED:keychain:deploy.token]")
                && probe_txt.contains("b64=[REDACTED:keychain:deploy.token]"),
            "expected raw, percent-encoded, and base64 redacted markers in MCP output, got: {probe_txt}"
        );
        assert!(
            !probe_txt.contains("tok/slash+99")
                && !probe_txt.contains("tok%2Fslash%2B99")
                && !probe_txt.contains("dG9rL3NsYXNoKzk5"),
            "MCP response must not leak raw, URL-encoded, or base64 secret, got: {probe_txt}"
        );

        // 8b) In-sandbox read-only local HTTP API inside an offline Isolated sandbox!
        // Includes 4 concurrent requests + corrupting /workspace/data.db with non-SQLite bytes!
        let (st, _, exec_raw) = http_post_raw(
            format!("{base_url}/v1/sandboxes/{}/exec", sbx.id),
            json!({
                "command": [
                    "/bin/sh",
                    "-c",
                    concat!(
                        "curl -fsS -H \"Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN\" \"$RSANDBOX_KEYCHAIN_URL/v1/keychain/gitlab.password?raw=1\" > /tmp/c1 & ",
                        "curl -fsS -H \"Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN\" \"$RSANDBOX_KEYCHAIN_URL/v1/keychain/deploy.token?raw=1\" > /tmp/c2 & ",
                        "curl -fsS -H \"Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN\" \"$RSANDBOX_KEYCHAIN_URL/v1/keychain/gitlab.password?raw=1\" > /tmp/c3 & ",
                        "curl -fsS -H \"Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN\" \"$RSANDBOX_KEYCHAIN_URL/v1/keychain\" > /tmp/c4 & ",
                        "wait; ",
                        "RAW=$(cat /tmp/c1); DEP=$(cat /tmp/c2); RAW3=$(cat /tmp/c3); LIST=$(cat /tmp/c4); ",
                        "CODE_NOAUTH=$(curl -s -o /dev/null -w '%{http_code}' \"$RSANDBOX_KEYCHAIN_URL/v1/keychain/gitlab.password\"); ",
                        "CODE_PUT=$(curl -s -o /dev/null -w '%{http_code}' -X PUT -H \"Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN\" -d '{\"value\":\"pwn\"}' \"$RSANDBOX_KEYCHAIN_URL/v1/keychain/gitlab.password\"); ",
                        "printf 'NOT_SQLITE_GARBAGE' > /workspace/data.db; ",
                        "printf 'RAW=%s|DEP=%s|RAW3=%s|NOAUTH=%s|PUT=%s|LIST=%s' \"$RAW\" \"$DEP\" \"$RAW3\" \"$CODE_NOAUTH\" \"$CODE_PUT\" \"$LIST\""
                    )
                ]
            }),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200, "exec failed: {exec_raw}");
        let exec_v: Value = serde_json::from_str(&exec_raw).unwrap();
        assert_eq!(exec_v["exit_code"], 0, "in-sandbox curl failed: {exec_raw}");
        let out = exec_v["stdout"].as_str().unwrap();
        assert!(
            out.contains("RAW=abc_gitlab_secret_99|DEP=tok/slash+99|RAW3=abc_gitlab_secret_99|NOAUTH=401|PUT=405|"),
            "unexpected in-sandbox keychain HTTP output: {out}"
        );
        assert!(
            out.contains("gitlab.password"),
            "in-sandbox list must contain key name: {out}"
        );

        // 8c) Even though guest overwrote `/workspace/data.db` with non-SQLite garbage,
        // Host Supervisor snapshot/restore MUST have recovered `__rsandbox_keychain` intact!
        let (st, kc_after_rm): (u16, Value) = http_get_json(
            format!("{base_url}/v1/sandboxes/{}/keychain/gitlab.password", sbx.id),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200, "keychain must survive guest corrupting data.db: {kc_after_rm}");
        assert_eq!(kc_after_rm["value"], "abc_gitlab_secret_99");
    }

    server_handle.abort();
}

#[tokio::test]
async fn test_idle_auto_hibernate_config_and_agent_mcp_auto_activation() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();

    prepare_test_image(&worker_home, &store_url, "idleimg", tmp.path());

    let kms = Arc::new(LocalKeyProvider::default());
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "idle-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home.clone(),
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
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

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    // Configure global Controller default idle auto-hibernation TTL = 2s!
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: Some("idle-tok".to_string()),
            cluster_token: "idle-cluster".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: Some(2),
            database_url: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer idle-tok".to_string())];

    // 1) Register Profile JSON WITHOUT `idle_ttl_secs` -> must inherit global `default_idle_ttl_secs = 2`!
    let (st, _, prof_raw) = http_post_raw(
        format!("{base_url}/v1/profiles"),
        json!({
            "name": "auto-idle-prof",
            "image": "idleimg"
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert profile failed: {prof_raw}");
    let saved_prof: SandboxProfile = serde_json::from_str(&prof_raw).unwrap();
    assert_eq!(
        saved_prof.idle_ttl_secs, 2,
        "profile omitting idle_ttl_secs must inherit Controller default_idle_ttl_secs"
    );

    // 2) Register standard /workspace + SQLite SandboxType
    let stype = SandboxType::standard_workspace(
        "idle_ws",
        "auto-idle-prof",
        TypeSessionMode::Stateful,
        false,
        true,
        "/workspace/data.db",
    );
    let (st, _, body) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&stype).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert type failed: {body}");

    // 3) Create sandbox inheriting `idle_ttl_secs = 2`
    let (st, _, sbx_raw) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        json!({
            "sandbox_type": "idle_ws",
            "name": "agent-idle-box",
            "auto_start": true
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create sandbox failed: {sbx_raw}");
    let sbx: SandboxInstance = serde_json::from_str(&sbx_raw).unwrap();
    assert_eq!(sbx.idle_ttl_secs, 2);
    assert_eq!(sbx.state, SandboxState::Running);

    let pinned_mcp = format!("{base_url}/mcp/sandboxes/{}", sbx.id);

    // 4) Agent writes workspace file & SQLite row via MCP
    let (st, _, wr_raw) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": { "path": "memo.txt", "content": "HELLO_BEFORE_IDLE_HIBERNATE" }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "mcp fs_write failed: {wr_raw}");
    assert_eq!(serde_json::from_str::<Value>(&wr_raw).unwrap()["result"]["isError"], false);

    // 5) Dynamically disable auto-hibernation via PATCH `/v1/sandboxes/{id}` (`idle_ttl_secs = 0`)
    let patch_url = format!("{base_url}/v1/sandboxes/{}", sbx.id);
    let patch_sbx = {
        let u = patch_url.clone();
        tokio::task::spawn_blocking(move || {
            let resp = ureq::request("PATCH", &u)
                .set("Authorization", "Bearer idle-tok")
                .set("Content-Type", "application/json")
                .send_string(r#"{"idle_ttl_secs":0}"#)
                .unwrap();
            assert_eq!(resp.status(), 200);
            serde_json::from_str::<SandboxInstance>(&resp.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap()
    };
    assert_eq!(patch_sbx.idle_ttl_secs, 0);

    // Wait 1.2s and tick reconciler -> MUST stay Running while idle_ttl_secs == 0
    tokio::time::sleep(Duration::from_millis(1200)).await;
    ctrl.run_reconcile_tick().await;
    let (_, after_disabled): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), auth.clone()).await;
    assert_eq!(after_disabled.state, SandboxState::Running);

    // 6) Dynamically enable 1s idle auto-hibernation via PATCH `/v1/sandboxes/{id}`
    let patch_sbx2 = {
        let u = patch_url.clone();
        tokio::task::spawn_blocking(move || {
            let resp = ureq::request("PATCH", &u)
                .set("Authorization", "Bearer idle-tok")
                .set("Content-Type", "application/json")
                .send_string(r#"{"idle_ttl_secs":1}"#)
                .unwrap();
            assert_eq!(resp.status(), 200);
            serde_json::from_str::<SandboxInstance>(&resp.into_string().unwrap()).unwrap()
        })
        .await
        .unwrap()
    };
    assert_eq!(patch_sbx2.idle_ttl_secs, 1);

    // MCP `ping` keeps active session alive!
    let (st, _, _) = http_post_raw(
        pinned_mcp.clone(),
        json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    ctrl.run_reconcile_tick().await;
    let (_, kept_alive): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), auth.clone()).await;
    assert_eq!(kept_alive.state, SandboxState::Running);

    // 7) Go idle > 1s and run reconciler -> MUST auto-hibernate (`Hibernated`)!
    tokio::time::sleep(Duration::from_millis(1250)).await;
    ctrl.run_reconcile_tick().await;
    let (_, hib_sbx): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), auth.clone()).await;
    assert_eq!(
        hib_sbx.state,
        SandboxState::Hibernated,
        "idle sandbox must auto-hibernate after idle_ttl_secs"
    );
    let (_, m_hib): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert!(m_hib.auto_hibernations_total >= 1);

    // 8) Agent calls pinned MCP (`initialize` + `tools/call` `fs_read`) -> MUST transparently activate!
    let (st, _, _) = http_post_raw(
        pinned_mcp.clone(),
        json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _, rd_raw) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "fs_read",
                "arguments": { "path": "memo.txt" }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "mcp fs_read auto-wake failed: {rd_raw}");
    let rd_v: Value = serde_json::from_str(&rd_raw).unwrap();
    assert_eq!(rd_v["result"]["isError"], false, "mcp auto-wake returned error: {rd_v}");
    assert_eq!(rd_v["result"]["content"][0]["text"], "HELLO_BEFORE_IDLE_HIBERNATE");

    let (_, woken_sbx): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), auth.clone()).await;
    assert_eq!(woken_sbx.state, SandboxState::Running);
    assert!(woken_sbx.lease_epoch > hib_sbx.lease_epoch);

    // 9) Auto-hibernate again, then verify global `/mcp` (`idle_ws__fs_read` + `sandbox_id`) also activates it!
    tokio::time::sleep(Duration::from_millis(1250)).await;
    ctrl.run_reconcile_tick().await;
    let (_, hib_again): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), auth.clone()).await;
    assert_eq!(hib_again.state, SandboxState::Hibernated);

    let (st, _, global_rd_raw) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "idle_ws__fs_read",
                "arguments": { "sandbox_id": sbx.id, "path": "memo.txt" }
            }
        }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let global_rd: Value = serde_json::from_str(&global_rd_raw).unwrap();
    assert_eq!(global_rd["result"]["isError"], false, "global mcp wake failed: {global_rd}");
    assert_eq!(global_rd["result"]["content"][0]["text"], "HELLO_BEFORE_IDLE_HIBERNATE");

    // 10) Mid-hibernation race test: trigger Hibernate & concurrent MCP tools/call simultaneously!
    let ctrl_hib = Arc::clone(&ctrl);
    let sbx_id_clone = sbx.id.clone();
    let hib_task = tokio::spawn(async move {
        ctrl_hib
            .shutdown_sandbox(
                &sbx_id_clone,
                ShutdownSandboxRequest {
                    mode: ShutdownMode::Hibernate,
                    grace_ms: 2_000,
                    keep_remote: false,
                },
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(5)).await;
    let (st, _, race_rd_raw) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "fs_read",
                "arguments": { "path": "memo.txt" }
            }
        }),
        auth.clone(),
    )
    .await;
    let _ = hib_task.await;
    assert_eq!(st, 200);
    let race_rd: Value = serde_json::from_str(&race_rd_raw).unwrap();
    assert_eq!(
        race_rd["result"]["isError"], false,
        "MCP call overlapping mid-hibernation must wait cleanly and activate: {race_rd}"
    );
    assert_eq!(race_rd["result"]["content"][0]["text"], "HELLO_BEFORE_IDLE_HIBERNATE");

    server_handle.abort();
}

#[tokio::test]
async fn test_pass3_mcp_strict_malformed_jsonrpc_and_notification_id() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();

    let kms = Arc::new(LocalKeyProvider::from_sources(None, Some("p3-mcp-kek")).unwrap());
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "p3-mcp-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 4,
            cache_budget_bytes: 64 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: Some("p3-mcp-tok".to_string()),
            api_token: None,
            cluster_token: "p3-mcp-cluster".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();
    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer p3-mcp-tok".to_string())];

    // 1) Malformed JSON-RPC objects without `id` MUST return `-32600` (`id: null`), NEVER 202!
    for bad_req in [
        json!({ "jsonrpc": "1.0" }),
        json!({ "jsonrpc": "2.0", "method": 123 }),
        json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "x" } }),
    ] {
        let (st, _, raw) = http_post_raw(format!("{base_url}/mcp"), bad_req.clone(), auth.clone()).await;
        assert_eq!(st, 200, "malformed request {bad_req} must return HTTP 200 JSON-RPC error, got {st}: {raw}");
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["error"]["code"], -32600, "expected -32600 for {bad_req}, got {v}");
        assert!(v["id"].is_null(), "expected id: null, got {v}");
    }

    // 2) `notifications/*` carrying an `id` MUST return `-32600` with that `id`.
    let (st, _, raw) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 99, "method": "notifications/initialized" }),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["error"]["code"], -32600, "notification with id must return -32600: {v}");
    assert_eq!(v["id"], 99);

    // 3) Valid `notifications/initialized` without `id` still returns 202 Accepted.
    let (st_ok, _, _) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        auth,
    )
    .await;
    assert_eq!(st_ok, 202);

    server_handle.abort();
}

#[tokio::test]
async fn test_pass4_mcp_origin_dns_rebinding_content_type_and_spec_guards() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("ctrl-state");
    let worker_home = tmp.path().join("worker-home");
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "p4-mcp-node".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 2,
            cache_budget_bytes: 16 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    // Unauthenticated loopback controller to test BOTH Origin CSRF and Host DNS-rebinding guards.
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: None,
            cluster_token: "p4-mcp-cluster".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();
    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1) Cross-origin `Origin: https://evil.example` on `/mcp` MUST return 403 Forbidden.
    let (st_origin, _, _) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        vec![("Origin".to_string(), "https://evil.example".to_string())],
    )
    .await;
    assert_eq!(st_origin, 403, "non-loopback Origin must be rejected with 403");

    // 2) DNS-rebinding `Host: evil.example:8080` on unauthenticated `/mcp` MUST return 403 Forbidden.
    let (st_host, _, _) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        vec![("Host".to_string(), "evil.example:8080".to_string())],
    )
    .await;
    assert_eq!(st_host, 403, "non-loopback Host must be rejected with 403");

    // 3) Non-JSON Content-Type (`text/plain`) on `POST /mcp` MUST return 415 Unsupported Media Type.
    let url_ct = format!("{base_url}/mcp");
    let st_ct = tokio::task::spawn_blocking(move || {
        match ureq::post(&url_ct)
            .set("Content-Type", "text/plain")
            .send_string(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
        {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(e) => panic!("unexpected transport error: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(st_ct, 415, "non-JSON Content-Type on POST /mcp must return 415");

    // 4) Request with `"id": null` MUST be rejected with `-32600`.
    let (st_null, _, raw_null) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }),
        vec![],
    )
    .await;
    assert_eq!(st_null, 200);
    let v_null: Value = serde_json::from_str(&raw_null).unwrap();
    assert_eq!(v_null["error"]["code"], -32600);

    // 5) JSON-RPC response object sent by client (`result` without `method`) returns HTTP 202 Accepted.
    let (st_resp, _, _) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 7, "result": {} }),
        vec![],
    )
    .await;
    assert_eq!(st_resp, 202);

    // 6) Loopback `Origin: http://localhost:3000` with valid JSON succeeds.
    let (st_ok, _, raw_ok) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
        vec![("Origin".to_string(), "http://localhost:3000".to_string())],
    )
    .await;
    assert_eq!(st_ok, 200, "loopback Origin should be allowed: {raw_ok}");

    server_handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_resources_multimodal_presets_and_patch_grep_glob_e2e() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker-home");
    let state_dir = tmp.path().join("ctrl-state");
    fs::create_dir_all(&bucket).unwrap();
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let store_url = format!("file://{}", bucket.display());
    prepare_test_image(&worker_home, &store_url, "img-p3", tmp.path());

    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "node-p3".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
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
            cgroup_mode: rsandbox::config::CgroupMode::Off,
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: Some("mcp-p3".to_string()),
            api_token: Some("api-p3".to_string()),
            cluster_token: "cluster-p3".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();
    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let api_auth = vec![("Authorization".to_string(), "Bearer api-p3".to_string())];
    let mcp_auth = vec![("Authorization".to_string(), "Bearer mcp-p3".to_string())];

    // 1) Upsert profile & verify GET /v1/types/presets
    let prof = make_profile("prof-p3", "img-p3", false, 0);
    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert profile failed: {b}");

    let (st, presets_val): (u16, Value) =
        http_get_json(format!("{base_url}/v1/types/presets?profile=prof-p3"), api_auth.clone())
            .await;
    assert_eq!(st, 200, "presets fetch failed: {presets_val}");
    let presets_arr = presets_val.as_array().unwrap();
    assert!(presets_arr.iter().any(|p| p["id"] == "coding_agent"));
    assert!(presets_arr.iter().any(|p| p["id"] == "data_analyst"));

    // 2) Register coding_agent preset and create 2 sandboxes (for cross-sandbox isolation checks)
    let coding_type = SandboxType::coding_agent("coder", "prof-p3", TypeSessionMode::Stateful);
    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&coding_type).unwrap(),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert coding_agent type failed: {b}");

    let (st, _, b1) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        json!({ "sandbox_type": "coder", "name": "sbx-coder-1", "auto_start": true }),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create sbx1 failed: {b1}");
    let sbx1_id = serde_json::from_str::<Value>(&b1).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _, b2) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        json!({ "sandbox_type": "coder", "name": "sbx-coder-2", "auto_start": true }),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create sbx2 failed: {b2}");
    let sbx2_id = serde_json::from_str::<Value>(&b2).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed keychain secret in sbx1 to confirm MCP resources NEVER expose keychain
    let put_url = format!("{base_url}/v1/sandboxes/{sbx1_id}/keychain/prod_secret");
    let put_status = tokio::task::spawn_blocking(move || {
        ureq::put(&put_url)
            .set("Authorization", "Bearer api-p3")
            .set("Content-Type", "application/json")
            .send_string(r#"{"value":"SUPER_SECRET_NEVER_EXPOSE"}"#)
            .unwrap()
            .status()
    })
    .await
    .unwrap();
    assert_eq!(put_status, 200);

    let pinned_mcp = format!("{base_url}/mcp/sandboxes/{sbx1_id}");

    // 3) initialize advertises resources capability
    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-03-26" } }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let init_v: Value = serde_json::from_str(&body).unwrap();
    assert!(init_v["result"]["capabilities"]["resources"].is_object());

    // 4) Write 1x1 PNG via base64 fs_write + UTF-8 source file via MCP tools/call
    let png_1x1_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": {
                    "path": "charts/plot.png",
                    "content": png_1x1_b64,
                    "encoding": "base64"
                }
            }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let wr_png: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(wr_png["result"]["isError"], false, "png write failed: {body}");

    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "fs_write",
                "arguments": {
                    "path": "src/app.rs",
                    "content": "fn greet() -> &'static str {\n    \"hello old\"\n}\n"
                }
            }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["result"]["isError"], false);

    // 5) Multimodal fs_read on PNG returns standard MCP ImageContent block!
    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "fs_read", "arguments": { "path": "charts/plot.png" } }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let rd_png: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rd_png["result"]["isError"], false);
    let content_blocks = rd_png["result"]["content"].as_array().unwrap();
    let img_block = content_blocks
        .iter()
        .find(|b| b["type"] == "image")
        .unwrap_or_else(|| panic!("expected MCP image content block: {body}"));
    assert_eq!(img_block["mimeType"], "image/png");
    assert_eq!(img_block["data"], png_1x1_b64);

    // 6) MCP fs_glob, fs_grep, fs_patch
    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "fs_glob", "arguments": { "pattern": "**/*.rs" } }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let glob_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(glob_v["result"]["structuredContent"]["entries"][0]["path"], "/workspace/src/app.rs");

    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "fs_patch",
                "arguments": {
                    "path": "src/app.rs",
                    "mode": "search_replace",
                    "edits": [{ "old_string": "hello old", "new_string": "hello rsandbox" }]
                }
            }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let patch_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(patch_v["result"]["isError"], false, "patch failed: {body}");
    assert_eq!(patch_v["result"]["structuredContent"]["applied"], true);

    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": "fs_grep", "arguments": { "pattern": "hello rsandbox" } }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let grep_v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(grep_v["result"]["structuredContent"]["matches"].as_array().unwrap().len(), 1);

    // 7) MCP resources/list, resources/templates/list, resources/read
    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({ "jsonrpc": "2.0", "id": 8, "method": "resources/list", "params": {} }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let rlist: Value = serde_json::from_str(&body).unwrap();
    let res_arr = rlist["result"]["resources"].as_array().unwrap();
    assert!(res_arr.iter().any(|r| r["uri"] == format!("rsandbox://{sbx1_id}/sqlite/schema")));
    assert!(res_arr.iter().any(|r| r["uri"] == format!("rsandbox://{sbx1_id}/workspace/src/app.rs")));
    assert!(res_arr.iter().any(|r| r["uri"] == format!("rsandbox://{sbx1_id}/workspace/charts/plot.png")));

    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "resources/read",
            "params": { "uri": format!("rsandbox://{sbx1_id}/workspace/src/app.rs") }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let rread: Value = serde_json::from_str(&body).unwrap();
    assert!(rread["result"]["contents"][0]["text"].as_str().unwrap().contains("hello rsandbox"));

    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "resources/read",
            "params": { "uri": format!("rsandbox://{sbx1_id}/workspace/charts/plot.png") }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let rread_img: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rread_img["result"]["contents"][0]["mimeType"], "image/png");
    assert_eq!(rread_img["result"]["contents"][0]["blob"], png_1x1_b64);

    let (st, _, body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "resources/read",
            "params": { "uri": format!("rsandbox://{sbx1_id}/sqlite/schema") }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let rread_sql: Value = serde_json::from_str(&body).unwrap();
    let sql_text = rread_sql["result"]["contents"][0]["text"].as_str().unwrap();
    assert!(!sql_text.contains("SUPER_SECRET_NEVER_EXPOSE"));
    assert!(!sql_text.contains("__rsandbox_keychain"));

    // 8) Security isolation on resources/read: forbid keychain, net_events, traversal, host file, cross-sandbox
    for forbidden_uri in [
        format!("rsandbox://{sbx1_id}/keychain"),
        format!("rsandbox://{sbx1_id}/net_events.jsonl"),
        format!("rsandbox://{sbx1_id}/workspace/../etc/passwd"),
        "file:///etc/passwd".to_string(),
        format!("rsandbox://{sbx2_id}/sqlite/schema"),
    ] {
        let (st, _, body) = http_post_raw(
            pinned_mcp.clone(),
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "resources/read",
                "params": { "uri": forbidden_uri }
            }),
            mcp_auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        let err_v: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            err_v["error"]["code"], -32602,
            "forbidden URI '{forbidden_uri}' must be rejected with -32602: {body}"
        );
    }

    // 8b) Untyped admin sandbox MUST NEVER be readable via MCP resources/list or resources/read!
    let (st, _, b_admin) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        json!({ "profile": "prof-p3", "name": "sbx-admin-untyped", "auto_start": true }),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create untyped admin sandbox failed: {b_admin}");
    let admin_sbx_id = serde_json::from_str::<Value>(&b_admin).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let (st, _, _) = http_post_raw(
        format!("{base_url}/v1/sandboxes/{admin_sbx_id}/fs/write"),
        json!({ "path": "/workspace/admin_only.txt", "content": "TOP_SECRET_ADMIN" }),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "resources/read",
            "params": { "uri": format!("rsandbox://{admin_sbx_id}/workspace/admin_only.txt") }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let admin_err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        admin_err["error"]["code"], -32602,
        "untyped admin sandbox must be denied via global MCP resources/read: {body}"
    );
    let (st, _, body) = http_post_raw(
        format!("{base_url}/mcp/sandboxes/{admin_sbx_id}"),
        json!({ "jsonrpc": "2.0", "id": 15, "method": "resources/list", "params": {} }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let admin_list_err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        admin_list_err["error"]["code"], -32602,
        "untyped admin sandbox must be denied via pinned MCP resources/list: {body}"
    );

    // Global /mcp exposes templates and supports resources/read across sandboxes
    let (st, _, body) = http_post_raw(
        format!("{base_url}/mcp"),
        json!({ "jsonrpc": "2.0", "id": 13, "method": "resources/templates/list", "params": {} }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let tlist: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(tlist["result"]["resourceTemplates"].as_array().unwrap().len(), 2);

    server_handle.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_progress_cancel_and_coding_agent_session_linux_e2e() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker-home");
    let state_dir = tmp.path().join("ctrl-state");
    fs::create_dir_all(&bucket).unwrap();
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let store_url = format!("file://{}", bucket.display());
    prepare_test_image(&worker_home, &store_url, "img-p3-linux", tmp.path());

    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let worker = Arc::new(
        rsandbox_orch::worker::WorkerEngine::new(rsandbox_orch::worker::WorkerConfig {
            node_id: "node-p3-linux".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: Some(rsandbox_orch::worker::WorkerStoreConfig {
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
            cgroup_mode: rsandbox::config::CgroupMode::Off,
        })
        .unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: Some("mcp-lin".to_string()),
            api_token: Some("api-lin".to_string()),
            cluster_token: "cluster-lin".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();
    let app = build_controller_router(Arc::clone(&ctrl));
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let api_auth = vec![("Authorization".to_string(), "Bearer api-lin".to_string())];
    let mcp_auth = vec![("Authorization".to_string(), "Bearer mcp-lin".to_string())];

    let prof = make_profile("prof-lin", "img-p3-linux", false, 0);
    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert prof failed: {b}");

    // Register coding_agent + an extra slow_run ExecArgv tool for progress/cancel testing
    let mut coding_type =
        SandboxType::coding_agent("coder_lin", "prof-lin", TypeSessionMode::Stateful);
    coding_type.tools.push(SandboxToolSpec {
        name: "slow_run".to_string(),
        description: "Run a slow shell script emitting progress".to_string(),
        input_schema: json!({
            "type": "object",
            "properties": { "script": { "type": "string", "minLength": 1 } },
            "required": ["script"],
            "additionalProperties": false
        }),
        binding: ToolBinding::ExecArgv {
            executable: "/bin/sh".to_string(),
            args: vec![
                ArgSpec::Literal {
                    value: "-c".to_string(),
                },
                ArgSpec::Param {
                    name: "script".to_string(),
                    prefix: None,
                    omit_if_empty: false,
                },
            ],
            stdin_param: None,
            env_params: BTreeMap::new(),
            keychain_env: BTreeMap::new(),
            workdir: "/workspace".to_string(),
            timeout_ms: Some(30_000),
            output_format: ToolOutputFormat::Text,
        },
    });
    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/types"),
        serde_json::to_value(&coding_type).unwrap(),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "upsert coding_agent type failed: {b}");

    let (st, _, b) = http_post_raw(
        format!("{base_url}/v1/sandboxes"),
        json!({ "sandbox_type": "coder_lin", "name": "sbx-lin-1", "auto_start": true, "require_linux_exec": true }),
        api_auth.clone(),
    )
    .await;
    assert_eq!(st, 201, "create sbx failed: {b}");
    let sbx_id = serde_json::from_str::<Value>(&b).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let pinned_mcp = format!("{base_url}/mcp/sandboxes/{sbx_id}");

    // 0) Establish an MCP session so SSE progress & cancellation are scoped to Mcp-Session-Id.
    let (init_st, init_sid, init_body) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(init_st, 200, "initialize failed: {init_body}");
    let mcp_sid = init_sid.expect("initialize must return Mcp-Session-Id");
    let mut mcp_session_hdrs = mcp_auth.clone();
    mcp_session_hdrs.push(("Mcp-Session-Id".to_string(), mcp_sid.clone()));

    // 1) Open SSE stream to capture `notifications/progress`
    let sse_url = pinned_mcp.clone();
    let sse_sid = mcp_sid.clone();
    let (sse_ready_tx, sse_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (prog_tx, mut prog_rx) = tokio::sync::mpsc::channel::<Value>(16);
    let sse_task = tokio::task::spawn_blocking(move || {
        use std::io::{BufRead, BufReader};
        let resp = ureq::get(&sse_url)
            .set("Authorization", "Bearer mcp-lin")
            .set("Mcp-Session-Id", &sse_sid)
            .call()
            .unwrap();
        let reader = BufReader::new(resp.into_reader());
        let mut ready_tx = Some(sse_ready_tx);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if line.starts_with(": connected")
                && let Some(tx) = ready_tx.take()
            {
                let _ = tx.send(());
            }
            if let Some(data) = line.strip_prefix("data: ")
                && let Ok(v) = serde_json::from_str::<Value>(data)
                && v["method"] == "notifications/progress"
            {
                let _ = prog_tx.blocking_send(v);
                break;
            }
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), sse_ready_rx)
        .await
        .expect("timed out waiting for progress SSE :connected handshake")
        .expect("progress SSE ready sender dropped");

    // 2) Start a 25-second ExecArgv call with progressToken and cancel it mid-flight via notifications/cancelled!
    let call_url = pinned_mcp.clone();
    let call_auth = mcp_session_hdrs.clone();
    let started = std::time::Instant::now();
    let call_handle = tokio::spawn(async move {
        http_post_raw(
            call_url,
            json!({
                "jsonrpc": "2.0",
                "id": "cancel-req-1",
                "method": "tools/call",
                "params": {
                    "name": "slow_run",
                    "arguments": { "script": "echo progress_tick_1; sleep 25" },
                    "_meta": { "progressToken": "tok-1" }
                }
            }),
            call_auth,
        )
        .await
    });

    // Wait for progress notification over SSE
    let prog_ev = tokio::time::timeout(std::time::Duration::from_secs(10), prog_rx.recv())
        .await
        .expect("timed out waiting for notifications/progress")
        .expect("SSE progress channel closed");
    assert_eq!(prog_ev["params"]["progressToken"], "tok-1");

    // Immediately send notifications/cancelled!
    let (cst, _, _) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "cancel-req-1", "reason": "test cancel" }
        }),
        mcp_session_hdrs.clone(),
    )
    .await;
    assert_eq!(cst, 202);

    let (rst, _, rbody) = call_handle.await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(rst, 200);
    assert!(
        elapsed < std::time::Duration::from_secs(8),
        "cancelled call took too long ({elapsed:?}): {rbody}"
    );
    let rval: Value = serde_json::from_str(&rbody).unwrap();
    assert_eq!(rval["result"]["isError"], true);
    assert!(
        rval["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("cancelled"),
        "expected cancelled error text: {rbody}"
    );

    // Wait briefly and confirm zero active execs remain
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let (est, execs_val): (u16, Value) =
        http_get_json(format!("{base_url}/v1/sandboxes/{sbx_id}/execs"), api_auth.clone()).await;
    assert_eq!(est, 200);
    assert_eq!(execs_val.as_array().unwrap().len(), 0);

    // 3) Coding Agent persistent `shell_exec` tool retains state across MCP calls!
    let (st, _, b1) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": { "code": "mkdir -p /workspace/sub && cd /workspace/sub && export AGENT_VAR=sticky_42 && pwd" }
            }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let v1: Value = serde_json::from_str(&b1).unwrap();
    assert_eq!(v1["result"]["isError"], false, "shell_exec 1 failed: {b1}");
    assert!(v1["result"]["content"][0]["text"].as_str().unwrap().contains("/workspace/sub"));

    let (st, _, b2) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": { "code": "echo \"$PWD:$AGENT_VAR\"" }
            }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let v2: Value = serde_json::from_str(&b2).unwrap();
    assert_eq!(v2["result"]["isError"], false, "shell_exec 2 failed: {b2}");
    assert!(
        v2["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("/workspace/sub:sticky_42"),
        "expected retained cwd & env: {b2}"
    );

    // 4) Seed a Keychain secret and verify MCP `shell_exec` NEVER sees it in env or keychain!
    let put_url = format!("{base_url}/v1/sandboxes/{sbx_id}/keychain/mcp_hidden_secret");
    let put_status = tokio::task::spawn_blocking(move || {
        ureq::put(&put_url)
            .set("Authorization", "Bearer api-lin")
            .set("Content-Type", "application/json")
            .send_string(r#"{"value":"DO_NOT_LEAK_INTO_MCP_SESSION"}"#)
            .unwrap()
            .status()
    })
    .await
    .unwrap();
    assert_eq!(put_status, 200);

    let (st, _, b3) = http_post_raw(
        pinned_mcp.clone(),
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "shell_exec",
                "arguments": { "code": "env; ls -la /run/rsandbox-keychain 2>/dev/null || true", "reset": true }
            }
        }),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        !b3.contains("DO_NOT_LEAK_INTO_MCP_SESSION"),
        "MCP session leaked keychain secret! body={b3}"
    );

    sse_task.abort();
    server_handle.abort();
}
