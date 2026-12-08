use base64::Engine;
use rsandbox::config::{CgroupMode, ResourceLimits};
use rsandbox::image::import::import_image;
use rsandbox_orch::api::build_controller_router;
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    CreateSandboxRequest, ForkSandboxRequest, FsGlobRequest, FsGrepRequest, FsPatchRequest,
    FsReadRequest, FsWriteRequest, SandboxInstance, SandboxProfile, SnapshotCreateRequest,
    SyncStrategy,
};
#[cfg(target_os = "linux")]
use rsandbox_orch::model::{
    CreateSessionRequest, ServiceInfo, ServiceLogsResponse, ServiceStatus, SessionExecRequest,
    SessionExecResponse, SessionInfo, SessionKind, SessionStreamEvent, ShutdownMode, ShutdownSandboxRequest,
    StartServiceRequest,
};
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

#[cfg(target_os = "linux")]
fn copy_linux_elf_with_libs(host_bin: &std::path::Path, rootfs: &std::path::Path) {
    let rel = host_bin.strip_prefix("/").unwrap();
    let dst = rootfs.join(rel);
    if let Some(p) = dst.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    if !dst.exists() {
        std::fs::copy(host_bin, &dst).unwrap();
    }
    if let Ok(out) = std::process::Command::new("ldd").arg(host_bin).output() {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            for tok in line.split_whitespace() {
                if tok.starts_with('/') && std::path::Path::new(tok).is_file() {
                    let lib_rel = std::path::Path::new(tok).strip_prefix("/").unwrap();
                    let lib_dst = rootfs.join(lib_rel);
                    if !lib_dst.exists() {
                        if let Some(p) = lib_dst.parent() {
                            std::fs::create_dir_all(p).unwrap();
                        }
                        let _ = std::fs::copy(tok, &lib_dst);
                    }
                }
            }
        }
    }
}

fn build_minimal_linux_rootfs(dir: &std::path::Path) {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
    #[cfg(target_os = "linux")]
    {
        for tool in [
            "/bin/sh",
            "/bin/cat",
            "/bin/echo",
            "/bin/mkdir",
            "/bin/sleep",
            "/usr/bin/cat",
            "/usr/bin/echo",
            "/usr/bin/mkdir",
            "/usr/bin/sleep",
            "/usr/bin/printf",
        ] {
            let src = std::path::Path::new(tool);
            if src.is_file() {
                copy_linux_elf_with_libs(src, dir);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::write(bin.join("sh"), b"#!/bin/sh\n").unwrap();
    }
}

fn locate_rsandbox_bin() -> PathBuf {
    let cur = std::env::current_exe().unwrap();
    let target_dir = cur.parent().unwrap().parent().unwrap();
    let candidate = target_dir.join("rsandbox");
    if candidate.is_file() {
        return candidate;
    }
    PathBuf::from("rsandbox")
}

async fn spawn_standalone_test_server(
    tmp: &TempDir,
    encrypted_key: Option<&str>,
) -> (String, Arc<ControllerEngine>, tokio::task::JoinHandle<()>) {
    let store_dir = tmp.path().join("bucket");
    std::fs::create_dir_all(&store_dir).unwrap();
    let store_url = format!("file://{}", store_dir.display());
    let home = tmp.path().join("worker_home");
    std::fs::create_dir_all(&home).unwrap();

    // Seed local + remote image
    let rootfs = tmp.path().join("rootfs_src");
    build_minimal_linux_rootfs(&rootfs);
    let ctx = rsandbox::config::AppContext {
        home_dir: home.clone(),
        sync_mode: rsandbox::config::SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    let parsed_store = rsandbox::storage::object_store::parse_object_store_config(
        &store_url,
        None,
        "us-east-1".to_string(),
        None,
        None,
        true,
    )
    .unwrap();
    let obj_store = rsandbox::storage::object_store::build_object_store(&parsed_store).unwrap();
    import_image(&ctx, "test-img", &rootfs, true, Some(obj_store.as_ref())).unwrap();

    let worker = WorkerEngine::new(WorkerConfig {
        node_id: "node-test-1".to_string(),
        rsandbox_bin: locate_rsandbox_bin(),
        home_dir: home,
        store: Some(WorkerStoreConfig {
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
        lease_ttl_secs: 60,
        cgroup_root: None,
        cgroup_mode: CgroupMode::Off,
    })
    .unwrap();

    let ctrl_cfg = ControllerConfig {
        state_dir: tmp.path().join("ctrl_data"),
        api_token: Some("test-api-tok".to_string()),
        mcp_token: None,
        cluster_token: "test-cluster-tok".to_string(),
        store_url: Some(store_url),
        s3_endpoint: None,
        s3_region: "us-east-1".to_string(),
        s3_access_key: None,
        s3_secret_key: None,
        s3_path_style: true,
        node_timeout_secs: 30,
        standalone_direct_url: None,
        max_running_sandboxes: None,
        default_idle_ttl_secs: Some(300),
        database_url: None,
        db_max_connections: 4,
        controller_id: Some("ctrl-test".to_string()),
        controller_lease_ttl_secs: 10,
    };
    let worker = Arc::new(worker);
    let kms = Arc::new(LocalKeyProvider::from_sources(None, encrypted_key).unwrap());
    let ctrl = ControllerEngine::new(ctrl_cfg, kms, Some(worker)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let app = build_controller_router(Arc::clone(&ctrl));
    let handle = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (base_url, ctrl, handle)
}

async fn post_json<T: serde::de::DeserializeOwned + Send + 'static>(
    url: String,
    body: Value,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::post(&url).set("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let resp = match req.send_string(&body.to_string()) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("http post {url} failed: {e}"),
        };
        let status = resp.status();
        let text = resp.into_string().unwrap();
        let parsed: T = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("parse json failed (status={status}): {e}; body={text}"));
        (status, parsed)
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
async fn get_json<T: serde::de::DeserializeOwned + Send + 'static>(
    url: String,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::get(&url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("http get {url} failed: {e}"),
        };
        let status = resp.status();
        let text = resp.into_string().unwrap();
        let parsed: T = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("parse json failed (status={status}): {e}; body={text}"));
        (status, parsed)
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
async fn delete_json<T: serde::de::DeserializeOwned + Send + 'static>(
    url: String,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let mut req = ureq::delete(&url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("http delete {url} failed: {e}"),
        };
        let status = resp.status();
        let text = resp.into_string().unwrap();
        let parsed: T = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("parse json failed (status={status}): {e}; body={text}"));
        (status, parsed)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn rest_fs_patch_glob_grep_base64_and_fork_plain_and_encrypted() {
    let tmp = TempDir::new().unwrap();
    let (base_url, ctrl, srv) =
        spawn_standalone_test_server(&tmp, Some("test-master-kek-for-agent-e2e!!")).await;
    let auth = vec![("Authorization".to_string(), "Bearer test-api-tok".to_string())];

    for (prof_name, encrypted) in [("prof-plain", false), ("prof-enc", true)] {
        ctrl.upsert_profile(SandboxProfile {
            name: prof_name.to_string(),
            image: "test-img".to_string(),
            writable_rootfs: false,
            storage_driver: Default::default(),
            allow_cmds: None,
            network_policy: Default::default(),
            bind_cli_net: Vec::new(),
            max_net_mb: 16,
            allow_private_net: false,
            limits: ResourceLimits {
                cgroup_mode: CgroupMode::Off,
                ..Default::default()
            },
            encrypted,
            key_ref: None,
            sync_strategy: SyncStrategy::WriteBack,
            checkpoint_interval_secs: 60,
            idle_ttl_secs: 300,
            min_warm_pool: 0,
            env: BTreeMap::new(),
            default_mounts: Vec::new(),
            node_selector: BTreeMap::new(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

        let (st, sbx): (u16, SandboxInstance) = post_json(
            format!("{base_url}/v1/sandboxes"),
            serde_json::to_value(CreateSandboxRequest {
                profile: prof_name.to_string(),
                sandbox_type: None,
                name: Some(format!("src-{prof_name}")),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);

        // 1) Write text file + binary PNG via Base64 encoding
        let (st, _): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/write", sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/app/main.py".to_string(),
                content: "def hello():\n    return 'v1'\n".to_string(),
                encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                append: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);

        let png = vec![0x89u8, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x42];
        let (st, _): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/write", sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/plot.png".to_string(),
                content: base64::engine::general_purpose::STANDARD.encode(&png),
                encoding: rsandbox::storage::patch::FsContentEncoding::Base64,
                append: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);

        let (st, png_read): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/read", sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/plot.png".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(png_read["encoding"], "base64");
        assert_eq!(png_read["mime_type"], "image/png");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(png_read["content"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, png);

        // 2) Glob & Grep
        let (st, glob_res): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/glob", sbx.id),
            serde_json::to_value(FsGlobRequest {
                pattern: "**/*.py".to_string(),
                base_path: None,
                include_dirs: false,
                max_results: 50,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(glob_res["entries"][0]["path"], "/workspace/app/main.py");

        let (st, grep_res): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/grep", sbx.id),
            serde_json::to_value(FsGrepRequest {
                pattern: "return 'v1'".to_string(),
                fixed_strings: true,
                case_insensitive: false,
                base_path: None,
                glob: Some("*.py".to_string()),
                context_before: 1,
                context_after: 0,
                max_matches: 10,
                max_file_bytes: 1024 * 1024,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(grep_res["matches"].as_array().unwrap().len(), 1);
        assert_eq!(grep_res["matches"][0]["line"], 2);

        // 3) Snapshot at v1, then Patch to v2
        let (st, _): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/snapshots", sbx.id),
            serde_json::to_value(SnapshotCreateRequest {
                name: "base_v1".to_string(),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);

        let (st, patch_res): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/patch", sbx.id),
            serde_json::to_value(FsPatchRequest {
                path: "/workspace/app/main.py".to_string(),
                spec: rsandbox::storage::patch::FsPatchSpec::SearchReplace {
                    edits: vec![rsandbox::storage::patch::SearchReplaceEdit {
                        old_string: "'v1'".to_string(),
                        new_string: "'v2'".to_string(),
                        replace_all: false,
                        expected_occurrences: Some(1),
                    }],
                },
                dry_run: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(patch_res["applied"], true);

        // 4) Fork from live (gets v2) AND fork from snapshot `base_v1` (gets v1)
        let (st, live_child): (u16, SandboxInstance) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fork", sbx.id),
            serde_json::to_value(ForkSandboxRequest {
                name: Some(format!("child-live-{prof_name}")),
                from_snapshot: None,
                profile: None,
                sandbox_type: None,
                start: true,
                copy_keychain: false,
                mounts: None,
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);
        assert_eq!(live_child.forked_from.as_deref(), Some(sbx.id.as_str()));

        let (st, live_read): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/read", live_child.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/app/main.py".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert!(live_read["content"].as_str().unwrap().contains("'v2'"));

        let (st, snap_child): (u16, SandboxInstance) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fork", sbx.id),
            serde_json::to_value(ForkSandboxRequest {
                name: Some(format!("child-snap-{prof_name}")),
                from_snapshot: Some("base_v1".to_string()),
                profile: None,
                sandbox_type: None,
                start: true,
                copy_keychain: false,
                mounts: None,
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);
        assert_eq!(snap_child.forked_from_snapshot.as_deref(), Some("base_v1"));

        let (st, snap_read): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/read", snap_child.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/app/main.py".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert!(snap_read["content"].as_str().unwrap().contains("'v1'"));
    }

    srv.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_persistent_shell_session_encrypted_sync_and_managed_service() {
    let tmp = TempDir::new().unwrap();
    let (base_url, ctrl, srv) =
        spawn_standalone_test_server(&tmp, Some("linux-session-test-master-key!!")).await;
    let auth = vec![("Authorization".to_string(), "Bearer test-api-tok".to_string())];

    for (prof_name, encrypted) in [("linux-plain", false), ("linux-enc", true)] {
        ctrl.upsert_profile(SandboxProfile {
            name: prof_name.to_string(),
            image: "test-img".to_string(),
            writable_rootfs: false,
            storage_driver: Default::default(),
            allow_cmds: None,
            network_policy: Default::default(),
            bind_cli_net: Vec::new(),
            max_net_mb: 16,
            allow_private_net: false,
            limits: ResourceLimits {
                cgroup_mode: CgroupMode::Off,
                ..Default::default()
            },
            encrypted,
            key_ref: None,
            sync_strategy: SyncStrategy::WriteBack,
            checkpoint_interval_secs: 60,
            idle_ttl_secs: 300,
            min_warm_pool: 0,
            env: BTreeMap::new(),
            default_mounts: Vec::new(),
            node_selector: BTreeMap::new(),
            updated_at: chrono::Utc::now(),
        })
        .await
        .unwrap();

        let (st, sbx): (u16, SandboxInstance) = post_json(
            format!("{base_url}/v1/sandboxes"),
            serde_json::to_value(CreateSandboxRequest {
                profile: prof_name.to_string(),
                sandbox_type: None,
                name: Some(format!("sess-{prof_name}")),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);

        // 1) Create persistent shell session
        let (st, sess): (u16, SessionInfo) = post_json(
            format!("{base_url}/v1/sandboxes/{}/sessions", sbx.id),
            serde_json::to_value(CreateSessionRequest {
                kind: SessionKind::Shell,
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                keychain_keys: None,
                idle_timeout_secs: Some(300),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);
        assert_eq!(sess.kind, SessionKind::Shell);

        // 2) Step 1: mutate cwd, set env var, write file inside session
        let (st, r1): (u16, SessionExecResponse) = post_json(
            format!(
                "{base_url}/v1/sandboxes/{}/sessions/{}/exec",
                sbx.id, sess.session_id
            ),
            serde_json::to_value(SessionExecRequest {
                code: "mkdir -p /workspace/sub && cd /workspace/sub && export MY_STATE=kept_42 && echo from-session > out.txt".to_string(),
                timeout_ms: Some(10_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.cwd, "/workspace/sub");

        // 3) Verify host fs_read immediately sees file written in session (including encrypted FLUSH_NOW!)
        let (st, host_read): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/read", sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/sub/out.txt".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(host_read["content"].as_str().unwrap().trim(), "from-session");

        // 4) Host writes a new file while session is live -> SYNC_IN makes it visible to session!
        let (st, _): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/write", sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/sub/injected.txt".to_string(),
                content: "from-host-sync".to_string(),
                encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                append: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);

        let gif = base64::engine::general_purpose::STANDARD.decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7").unwrap();
        for path in ["/workspace/chart.gif", "/workspace/unchanged.gif"] {
            let (status, _): (u16, Value) = post_json(
                format!("{base_url}/v1/sandboxes/{}/fs/write", sbx.id),
                serde_json::json!({ "path": path, "encoding": "base64", "content": base64::engine::general_purpose::STANDARD.encode(&gif) }),
                auth.clone(),
            ).await;
            assert_eq!(status, 200);
        }
        let mut updated_gif = gif;
        updated_gif[13] = 0x80;
        let escaped_gif: String = updated_gif.iter().map(|byte| format!("\\{byte:03o}")).collect();
        let stream_url = format!("{base_url}/v1/sandboxes/{}/sessions/{}/exec/stream", sbx.id, sess.session_id);
        let stream_auth = auth.clone();
        let events = tokio::task::spawn_blocking(move || {
            let mut request = ureq::post(&stream_url)
                .timeout(std::time::Duration::from_secs(15))
                .set("Content-Type", "application/json");
            for (k, v) in stream_auth {
                request = request.set(&k, &v);
            }
            let body = serde_json::json!({
                "code": format!("printf '{escaped_gif}' > /workspace/chart.gif; printf '%s' 'x{}'; printf '%768s\\n' '' >&2; printf '%768s\\n' '' >&2", "é".repeat(600)),
                "max_output_bytes": 1024,
                "auto_attach_images": true,
            });
            let response = request.send_string(&body.to_string()).unwrap();
            assert_eq!(response.header("content-type"), Some("application/x-ndjson"));
            response.into_string().unwrap().lines()
                .map(|line| serde_json::from_str::<SessionStreamEvent>(line).unwrap())
                .collect::<Vec<_>>()
        }).await.unwrap();
        assert!(matches!(events.first(), Some(SessionStreamEvent::Started { session_id, .. }) if session_id.as_str() == sess.session_id.as_str()));
        let Some(SessionStreamEvent::Exit { exit_code: 0, timed_out: false, attached_images, .. }) = events.last() else {
            panic!("expected session stream to finish successfully: {:?}", events.last());
        };
        assert_eq!(attached_images.len(), 1);
        assert_eq!(attached_images[0].path, "/workspace/chart.gif");
        assert_eq!(attached_images[0].mime_type, "image/gif");
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(&attached_images[0].data_base64).unwrap(), updated_gif);
        let (mut stdout, mut stderr) = (String::new(), String::new());
        for event in events {
            match event {
                SessionStreamEvent::Stdout { data } => stdout.push_str(&data),
                SessionStreamEvent::Stderr { data } => stderr.push_str(&data),
                SessionStreamEvent::Error { code, message } => panic!("session stream failed: {code} {message}"),
                _ => {}
            }
        }
        assert_eq!(stdout, format!("x{}", "é".repeat(511)));
        assert_eq!(stderr, format!("{}\n{}", " ".repeat(768), " ".repeat(255)));

        // 5) Step 2: verify cwd + env var persisted AND host-written file is readable inside session!
        let (st, r2): (u16, SessionExecResponse) = post_json(
            format!(
                "{base_url}/v1/sandboxes/{}/sessions/{}/exec",
                sbx.id, sess.session_id
            ),
            serde_json::to_value(SessionExecRequest {
                code: "printf '%s|%s|%s' \"$PWD\" \"$MY_STATE\" \"$(cat injected.txt)\"".to_string(),
                timeout_ms: Some(10_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(r2.exit_code, 0);
        assert_eq!(r2.stdout.trim(), "/workspace/sub|kept_42|from-host-sync");

        // 6) Close session cleanly
        let (st, closed): (u16, Value) = delete_json(
            format!(
                "{base_url}/v1/sandboxes/{}/sessions/{}",
                sbx.id, sess.session_id
            ),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(closed["closed"], true);

        // 7) Managed Background Service with ready_regex + ring-buffer logs + hibernate cleanup
        let (st, svc): (u16, ServiceInfo) = post_json(
            format!("{base_url}/v1/sandboxes/{}/services", sbx.id),
            serde_json::to_value(StartServiceRequest {
                name: "demo_srv".to_string(),
                command: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo 'booting...'; echo 'READY_ON_8080'; sleep 30".to_string(),
                ],
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                keychain_keys: None,
                ready_regex: Some("READY_ON_8080".to_string()),
                wait_ready_ms: Some(5_000),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);
        assert_eq!(svc.status, ServiceStatus::Ready);
        assert!(svc.ready_matched);

        let (st, logs): (u16, ServiceLogsResponse) = get_json(
            format!(
                "{base_url}/v1/sandboxes/{}/services/demo_srv/logs?tail=50",
                sbx.id
            ),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
        assert!(logs.entries.iter().any(|e| e.line.contains("READY_ON_8080")));

        // Hibernate sandbox: must automatically stop background service cleanly without error!
        let (st, _): (u16, Value) = post_json(
            format!("{base_url}/v1/sandboxes/{}/shutdown", sbx.id),
            serde_json::to_value(ShutdownSandboxRequest {
                mode: ShutdownMode::Hibernate,
                grace_ms: 2_000,
                keep_remote: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);
    }

    srv.abort();
}
