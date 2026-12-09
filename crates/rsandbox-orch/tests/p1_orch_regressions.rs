mod common;

use base64::Engine;
use common::bin_path;
use rsandbox::config::{CgroupMode, ResourceLimits};
use rsandbox::image::import::import_image;
use rsandbox::storage::patch::FsContentEncoding;
use rsandbox_orch::api::{build_controller_router, build_worker_router};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    CreateSandboxRequest, FsDownloadRequest, FsReadRequest, FsWriteRequest, LeaseTicketRequest,
    LeaseTicketResponse, MigrateSandboxRequest, NodeCapabilities, SandboxInstance, SandboxProfile,
    SandboxState, SyncStrategy, WorkerFsRpcRequest, WorkerRegisterRequest, WorkerWakeRequest,
    WorkerWakeResponse,
};
#[cfg(target_os = "linux")]
use rsandbox_orch::model::{
    CreateSessionRequest, ExecRequest, ExecResponse, ServiceInfo, ServiceStatus,
    SessionExecRequest, SessionExecResponse, SessionInfo, SessionKind, StartServiceRequest,
};
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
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
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
    std::fs::create_dir_all(dir.join("opt")).unwrap();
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
        std::fs::write(dir.join("bin/sh"), b"#!/bin/sh\n").unwrap();
    }
}

struct TestCluster {
    ctrl_url: String,
    worker_url: String,
    ctrl: Arc<ControllerEngine>,
    worker: Arc<WorkerEngine>,
    bucket_dir: PathBuf,
    _tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestCluster {
    fn drop(&mut self) {
        for h in &self._tasks {
            h.abort();
        }
    }
}

async fn spawn_test_cluster(tmp: &TempDir, encrypted_key: Option<&str>) -> TestCluster {
    let bucket_dir = tmp.path().join("bucket");
    std::fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    let home = tmp.path().join("worker_home");
    std::fs::create_dir_all(&home).unwrap();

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
    import_image(&ctx, "p1-img", &rootfs, true, Some(obj_store.as_ref())).unwrap();

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-p1-1".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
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
        .unwrap(),
    );

    let ticket_signer = TicketSigner::new("cluster-tok");
    let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_url = format!("http://{}", wk_listener.local_addr().unwrap());
    let wk_router = build_worker_router(Arc::clone(&worker), "cluster-tok".to_string(), ticket_signer);
    let wk_task = tokio::spawn(async move {
        let _ = axum::serve(wk_listener, wk_router).await;
    });

    let kms = Arc::new(LocalKeyProvider::from_sources(None, encrypted_key).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl_state"),
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("p1-api-tok".to_string()),
            mcp_token: None,
            cluster_token: "cluster-tok".to_string(),
            node_timeout_secs: 60,
            standalone_direct_url: Some(worker_url.clone()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: Some("ctrl-p1".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_router = build_controller_router(Arc::clone(&ctrl));
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, ctrl_router).await;
    });

    TestCluster {
        ctrl_url,
        worker_url,
        ctrl,
        worker,
        bucket_dir,
        _tasks: vec![wk_task, ctrl_task],
    }
}

async fn post_json<T: DeserializeOwned + Send + 'static>(
    url: String,
    body: Value,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        let mut req = agent.post(&url).set("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let (st, resp) = match req.send_string(&body.to_string()) {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("POST {url} failed: {e}"),
        };
        let text = resp.into_string().unwrap();
        let parsed = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("POST {url} status={st} invalid JSON ({e}): {text}"));
        (st, parsed)
    })
    .await
    .unwrap()
}

async fn post_raw_bytes(
    url: String,
    body: Value,
    headers: Vec<(String, String)>,
) -> (u16, BTreeMap<String, String>, Vec<u8>) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        let mut req = agent.post(&url).set("Content-Type", "application/json");
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let (st, resp) = match req.send_string(&body.to_string()) {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("POST {url} failed: {e}"),
        };
        let mut hdrs = BTreeMap::new();
        for name in resp.headers_names() {
            if let Some(val) = resp.header(&name) {
                hdrs.insert(name.to_ascii_lowercase(), val.to_string());
            }
        }
        let mut bytes = Vec::new();
        resp.into_reader().read_to_end(&mut bytes).unwrap();
        (st, hdrs, bytes)
    })
    .await
    .unwrap()
}

async fn delete_json<T: DeserializeOwned + Send + 'static>(url: String, headers: Vec<(String, String)>) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        let mut req = agent.delete(&url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let (st, resp) = match req.call() {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("DELETE {url} failed: {e}"),
        };
        let text = resp.into_string().unwrap();
        (st, serde_json::from_str(&text).unwrap())
    })
    .await
    .unwrap()
}

fn make_profile(name: &str, encrypted: bool, checkpoint_interval_secs: u64) -> SandboxProfile {
    SandboxProfile {
        name: name.to_string(),
        image: "p1-img".to_string(),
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
        checkpoint_interval_secs,
        idle_ttl_secs: 300,
        min_warm_pool: 0,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    }
}

/// P1 #3: Two concurrent background services in the same encrypted sandbox writing `left`
/// and `right` must NOT overwrite each other's encrypted file index on checkpoint.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn p1_03_concurrent_encrypted_services_preserve_both_files_on_checkpoint() {
    let tmp = TempDir::new().unwrap();
    let cluster = spawn_test_cluster(&tmp, Some("p1-03-concurrent-enc-master-key!!")).await;
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    cluster
        .ctrl
        .upsert_profile(make_profile("p1-enc-svcs", true, 60))
        .await
        .unwrap();

    let (st, sbx): (u16, SandboxInstance) = post_json(
        format!("{}/v1/sandboxes", cluster.ctrl_url),
        serde_json::to_value(CreateSandboxRequest {
            profile: "p1-enc-svcs".to_string(),
            sandbox_type: None,
            name: Some("enc-dual-svc".to_string()),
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

    // Start two concurrent background services writing distinct files and staying alive
    let (st1, svc_left): (u16, ServiceInfo) = post_json(
        format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
        serde_json::to_value(StartServiceRequest {
            name: "svc_left".to_string(),
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf 'LEFT_DATA' > /workspace/left && echo LEFT_READY; sleep 60".to_string(),
            ],
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            ready_regex: Some("LEFT_READY".to_string()),
            wait_ready_ms: Some(10_000),
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st1, 201);
    assert_eq!(svc_left.status, ServiceStatus::Ready);

    let (st2, svc_right): (u16, ServiceInfo) = post_json(
        format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
        serde_json::to_value(StartServiceRequest {
            name: "svc_right".to_string(),
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf 'RIGHT_DATA' > /workspace/right && echo RIGHT_READY; sleep 60".to_string(),
            ],
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            ready_regex: Some("RIGHT_READY".to_string()),
            wait_ready_ms: Some(10_000),
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st2, 201);
    assert_eq!(svc_right.status, ServiceStatus::Ready);

    // Manual checkpoint while BOTH services are still running
    let (st_cp, cp): (u16, Value) = post_json(
        format!("{}/v1/sandboxes/{}/checkpoint", cluster.ctrl_url, sbx.id),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st_cp, 200, "checkpoint failed: {cp}");
    assert!(cp["sync_revision"].as_u64().unwrap_or(0) >= 2);

    // BOTH `left` and `right` MUST be readable!
    for (path, expected) in [("/workspace/left", "LEFT_DATA"), ("/workspace/right", "RIGHT_DATA")] {
        let (st_r, body): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/read", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsReadRequest {
                path: path.to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_r, 200, "reading {path} after checkpoint failed: {body}");
        assert_eq!(body["content"].as_str(), Some(expected));
    }

    // Second checkpoint while both services still running must ALSO keep both files
    let (st_cp2, _): (u16, Value) = post_json(
        format!("{}/v1/sandboxes/{}/checkpoint", cluster.ctrl_url, sbx.id),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st_cp2, 200);

    // Stop both services cleanly and verify both files remain readable
    for name in ["svc_left", "svc_right"] {
        let (st_del, _): (u16, Value) = delete_json(
            format!("{}/v1/sandboxes/{}/services/{name}", cluster.ctrl_url, sbx.id),
            auth.clone(),
        )
        .await;
        assert_eq!(st_del, 200);
    }
    for (path, expected) in [("/workspace/left", "LEFT_DATA"), ("/workspace/right", "RIGHT_DATA")] {
        let (st_r, body): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/read", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsReadRequest {
                path: path.to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_r, 200, "reading {path} after stopping services failed: {body}");
        assert_eq!(body["content"].as_str(), Some(expected));
    }
}

/// P1 #4: Writes performed by a running background service AFTER the first automatic
/// periodic checkpoint must continue to be uploaded on subsequent periodic ticks without
/// requiring a manual checkpoint.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn p1_04_background_service_writes_after_first_periodic_checkpoint_upload_automatically() {
    let tmp = TempDir::new().unwrap();
    let cluster = spawn_test_cluster(&tmp, None).await;
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    cluster
        .ctrl
        .upsert_profile(make_profile("p1-periodic-1s", false, 1))
        .await
        .unwrap();

    let (st, sbx): (u16, SandboxInstance) = post_json(
        format!("{}/v1/sandboxes", cluster.ctrl_url),
        serde_json::to_value(CreateSandboxRequest {
            profile: "p1-periodic-1s".to_string(),
            sandbox_type: None,
            name: Some("periodic-svc".to_string()),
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
    let rsbx_id = sbx.rsandbox_id.clone().expect("rsandbox_id assigned");

    // Service writes A immediately, waits 2.2s, writes B, then stays running.
    let (st_svc, svc): (u16, ServiceInfo) = post_json(
        format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
        serde_json::to_value(StartServiceRequest {
            name: "writer_svc".to_string(),
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf 'A' > /workspace/state.txt && echo WROTE_A; sleep 2; printf 'B' > /workspace/state.txt && echo WROTE_B; sleep 60".to_string(),
            ],
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            ready_regex: Some("WROTE_A".to_string()),
            wait_ready_ms: Some(10_000),
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_svc, 201);
    assert_eq!(svc.status, ServiceStatus::Ready);

    let remote_file = cluster
        .bucket_dir
        .join("sandboxes")
        .join(&rsbx_id)
        .join("workspace/state.txt");

    // First periodic tick after >=1s uploads 'A'
    tokio::time::sleep(Duration::from_millis(1150)).await;
    cluster.worker.run_checkpoint_tick().await;
    assert_eq!(
        std::fs::read_to_string(&remote_file).unwrap(),
        "A",
        "first periodic checkpoint must upload A"
    );

    // Wait for service to write 'B' and run periodic ticks (NO manual checkpoint!)
    let mut saw_b = false;
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        cluster.worker.run_checkpoint_tick().await;
        if std::fs::read_to_string(&remote_file).ok().as_deref() == Some("B") {
            saw_b = true;
            break;
        }
    }
    assert!(
        saw_b,
        "subsequent periodic checkpoint ticks MUST automatically upload B written by running service (remote={:?})",
        std::fs::read_to_string(&remote_file).ok()
    );

    let (st_del, _): (u16, Value) = delete_json(
        format!("{}/v1/sandboxes/{}/services/writer_svc", cluster.ctrl_url, sbx.id),
        auth,
    )
    .await;
    assert_eq!(st_del, 200);
}

/// P1 #14: `POST /v1/sandboxes/{id}/fs/write` with `create_new: true` must atomically
/// reject existing files with HTTP 409 Conflict without truncating their contents.
#[tokio::test]
async fn p1_14_fs_write_create_new_is_atomic_and_rejects_existing_file() {
    let tmp = TempDir::new().unwrap();
    let cluster = spawn_test_cluster(&tmp, Some("p1-14-create-new-master-key!!!!!")).await;
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    for (prof_name, encrypted) in [("p1-14-plain", false), ("p1-14-enc", true)] {
        cluster
            .ctrl
            .upsert_profile(make_profile(prof_name, encrypted, 60))
            .await
            .unwrap();

        let (st, sbx): (u16, SandboxInstance) = post_json(
            format!("{}/v1/sandboxes", cluster.ctrl_url),
            serde_json::to_value(CreateSandboxRequest {
                profile: prof_name.to_string(),
                sandbox_type: None,
                name: Some(format!("sbx-{prof_name}")),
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

        // 1) Creating a non-existent file with `create_new: true` succeeds
        let (st_create, _): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/write", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/important.txt".to_string(),
                content: "0123456789".to_string(),
                encoding: FsContentEncoding::Utf8,
                append: false,
                create_new: true,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_create, 200, "encrypted={encrypted}: initial create_new must succeed");

        // 2) Attempting "New file" with empty content and `create_new: true` on the existing
        //    10-byte file MUST fail with 409 Conflict and MUST NOT truncate the file!
        let (st_dup, err_body): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/write", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/important.txt".to_string(),
                content: String::new(),
                encoding: FsContentEncoding::Utf8,
                append: false,
                create_new: true,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(
            st_dup, 409,
            "encrypted={encrypted}: create_new on existing file must return 409 Conflict (body={err_body})"
        );
        assert_eq!(err_body["error"]["code"].as_str(), Some("CONFLICT"));

        // Verify original 10-byte content is completely untouched
        let (st_read, read_out): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/read", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/important.txt".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_read, 200);
        assert_eq!(read_out["content"].as_str(), Some("0123456789"));
        assert_eq!(read_out["size"].as_u64(), Some(10));

        // 3) Regular overwrite (`create_new: false`) still works normally
        let (st_ov, _): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/write", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/important.txt".to_string(),
                content: "updated-ok".to_string(),
                encoding: FsContentEncoding::Utf8,
                append: false,
                create_new: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_ov, 200);
    }
}

/// P1 #15: `POST /v1/sandboxes/{id}/fs/download` (and direct worker `/worker/v1/sandboxes/{id}/fs/download`)
/// must stream the COMPLETE 3 MiB binary file even when `/fs/read` preview truncates at 2 MiB,
/// with exact byte length, matching SHA-256, and bound `x-rsandbox-file-path` header.
#[tokio::test]
async fn p1_15_fs_download_returns_full_3mib_binary_payload_and_binds_path() {
    let tmp = TempDir::new().unwrap();
    let cluster = spawn_test_cluster(&tmp, Some("p1-15-download-master-key!!!!!!!")).await;
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    // Construct a deterministic 3 MiB (3,145,728 bytes) binary payload with NUL bytes
    let payload: Vec<u8> = (0usize..(3 * 1024 * 1024))
        .map(|i| ((i.wrapping_mul(37) ^ (i >> 9)) & 0xff) as u8)
        .collect();
    let expected_sha = hex::encode(Sha256::digest(&payload));
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(&payload);

    for (prof_name, encrypted) in [("p1-15-plain", false), ("p1-15-enc", true)] {
        cluster
            .ctrl
            .upsert_profile(make_profile(prof_name, encrypted, 60))
            .await
            .unwrap();

        let (st, sbx): (u16, SandboxInstance) = post_json(
            format!("{}/v1/sandboxes", cluster.ctrl_url),
            serde_json::to_value(CreateSandboxRequest {
                profile: prof_name.to_string(),
                sandbox_type: None,
                name: Some(format!("dl-{prof_name}")),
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

        let (st_w, _): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/write", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/payload.bin".to_string(),
                content: payload_b64.clone(),
                encoding: FsContentEncoding::Base64,
                append: false,
                create_new: true,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_w, 200);

        // Preview `/fs/read` at 2 MiB cap returns `truncated: true`
        let (st_preview, preview): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/read", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/payload.bin".to_string(),
                max_bytes: 2 * 1024 * 1024,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_preview, 200);
        assert_eq!(preview["truncated"].as_bool(), Some(true));

        // Controller `/fs/download` returns COMPLETE 3,145,728 bytes with bound path header!
        let (st_dl, hdrs, bytes) = post_raw_bytes(
            format!("{}/v1/sandboxes/{}/fs/download", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsDownloadRequest {
                path: "/workspace/payload.bin".to_string(),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_dl, 200, "encrypted={encrypted}: controller fs/download failed");
        assert_eq!(bytes.len(), 3 * 1024 * 1024);
        assert_eq!(hex::encode(Sha256::digest(&bytes)), expected_sha);
        assert_eq!(
            hdrs.get("x-rsandbox-file-path").map(String::as_str),
            Some("/workspace/payload.bin")
        );
        assert_eq!(
            hdrs.get("content-length").map(String::as_str),
            Some("3145728")
        );

        // Direct worker `/worker/v1/sandboxes/{id}/fs/download` with lease ticket ALSO returns full 3 MiB!
        let (st_t, ticket): (u16, LeaseTicketResponse) = post_json(
            format!("{}/v1/sandboxes/{}/lease-ticket", cluster.ctrl_url, sbx.id),
            serde_json::to_value(LeaseTicketRequest { ttl_secs: 60 }).unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_t, 200);
        let (st_wdl, whdrs, wbytes) = post_raw_bytes(
            format!("{}/worker/v1/sandboxes/{}/fs/download", cluster.worker_url, sbx.id),
            serde_json::to_value(FsDownloadRequest {
                path: "/workspace/payload.bin".to_string(),
                auto_wake: false,
            })
            .unwrap(),
            vec![("X-Lease-Ticket".to_string(), ticket.ticket)],
        )
        .await;
        assert_eq!(st_wdl, 200, "encrypted={encrypted}: direct worker fs/download failed");
        assert_eq!(wbytes.len(), 3 * 1024 * 1024);
        assert_eq!(hex::encode(Sha256::digest(&wbytes)), expected_sha);
        assert_eq!(
            whdrs.get("x-rsandbox-file-path").map(String::as_str),
            Some("/workspace/payload.bin")
        );
    }
}

async fn get_json<T: DeserializeOwned + Send + 'static>(
    url: String,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        let mut req = agent.get(&url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let (st, resp) = match req.call() {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("GET {url} failed: {e}"),
        };
        let text = resp.into_string().unwrap();
        let parsed = serde_json::from_str(&text)
            .unwrap_or_else(|e| panic!("GET {url} status={st} invalid JSON ({e}): {text}"));
        (st, parsed)
    })
    .await
    .unwrap()
}

/// R2 P1 #4: Rolling upgrade with a legacy v0.4.0 worker (which omits `fs_create_new` capability
/// and silently ignores `create_new` on `"write"`, while rejecting unknown op `"create_new"`):
/// controller `fs/write` with `create_new=true` MUST fail closed and MUST NOT truncate existing files.
#[tokio::test]
async fn r2_p1_04_rolling_upgrade_legacy_worker_rejects_create_new_without_truncating() {
    use axum::{Json, Router, http::StatusCode, routing::post};
    use tokio::sync::Mutex as TokioMutex;

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    std::fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());

    // Simulated v0.4.0 worker state: stores one pre-existing file `/workspace/existing.txt`
    let files: Arc<TokioMutex<BTreeMap<String, String>>> = Arc::new(TokioMutex::new(BTreeMap::from([
        ("/workspace/existing.txt".to_string(), "ORIGINAL_10".to_string()),
    ])));
    let seen_ops: Arc<TokioMutex<Vec<String>>> = Arc::new(TokioMutex::new(Vec::new()));

    let files_fs = Arc::clone(&files);
    let ops_fs = Arc::clone(&seen_ops);
    let legacy_router = Router::new()
        .route(
            "/internal/v2/wake",
            post(|Json(req): Json<WorkerWakeRequest>| async move {
                Json(WorkerWakeResponse {
                    rsandbox_id: req.rsandbox_id.unwrap_or_else(|| "sbx_legacy_v040".to_string()),
                    sync_revision: Some(1),
                    image_digest: None,
                    has_vault_keychain: false,
                    hydrated_from_remote: false,
                })
            }),
        )
        .route(
            "/internal/v1/fs",
            post(move |Json(req): Json<WorkerFsRpcRequest>| {
                let files_fs = Arc::clone(&files_fs);
                let ops_fs = Arc::clone(&ops_fs);
                async move {
                    ops_fs.lock().await.push(req.op.clone());
                    match req.op.as_str() {
                        // Exact v0.4.0 behavior: `"write"` ignores `create_new` and overwrites!
                        "write" => {
                            let content = req.content.unwrap_or_default();
                            let bytes_written = content.len();
                            files_fs.lock().await.insert(req.path.clone(), content);
                            Ok((
                                StatusCode::OK,
                                Json(serde_json::json!({ "path": req.path, "bytes_written": bytes_written })),
                            ))
                        }
                        "read" => {
                            let val = files_fs.lock().await.get(&req.path).cloned().unwrap_or_default();
                            Ok((
                                StatusCode::OK,
                                Json(serde_json::json!({ "path": req.path, "content": val, "encoding": "utf8", "truncated": false })),
                            ))
                        }
                        // Exact v0.4.0 behavior: unknown op (such as `"create_new"`) is rejected with 400!
                        other => Err((
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({ "error": { "code": "BAD_REQUEST", "message": format!("unsupported fs op '{other}'") } })),
                        )),
                    }
                }
            }),
        );

    let legacy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let legacy_wk_url = format!("http://{}", legacy_listener.local_addr().unwrap());
    let legacy_task = tokio::spawn(async move {
        let _ = axum::serve(legacy_listener, legacy_router).await;
    });

    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl_state"),
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("p1-api-tok".to_string()),
            mcp_token: None,
            cluster_token: "cluster-tok".to_string(),
            node_timeout_secs: 60,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: Some("ctrl-r2-04".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .unwrap();

    // Register legacy v0.4.0 worker via JSON payload that omits `fs_create_new` (defaults to false).
    let legacy_caps: NodeCapabilities = serde_json::from_value(serde_json::json!({
        "worker_protocol": 2,
        "os": "linux",
        "arch": "aarch64",
        "linux_namespaces": true,
        "rootless_overlay": true,
        "cgroup_v2": false,
        "cgroup_controllers": []
    }))
    .unwrap();
    assert!(!legacy_caps.fs_create_new, "deserialized v0.4.0 capabilities must default fs_create_new=false");
    ctrl.register_node(WorkerRegisterRequest {
        node_id: "node-v040".to_string(),
        rpc_url: legacy_wk_url.clone(),
        direct_url: None,
        capabilities: legacy_caps,
        max_sandboxes: 8,
        cache_budget_bytes: 512 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["p1-img".to_string()],
        image_digests: BTreeMap::new(),
    })
    .await
    .unwrap();
    ctrl.upsert_profile(make_profile("legacy-prof", false, 0)).await.unwrap();

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, build_controller_router(Arc::clone(&ctrl))).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    let (st_c, sbx): (u16, SandboxInstance) = post_json(
        format!("{ctrl_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "legacy-prof".to_string(),
            sandbox_type: None,
            name: Some("legacy-sbx".to_string()),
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
    assert_eq!(st_c, 201);

    // 1) `create_new=true` against v0.4.0 worker MUST fail with 409 Conflict and NOT truncate!
    let (st_cn, body_cn): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/write", sbx.id),
        serde_json::to_value(FsWriteRequest {
            path: "/workspace/existing.txt".to_string(),
            content: String::new(),
            encoding: FsContentEncoding::Utf8,
            append: false,
            create_new: true,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_cn, 409, "create_new against v0.4.0 worker must return 409 Conflict, got {body_cn}");
    assert_eq!(
        files.lock().await.get("/workspace/existing.txt").map(String::as_str),
        Some("ORIGINAL_10"),
        "existing file MUST NOT be truncated by legacy worker"
    );
    assert!(seen_ops.lock().await.is_empty(), "controller capability check must block RPC before hitting legacy worker");

    // 2) Defense-in-depth: even if capability flag were bypassed and RPC sent directly with `op="create_new"`,
    //    the v0.4.0 worker rejects it with 400 and preserves `"ORIGINAL_10"`!
    let (st_direct, _): (u16, Value) = post_json(
        format!("{legacy_wk_url}/internal/v1/fs"),
        serde_json::to_value(WorkerFsRpcRequest {
            sandbox_id: sbx.id.clone(),
            rsandbox_id: "sbx_legacy_v040".to_string(),
            lease_epoch: 1,
            op: "create_new".to_string(),
            path: "/workspace/existing.txt".to_string(),
            content: Some(String::new()),
            encoding: FsContentEncoding::Utf8,
            append: false,
            create_new: true,
            recursive: false,
            max_bytes: 0,
            patch_spec: None,
            dry_run: false,
            glob_opts: None,
            grep_opts: None,
            kek_b64: None,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st_direct, 400);
    assert_eq!(
        files.lock().await.get("/workspace/existing.txt").map(String::as_str),
        Some("ORIGINAL_10")
    );

    // 3) Normal overwrite (`create_new=false`) still works cleanly during rolling upgrade!
    let (st_ow, _): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/write", sbx.id),
        serde_json::to_value(FsWriteRequest {
            path: "/workspace/existing.txt".to_string(),
            content: "UPDATED_OK".to_string(),
            encoding: FsContentEncoding::Utf8,
            append: false,
            create_new: false,
            auto_wake: true,
        })
        .unwrap(),
        auth,
    )
    .await;
    assert_eq!(st_ow, 200);
    assert_eq!(
        files.lock().await.get("/workspace/existing.txt").map(String::as_str),
        Some("UPDATED_OK")
    );

    legacy_task.abort();
    ctrl_task.abort();
}

/// R2 P1 #6: Two concurrent background services in the same encrypted sandbox writing distinct
/// files into the writable rootfs (`/opt/left` and `/opt/right`) MUST BOTH survive checkpoint
/// in the persisted `upper.enc` archive.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r2_p1_06_two_encrypted_services_writing_distinct_rootfs_files_preserve_both() {
    let tmp = TempDir::new().unwrap();
    let kek_raw = b"r2-p1-06-enc-upper-merge-kek32!!";
    let kek_b64 = base64::engine::general_purpose::STANDARD.encode(kek_raw);
    let cluster = spawn_test_cluster(&tmp, Some(&kek_b64)).await;
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    let mut prof = make_profile("enc-rw-rootfs", true, 0);
    prof.writable_rootfs = true;
    cluster.ctrl.upsert_profile(prof).await.unwrap();

    let (st, sbx): (u16, SandboxInstance) = post_json(
        format!("{}/v1/sandboxes", cluster.ctrl_url),
        serde_json::to_value(CreateSandboxRequest {
            profile: "enc-rw-rootfs".to_string(),
            sandbox_type: None,
            name: Some("enc-two-rootfs-svcs".to_string()),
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

    for (svc_name, file_path, content, marker) in [
        ("svc-left", "/opt/left", "LEFT_ROOTFS", "LEFT_READY"),
        ("svc-right", "/opt/right", "RIGHT_ROOTFS", "RIGHT_READY"),
    ] {
        let (st_s, svc): (u16, ServiceInfo) = post_json(
            format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
            serde_json::to_value(StartServiceRequest {
                name: svc_name.to_string(),
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    format!("mkdir -p /opt && echo {content} > {file_path} && echo {marker} && sleep 60"),
                ],
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                keychain_keys: None,
                ready_regex: Some(marker.to_string()),
                wait_ready_ms: Some(15_000),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_s, 201, "start {svc_name} failed");
        assert_eq!(svc.status, ServiceStatus::Ready, "svc={svc:?}");
    }

    // Manual checkpoint flushes BOTH services into `upper.enc`!
    let (st_cp, cp_body): (u16, Value) = post_json(
        format!("{}/v1/sandboxes/{}/checkpoint", cluster.ctrl_url, sbx.id),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st_cp, 200, "checkpoint failed: {cp_body}");

    // 1) Independently copy & decrypt persisted local `upper.enc` right after checkpoint!
    let rsbx_id = sbx.rsandbox_id.as_deref().expect("rsandbox_id");
    let sbx_dir = tmp.path().join("worker_home").join("sandboxes").join(rsbx_id);
    let cfg: rsandbox::config::SandboxConfig =
        serde_json::from_slice(&std::fs::read(sbx_dir.join("config.json")).unwrap()).unwrap();
    let kek = rsandbox::crypto::Kek::load_from_sources(None, Some(&kek_b64)).unwrap().unwrap();
    let dek = rsandbox::crypto::Dek::unwrap(cfg.encryption.as_ref().unwrap(), &kek, rsbx_id).unwrap();

    let upper_copy = tmp.path().join("upper_copy.enc");
    let upper_tar = tmp.path().join("upper_copy.tar.gz");
    std::fs::copy(sbx_dir.join("upper.enc"), &upper_copy).unwrap();
    let mut enc_f = std::fs::File::open(&upper_copy).unwrap();
    let mut dec_f = std::fs::File::create(&upper_tar).unwrap();
    rsandbox::crypto::decrypt_stream(
        &dek,
        &rsandbox::crypto::upper_domain_aad(rsbx_id),
        &mut enc_f,
        &mut dec_f,
    )
    .unwrap();
    let upper_unpacked = tmp.path().join("upper_unpacked");
    std::fs::create_dir_all(&upper_unpacked).unwrap();
    let tar_out = std::process::Command::new("tar")
        .arg("-xzf")
        .arg(&upper_tar)
        .arg("-C")
        .arg(&upper_unpacked)
        .output()
        .unwrap();
    assert!(
        tar_out.status.success(),
        "tar unpack of upper.enc failed: {}",
        String::from_utf8_lossy(&tar_out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(upper_unpacked.join("opt/left")).ok().as_deref().map(str::trim),
        Some("LEFT_ROOTFS"),
        "persisted upper.enc missing /opt/left"
    );
    assert_eq!(
        std::fs::read_to_string(upper_unpacked.join("opt/right")).ok().as_deref().map(str::trim),
        Some("RIGHT_ROOTFS"),
        "persisted upper.enc missing /opt/right"
    );

    // 2) Fresh exec inside the sandbox also sees BOTH `/opt/left` and `/opt/right`!
    let (st_ex, ex): (u16, ExecResponse) = post_json(
        format!("{}/v1/sandboxes/{}/exec", cluster.ctrl_url, sbx.id),
        serde_json::to_value(ExecRequest {
            command: vec!["/bin/sh".into(), "-c".into(), "cat /opt/left && cat /opt/right".into()],
            workdir: "/workspace".into(),
            env: BTreeMap::new(),
            extra_mounts: Vec::new(),
            keychain_keys: None,
            timeout_ms: Some(15_000),
            max_output_bytes: None,
            stdin: None,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_ex, 200);
    assert_eq!(ex.exit_code, Some(0), "stderr={}", ex.stderr);
    assert!(ex.stdout.contains("LEFT_ROOTFS"), "stdout={}", ex.stdout);
    assert!(ex.stdout.contains("RIGHT_ROOTFS"), "stdout={}", ex.stdout);

    let _ = delete_json::<Value>(format!("{}/v1/sandboxes/{}/services/svc-left", cluster.ctrl_url, sbx.id), auth.clone()).await;
    let _ = delete_json::<Value>(format!("{}/v1/sandboxes/{}/services/svc-right", cluster.ctrl_url, sbx.id), auth).await;
}

/// R2 P1 #7: A background service in an encrypted sandbox that exits cleanly (`exit 0`, status
/// `Exited`) or fails (`exit 1`, status `Failed`) MUST NOT block subsequent checkpoints with
/// `500 FLUSH_NOW failed or timed out`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r2_p1_07_exited_encrypted_service_does_not_block_subsequent_checkpoints() {
    let tmp = TempDir::new().unwrap();
    let kek_b64 = base64::engine::general_purpose::STANDARD.encode(b"r2-p1-07-exited-svc-enc-kek32!!!");
    let cluster = spawn_test_cluster(&tmp, Some(&kek_b64)).await;
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    cluster.ctrl.upsert_profile(make_profile("enc-exited-svc", true, 0)).await.unwrap();

    let (st, sbx): (u16, SandboxInstance) = post_json(
        format!("{}/v1/sandboxes", cluster.ctrl_url),
        serde_json::to_value(CreateSandboxRequest {
            profile: "enc-exited-svc".to_string(),
            sandbox_type: None,
            name: Some("enc-oneshot".to_string()),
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

    // Start oneshot service that writes a file and exits cleanly with exit code 0.
    let (st_s, _): (u16, ServiceInfo) = post_json(
        format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
        serde_json::to_value(StartServiceRequest {
            name: "oneshot-ok".to_string(),
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo EXITED_OK_PAYLOAD > /workspace/exited_ok.txt".into(),
            ],
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            ready_regex: None,
            wait_ready_ms: None,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_s, 201);

    // Wait until service status transitions to `Exited` (exit_code = 0) — do NOT delete the service!
    let mut exited = false;
    for _ in 0..80 {
        let (st_l, body_l): (u16, Value) = get_json(
            format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
            auth.clone(),
        )
        .await;
        assert_eq!(st_l, 200);
        let svcs: Vec<ServiceInfo> = serde_json::from_value(body_l["services"].clone()).unwrap();
        if svcs.iter().any(|s| s.name == "oneshot-ok" && s.status == ServiceStatus::Exited && s.exit_code == Some(0)) {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(exited, "oneshot-ok service must reach Exited(0)");

    // Two consecutive manual checkpoints MUST BOTH succeed (200 OK)!
    for round in 1..=2 {
        let (st_cp, body_cp): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/checkpoint", cluster.ctrl_url, sbx.id),
            serde_json::json!({}),
            auth.clone(),
        )
        .await;
        assert_eq!(
            st_cp, 200,
            "checkpoint #{round} after exited encrypted service must succeed, got {body_cp}"
        );
    }

    // Verify file written by the exited service is readable and persisted!
    let (st_r, body_r): (u16, Value) = post_json(
        format!("{}/v1/sandboxes/{}/fs/read", cluster.ctrl_url, sbx.id),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/exited_ok.txt".to_string(),
            max_bytes: 4096,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_r, 200);
    assert_eq!(body_r["content"].as_str().map(str::trim), Some("EXITED_OK_PAYLOAD"));

    // Also start a service that exits with code 1 (`Failed`) -> checkpoint MUST STILL succeed!
    let (st_f, _): (u16, ServiceInfo) = post_json(
        format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
        serde_json::to_value(StartServiceRequest {
            name: "oneshot-fail".to_string(),
            command: vec!["/bin/sh".into(), "-c".into(), "exit 1".into()],
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            ready_regex: None,
            wait_ready_ms: None,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_f, 201);
    for _ in 0..80 {
        let (_, body_l): (u16, Value) = get_json(
            format!("{}/v1/sandboxes/{}/services", cluster.ctrl_url, sbx.id),
            auth.clone(),
        )
        .await;
        let svcs: Vec<ServiceInfo> = serde_json::from_value(body_l["services"].clone()).unwrap();
        if svcs.iter().any(|s| s.name == "oneshot-fail" && s.status == ServiceStatus::Failed) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (st_cp3, body_cp3): (u16, Value) = post_json(
        format!("{}/v1/sandboxes/{}/checkpoint", cluster.ctrl_url, sbx.id),
        serde_json::json!({}),
        auth,
    )
    .await;
    assert_eq!(st_cp3, 200, "checkpoint after Failed service must also succeed, got {body_cp3}");
}

/// R2 P1 #12: Persistent Node session async command timeout must terminate the timed-out async
/// continuation so it cannot write `/workspace/late` after timeout, and must never attribute late
/// output to the next command.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r2_p1_12_node_session_async_timeout_kills_late_writes_and_isolates_output() {
    let node_bin = std::path::Path::new("/usr/bin/node");
    assert!(node_bin.is_file(), "/usr/bin/node must be installed in OrbStack Linux");

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    std::fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    let home = tmp.path().join("worker_home");
    std::fs::create_dir_all(&home).unwrap();

    let rootfs = tmp.path().join("node_rootfs");
    build_minimal_linux_rootfs(&rootfs);
    copy_linux_elf_with_libs(node_bin, &rootfs);
    if std::path::Path::new("/usr/share/nodejs").is_dir() {
        let dst_share = rootfs.join("usr/share/nodejs");
        std::fs::create_dir_all(dst_share.parent().unwrap()).unwrap();
        rsandbox::image::import::copy_dir_rootless(std::path::Path::new("/usr/share/nodejs"), &dst_share).unwrap();
    }

    let ctx = rsandbox::config::AppContext {
        home_dir: home.clone(),
        sync_mode: rsandbox::config::SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    import_image(&ctx, "node-img", &rootfs, true, None).unwrap();

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-js-1".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: home,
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
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let ticket_signer = TicketSigner::new("cluster-tok");
    let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_url = format!("http://{}", wk_listener.local_addr().unwrap());
    let wk_task = tokio::spawn(async move {
        let _ = axum::serve(wk_listener, build_worker_router(Arc::clone(&worker), "cluster-tok".into(), ticket_signer)).await;
    });
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl_state"),
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("p1-api-tok".to_string()),
            mcp_token: None,
            cluster_token: "cluster-tok".to_string(),
            node_timeout_secs: 60,
            standalone_direct_url: Some(worker_url.clone()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: Some("ctrl-node-js".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .unwrap();
    let mut prof = make_profile("node-prof", false, 0);
    prof.image = "node-img".to_string();
    ctrl.upsert_profile(prof).await.unwrap();
    ctrl.register_node(WorkerRegisterRequest {
        node_id: "node-js-1".to_string(),
        rpc_url: worker_url,
        direct_url: None,
        capabilities: NodeCapabilities::detect_local(),
        max_sandboxes: 8,
        cache_budget_bytes: 512 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["node-img".to_string()],
        image_digests: BTreeMap::new(),
    })
    .await
    .unwrap();

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, build_controller_router(Arc::clone(&ctrl))).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    let (st_c, sbx): (u16, SandboxInstance) = post_json(
        format!("{ctrl_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "node-prof".to_string(),
            sandbox_type: None,
            name: Some("node-session-box".to_string()),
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
    assert_eq!(st_c, 201);

    let (st_sess, sess): (u16, SessionInfo) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/sessions", sbx.id),
        serde_json::to_value(CreateSessionRequest {
            kind: SessionKind::Node,
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            idle_timeout_secs: Some(120),
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_sess, 201, "create Node session failed");

    let sess_exec = |code: &str, timeout_ms: Option<u64>| {
        let url = format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, sess.session_id);
        let body = serde_json::to_value(SessionExecRequest {
            code: code.to_string(),
            timeout_ms,
            max_output_bytes: None,
            auto_attach_images: false,
            auto_wake: true,
        })
        .unwrap();
        let hdrs = auth.clone();
        async move { post_json::<SessionExecResponse>(url, body, hdrs).await }
    };

    // 1) Normal persistent VM state works across commands
    let (st0, r0) = sess_exec("const baseVal = 41; console.log('init');", Some(5_000)).await;
    assert_eq!(st0, 200);
    assert_eq!(r0.exit_code, 0);
    assert!(r0.stdout.contains("init"), "stdout={}", r0.stdout);

    let (st1, r1) = sess_exec("baseVal + 1", Some(5_000)).await;
    assert_eq!(st1, 200);
    assert_eq!(r1.exit_code, 0);
    assert!(r1.stdout.contains("42"), "persistent VM state failed: stdout={}", r1.stdout);

    // 2) Async command A times out at 100ms; its 300ms delayed callback MUST NOT write `/workspace/late`
    //    and MUST NOT leak `late output A` into subsequent command B!
    let (st_a, res_a) = sess_exec(
        "await new Promise((resolve) => {\n  setTimeout(() => {\n    require('fs').writeFileSync('/workspace/late', 'BAD_LATE_WRITE');\n    console.log('late output A');\n    resolve();\n  }, 300);\n});",
        Some(100),
    )
    .await;
    assert_eq!(st_a, 200);
    assert!(res_a.timed_out, "command A must report timed_out=true, got {res_a:?}");
    assert_eq!(res_a.exit_code, 124, "command A must exit 124, got {res_a:?}");

    // Immediately execute command B, then wait past the original 300ms timer and run command C!
    let (st_b, res_b) = sess_exec("console.log('output B');", Some(5_000)).await;
    assert_eq!(st_b, 200);
    assert_eq!(res_b.exit_code, 0);
    assert!(res_b.stdout.contains("output B"), "stdout={}", res_b.stdout);
    assert!(
        !res_b.stdout.contains("late output A"),
        "command A's late output leaked into command B: {:?}",
        res_b.stdout
    );

    tokio::time::sleep(Duration::from_millis(500)).await;

    let (st_c2, res_c) = sess_exec("console.log('output C');", Some(5_000)).await;
    assert_eq!(st_c2, 200);
    assert_eq!(res_c.exit_code, 0);
    assert!(res_c.stdout.contains("output C"));
    assert!(
        !res_c.stdout.contains("late output A"),
        "command A's late output leaked into command C: {:?}",
        res_c.stdout
    );

    // `/workspace/late` MUST NOT exist!
    let (st_late, body_late): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/read", sbx.id),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/late".to_string(),
            max_bytes: 1024,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(
        st_late, 404,
        "timed-out async command A must NOT write /workspace/late, got status={st_late} body={body_late}"
    );

    // 3) Even without a timeout, a fire-and-forget timer scheduled by command D MUST NOT attribute
    //    its console.log output to subsequent command E (AsyncLocalStorage isolation)!
    let (st_d, res_d) = sess_exec(
        "setTimeout(() => console.log('late bg D'), 80); console.log('sync D');",
        Some(5_000),
    )
    .await;
    assert_eq!(st_d, 200);
    assert!(res_d.stdout.contains("sync D"));

    let (st_e, res_e) = sess_exec(
        "await new Promise((r) => setTimeout(r, 250)); console.log('output E');",
        Some(5_000),
    )
    .await;
    assert_eq!(st_e, 200);
    assert!(res_e.stdout.contains("output E"), "stdout={}", res_e.stdout);
    assert!(
        !res_e.stdout.contains("late bg D"),
        "background timer from command D leaked into command E: {:?}",
        res_e.stdout
    );

    let _ = delete_json::<Value>(format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}", sbx.id, sess.session_id), auth).await;
    wk_task.abort();
    ctrl_task.abort();
}

/// R3 P1-3: Migrating a sandbox from a newer worker (which writes versioned `blob_gens` object
/// keys) back to a legacy v0.4.0 worker MUST fail in preflight (409 Conflict) BEFORE stopping
/// the source sandbox, leaving the live sandbox Running and readable on the newer worker.
#[tokio::test]
async fn r3_p1_03_migrate_from_new_worker_to_v040_legacy_worker_fails_preflight_without_disrupting_service() {
    use axum::{Json, Router, http::StatusCode, routing::post};
    use std::sync::atomic::{AtomicUsize, Ordering};

    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let kek_b64 = encrypted
            .then(|| base64::engine::general_purpose::STANDARD.encode(b"r3-p1-03-mig-compat-kek-32byte!!"));
        let cluster = spawn_test_cluster(&tmp, kek_b64.as_deref()).await;
        let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

        // Simulated v0.4.0 legacy worker: rejects versioned manifests with 502 (just like real v0.4.0!)
        let legacy_wake_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&legacy_wake_hits);
        let legacy_router = Router::new().route(
            "/internal/v2/wake",
            post(move |Json(_req): Json<WorkerWakeRequest>| {
                let hits = Arc::clone(&hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::BAD_GATEWAY,
                        Json(serde_json::json!({ "error": { "code": "WORKER_UNAVAILABLE", "message": "v0.4.0 missing unversioned blob" } })),
                    )
                }
            }),
        );
        let legacy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let legacy_url = format!("http://{}", legacy_listener.local_addr().unwrap());
        let legacy_task = tokio::spawn(async move {
            let _ = axum::serve(legacy_listener, legacy_router).await;
        });

        // Register v0.4.0 worker via exact v0.4.0 JSON payload (omits `fs_create_new` & `versioned_object_blobs`).
        let legacy_caps: NodeCapabilities = serde_json::from_value(serde_json::json!({
            "worker_protocol": 2,
            "os": "linux",
            "arch": "aarch64",
            "linux_namespaces": true,
            "rootless_overlay": true,
            "cgroup_v2": false,
            "cgroup_controllers": []
        }))
        .unwrap();
        assert!(!legacy_caps.versioned_object_blobs);
        cluster
            .ctrl
            .register_node(WorkerRegisterRequest {
                node_id: "node-v040-legacy".to_string(),
                rpc_url: legacy_url,
                direct_url: None,
                capabilities: legacy_caps,
                max_sandboxes: 8,
                cache_budget_bytes: 512 * 1024 * 1024,
                labels: BTreeMap::new(),
                images: vec!["p1-img".to_string()],
                image_digests: BTreeMap::new(),
            })
            .await
            .unwrap();

        let prof_name = if encrypted { "mig-enc-prof" } else { "mig-plain-prof" };
        cluster.ctrl.upsert_profile(make_profile(prof_name, encrypted, 0)).await.unwrap();

        // Create sandbox explicitly on the newer worker `node-p1-1`, write data, and checkpoint.
        let (st_c, sbx): (u16, SandboxInstance) = post_json(
            format!("{}/v1/sandboxes", cluster.ctrl_url),
            serde_json::to_value(CreateSandboxRequest {
                profile: prof_name.to_string(),
                sandbox_type: None,
                name: Some(format!("mig-new-{encrypted}")),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: false,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_c, 201);

        let (st_st, started): (u16, SandboxInstance) = post_json(
            format!("{}/v1/sandboxes/{}/start", cluster.ctrl_url, sbx.id),
            serde_json::json!({ "target_node": "node-p1-1" }),
            auth.clone(),
        )
        .await;
        assert_eq!(st_st, 200);
        assert_eq!(started.assigned_node.as_deref(), Some("node-p1-1"));
        assert!(started.requires_versioned_blobs, "encrypted={encrypted}: starting on new worker must mark requires_versioned_blobs");

        let (st_w, _): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/write", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/live.txt".to_string(),
                content: "STILL_SERVING_OK".to_string(),
                encoding: FsContentEncoding::Utf8,
                append: false,
                create_new: true,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_w, 200);

        let (st_cp, _): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/checkpoint", cluster.ctrl_url, sbx.id),
            serde_json::json!({}),
            auth.clone(),
        )
        .await;
        assert_eq!(st_cp, 200);

        // 1) Explicit migration to `node-v040-legacy` MUST fail in preflight with 409 Conflict!
        let (st_mig, body_mig): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/migrate", cluster.ctrl_url, sbx.id),
            serde_json::to_value(MigrateSandboxRequest {
                target_node: Some("node-v040-legacy".to_string()),
                grace_ms: 2_000,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_mig, 409, "encrypted={encrypted}: migrate to v0.4.0 must fail 409 preflight, got {body_mig}");
        assert_eq!(legacy_wake_hits.load(Ordering::SeqCst), 0, "legacy worker must never be called");

        // 2) Auto-selected migration (only other node is `node-v040-legacy`) MUST also fail preflight!
        let (st_auto, _): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/migrate", cluster.ctrl_url, sbx.id),
            serde_json::to_value(MigrateSandboxRequest {
                target_node: None,
                grace_ms: 2_000,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert!(st_auto >= 400 && st_auto != 502, "auto-migrate must fail preflight cleanly, got {st_auto}");
        assert_eq!(legacy_wake_hits.load(Ordering::SeqCst), 0);

        // 3) Source sandbox MUST remain Running on `node-p1-1` and serve normal reads uninterrupted!
        let cur = cluster.ctrl.get_sandbox(&sbx.id).await.unwrap();
        assert_eq!(cur.state, SandboxState::Running, "encrypted={encrypted}: sandbox must stay Running");
        assert_eq!(cur.assigned_node.as_deref(), Some("node-p1-1"));

        let (st_r, body_r): (u16, Value) = post_json(
            format!("{}/v1/sandboxes/{}/fs/read", cluster.ctrl_url, sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/live.txt".to_string(),
                max_bytes: 1024,
                auto_wake: false,
            })
            .unwrap(),
            auth,
        )
        .await;
        assert_eq!(st_r, 200, "encrypted={encrypted}: live read after rejected migration failed: {body_r}");
        assert_eq!(body_r["content"].as_str(), Some("STILL_SERVING_OK"));

        legacy_task.abort();
    }
}

/// R3 P1-9: Persistent Python session timeout MUST kill the inner process group so background
/// `threading.Timer` callbacks cannot write `/workspace/late` after timeout or leak `late A`
/// into the next command's stdout; non-timed-out background timers must also not leak output.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r3_p1_09_python_session_timeout_kills_background_timer_and_isolates_output() {
    let py_bin = std::path::Path::new("/usr/bin/python3");
    assert!(py_bin.is_file(), "/usr/bin/python3 must be installed in OrbStack Linux");

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    std::fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    let home = tmp.path().join("worker_home");
    std::fs::create_dir_all(&home).unwrap();

    let rootfs = tmp.path().join("py_rootfs");
    build_minimal_linux_rootfs(&rootfs);
    copy_linux_elf_with_libs(py_bin, &rootfs);
    // Copy Python 3 stdlib (e.g. /usr/lib/python3.13)
    if let Ok(rd) = std::fs::read_dir("/usr/lib") {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("python3.") && entry.path().is_dir() {
                let dst = rootfs.join("usr/lib").join(&name);
                std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                rsandbox::image::import::copy_dir_rootless(&entry.path(), &dst).unwrap();
            }
        }
    }

    let ctx = rsandbox::config::AppContext {
        home_dir: home.clone(),
        sync_mode: rsandbox::config::SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    import_image(&ctx, "py-img", &rootfs, true, None).unwrap();

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-py-1".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: home,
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
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let ticket_signer = TicketSigner::new("cluster-tok");
    let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_url = format!("http://{}", wk_listener.local_addr().unwrap());
    let wk_task = tokio::spawn(async move {
        let _ = axum::serve(wk_listener, build_worker_router(Arc::clone(&worker), "cluster-tok".into(), ticket_signer)).await;
    });
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl_state"),
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("p1-api-tok".to_string()),
            mcp_token: None,
            cluster_token: "cluster-tok".to_string(),
            node_timeout_secs: 60,
            standalone_direct_url: Some(worker_url.clone()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: Some("ctrl-py".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .unwrap();
    let mut prof = make_profile("py-prof", false, 0);
    prof.image = "py-img".to_string();
    ctrl.upsert_profile(prof).await.unwrap();
    ctrl.register_node(WorkerRegisterRequest {
        node_id: "node-py-1".to_string(),
        rpc_url: worker_url,
        direct_url: None,
        capabilities: NodeCapabilities::detect_local(),
        max_sandboxes: 8,
        cache_budget_bytes: 512 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["py-img".to_string()],
        image_digests: BTreeMap::new(),
    })
    .await
    .unwrap();

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, build_controller_router(Arc::clone(&ctrl))).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    let (st_c, sbx): (u16, SandboxInstance) = post_json(
        format!("{ctrl_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "py-prof".to_string(),
            sandbox_type: None,
            name: Some("py-session-box".to_string()),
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
    assert_eq!(st_c, 201);

    let (st_sess, sess): (u16, SessionInfo) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/sessions", sbx.id),
        serde_json::to_value(CreateSessionRequest {
            kind: SessionKind::Python,
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            idle_timeout_secs: Some(120),
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_sess, 201, "create Python session failed");

    let sess_exec = |code: &str, timeout_ms: Option<u64>| {
        let url = format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, sess.session_id);
        let body = serde_json::to_value(SessionExecRequest {
            code: code.to_string(),
            timeout_ms,
            max_output_bytes: None,
            auto_attach_images: false,
            auto_wake: true,
        })
        .unwrap();
        let hdrs = auth.clone();
        async move { post_json::<SessionExecResponse>(url, body, hdrs).await }
    };

    // 1) Normal persistent namespace works across commands
    let (st0, r0) = sess_exec("x = 40\nprint('init')", Some(5_000)).await;
    assert_eq!(st0, 200);
    assert_eq!(r0.exit_code, 0);
    assert!(r0.stdout.contains("init"));

    let (st1, r1) = sess_exec("x + 2", Some(5_000)).await;
    assert_eq!(st1, 200);
    assert_eq!(r1.exit_code, 0);
    assert!(r1.stdout.contains("42"), "persistent Python state failed: {:?}", r1.stdout);

    // 2) Command A starts a `threading.Timer` and times out at 100ms -> MUST kill the timer so
    //    `/workspace/late` is NEVER written and `late A` NEVER leaks into Command B!
    let (st_a, res_a) = sess_exec(
        "import threading, time\ndef late():\n    open('/workspace/late', 'w').write('LATE_PY')\n    print('late A', flush=True)\nthreading.Timer(0.25, late).start()\ntime.sleep(5)\n",
        Some(100),
    )
    .await;
    assert_eq!(st_a, 200);
    assert!(res_a.timed_out, "command A must report timed_out=true, got {res_a:?}");
    assert_eq!(res_a.exit_code, 124, "command A must exit 124, got {res_a:?}");

    let (st_b, res_b) = sess_exec("print('only B')", Some(5_000)).await;
    assert_eq!(st_b, 200);
    assert_eq!(res_b.exit_code, 0);
    assert_eq!(res_b.stdout, "only B\n", "command B stdout must not contain late A: {:?}", res_b.stdout);

    tokio::time::sleep(Duration::from_millis(450)).await;

    let (st_c2, res_c) = sess_exec("print('only C')", Some(5_000)).await;
    assert_eq!(st_c2, 200);
    assert_eq!(res_c.stdout, "only C\n", "command C stdout must not contain late A: {:?}", res_c.stdout);

    let (st_late, body_late): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/read", sbx.id),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/late".to_string(),
            max_bytes: 1024,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(
        st_late, 404,
        "timed-out Python timer MUST NOT write /workspace/late, got status={st_late} body={body_late}"
    );

    // 3) Even without a timeout, a fire-and-forget `threading.Timer` from command D MUST NOT
    //    leak its stdout into subsequent command E!
    let (st_d, res_d) = sess_exec(
        "import threading\nthreading.Timer(0.08, lambda: print('late bg D', flush=True)).start()\nprint('sync D')",
        Some(5_000),
    )
    .await;
    assert_eq!(st_d, 200);
    assert_eq!(res_d.stdout, "sync D\n");

    let (st_e, res_e) = sess_exec("import time\ntime.sleep(0.25)\nprint('only E')", Some(5_000)).await;
    assert_eq!(st_e, 200);
    assert_eq!(
        res_e.stdout, "only E\n",
        "background timer from command D leaked into command E: {:?}",
        res_e.stdout
    );

    let _ = delete_json::<Value>(format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}", sbx.id, sess.session_id), auth).await;
    wk_task.abort();
    ctrl_task.abort();
}

/// Round 4 P1-5: Restoring a snapshot on a live sandbox (plaintext AND encrypted) MUST invalidate
/// existing persistent sessions so they never remain bound to the pre-restore unlinked workspace
/// directory (and encrypted sessions never flush stale tmpfs back over the restored snapshot).
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r4_p1_05_snapshot_restore_invalidates_existing_sessions_so_workspace_never_diverges() {
    let Some(py_bin) = ["/usr/bin/python3", "/bin/python3"].iter().map(std::path::Path::new).find(|p| p.is_file()) else {
        panic!("python3 binary required on OrbStack Linux for P1-5 test");
    };

    for encrypted in [false, true] {
        let tmp = TempDir::new().unwrap();
        let bucket = tmp.path().join("bucket");
        let store_url = format!("file://{}", bucket.display());
        let home = tmp.path().join("wk_home");
        std::fs::create_dir_all(&home).unwrap();

        let rootfs = tmp.path().join("py_rootfs");
        build_minimal_linux_rootfs(&rootfs);
        copy_linux_elf_with_libs(py_bin, &rootfs);
        if let Ok(rd) = std::fs::read_dir("/usr/lib") {
            for entry in rd.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with("python3.") && entry.path().is_dir() {
                    let dst = rootfs.join("usr/lib").join(&name);
                    std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                    rsandbox::image::import::copy_dir_rootless(&entry.path(), &dst).unwrap();
                }
            }
        }
        let ctx = rsandbox::config::AppContext {
            home_dir: home.clone(),
            sync_mode: rsandbox::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        import_image(&ctx, "py-snap-img", &rootfs, true, None).unwrap();

        let worker = Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: "node-snap-sess".to_string(),
                rsandbox_bin: bin_path("rsandbox"),
                home_dir: home,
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
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Off,
            })
            .unwrap(),
        );
        let ticket_signer = TicketSigner::new("cluster-tok");
        let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let worker_url = format!("http://{}", wk_listener.local_addr().unwrap());
        let wk_task = tokio::spawn(async move {
            let _ = axum::serve(wk_listener, build_worker_router(Arc::clone(&worker), "cluster-tok".into(), ticket_signer)).await;
        });

        let master_key_b64 = encrypted.then(|| base64::engine::general_purpose::STANDARD.encode(b"r4-p1-05-enc-snap-session-key!!0"));
        let kms = Arc::new(LocalKeyProvider::from_sources(None, master_key_b64.as_deref()).unwrap());
        let ctrl = ControllerEngine::new(
            ControllerConfig {
                state_dir: tmp.path().join("ctrl_state"),
                store_url: Some(store_url),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
                api_token: Some("p1-api-tok".to_string()),
                mcp_token: None,
                cluster_token: "cluster-tok".to_string(),
                node_timeout_secs: 60,
                standalone_direct_url: Some(worker_url.clone()),
                max_running_sandboxes: None,
                default_idle_ttl_secs: None,
                database_url: None,
                db_max_connections: 8,
                controller_id: Some("ctrl-snap-sess".to_string()),
                controller_lease_ttl_secs: 6,
            },
            kms,
            None,
        )
        .unwrap();
        let mut prof = make_profile("py-snap-prof", encrypted, 0);
        prof.image = "py-snap-img".to_string();
        ctrl.upsert_profile(prof).await.unwrap();
        ctrl.register_node(WorkerRegisterRequest {
            node_id: "node-snap-sess".to_string(),
            rpc_url: worker_url,
            direct_url: None,
            capabilities: NodeCapabilities::detect_local(),
            max_sandboxes: 8,
            cache_budget_bytes: 512 * 1024 * 1024,
            labels: BTreeMap::new(),
            images: vec!["py-snap-img".to_string()],
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

        let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
        let ctrl_task = tokio::spawn(async move {
            let _ = axum::serve(ctrl_listener, build_controller_router(Arc::clone(&ctrl))).await;
        });
        let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

        let (st_c, sbx): (u16, SandboxInstance) = post_json(
            format!("{ctrl_url}/v1/sandboxes"),
            serde_json::to_value(CreateSandboxRequest {
                profile: "py-snap-prof".to_string(),
                sandbox_type: None,
                name: Some(format!("snap-sess-{encrypted}")),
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
        assert_eq!(st_c, 201);

        // Write `/workspace/marker = snap-v1` and snapshot `v1`
        let (st_w1, _): (u16, Value) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/fs/write", sbx.id),
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/marker".to_string(),
                content: "snap-v1".to_string(),
                encoding: FsContentEncoding::Utf8,
                append: false,
                create_new: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_w1, 200);

        let (st_snap, _): (u16, Value) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/snapshots", sbx.id),
            serde_json::json!({ "name": "v1" }),
            auth.clone(),
        )
        .await;
        assert_eq!(st_snap, 201);

        // Keep a live Python session across mutation and restore
        let (st_s1, sess1): (u16, SessionInfo) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions", sbx.id),
            serde_json::to_value(CreateSessionRequest {
                kind: SessionKind::Python,
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                keychain_keys: None,
                idle_timeout_secs: Some(120),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_s1, 201);

        // Mutate `/workspace/marker` inside the session so encrypted session tmpfs is also dirty
        let (st_mut, r_mut): (u16, SessionExecResponse) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, sess1.session_id),
            serde_json::to_value(SessionExecRequest {
                code: "open('/workspace/marker', 'w').write('after-v2'); print('mutated')".to_string(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_mut, 200);
        assert_eq!(r_mut.exit_code, 0);

        // Restore snapshot `v1`
        let (st_res, body_res): (u16, Value) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/snapshots/v1/restore", sbx.id),
            serde_json::json!({}),
            auth.clone(),
        )
        .await;
        assert_eq!(st_res, 200, "snapshot restore failed (encrypted={encrypted}): {body_res}");

        // 1) File API MUST read `snap-v1` (even on encrypted, stale session MUST NOT overwrite!)
        let (st_r, body_r): (u16, Value) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/fs/read", sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/marker".to_string(),
                max_bytes: 1024,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_r, 200);
        assert_eq!(body_r["content"], "snap-v1", "File API mismatch after restore (encrypted={encrypted})");

        // 2) Old session MUST be invalidated (404), NEVER silently read empty dir / FileNotFoundError!
        let (st_old, body_old): (u16, Value) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, sess1.session_id),
            serde_json::to_value(SessionExecRequest {
                code: "import os; print(os.listdir('/workspace'))".to_string(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(
            st_old, 404,
            "pre-restore session must be closed/invalidated after snapshot restore (encrypted={encrypted}), got status={st_old} body={body_old}"
        );

        // 3) New session immediately sees the exact restored `/workspace/marker == snap-v1`!
        let (st_s2, sess2): (u16, SessionInfo) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions", sbx.id),
            serde_json::to_value(CreateSessionRequest {
                kind: SessionKind::Python,
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                keychain_keys: None,
                idle_timeout_secs: Some(120),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_s2, 201);
        let (st_e2, r_e2): (u16, SessionExecResponse) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, sess2.session_id),
            serde_json::to_value(SessionExecRequest {
                code: "print(open('/workspace/marker').read())".to_string(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_e2, 200);
        assert_eq!(r_e2.stdout, "snap-v1\n");

        let _ = delete_json::<Value>(format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}", sbx.id, sess2.session_id), auth).await;
        wk_task.abort();
        ctrl_task.abort();
    }
}

/// Round 4 P1-6: Forking a hibernated new-format parent when its original worker is drained MUST
/// skip Ready legacy (v0.4.0) workers and schedule onto a compatible new worker (`versioned_object_blobs`).
#[tokio::test]
async fn r4_p1_06_mixed_version_fork_skips_legacy_worker_and_uses_compatible_new_worker() {
    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store_url = format!("file://{}", bucket.display());
    let rootfs = tmp.path().join("img_rootfs");
    build_minimal_linux_rootfs(&rootfs);

    let spawn_real_worker = |node_id: &str, home_sub: &str| {
        let home = tmp.path().join(home_sub);
        std::fs::create_dir_all(&home).unwrap();
        let ctx = rsandbox::config::AppContext {
            home_dir: home.clone(),
            sync_mode: rsandbox::config::SyncMode::Off,
            object_store_cfg: None,
            master_kek: None,
        };
        import_image(&ctx, "p1-img", &rootfs, true, None).unwrap();
        let wk = Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: node_id.to_string(),
                rsandbox_bin: bin_path("rsandbox"),
                home_dir: home,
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
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Off,
            })
            .unwrap(),
        );
        async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let signer = TicketSigner::new("cluster-tok");
            let task = tokio::spawn(async move {
                let _ = axum::serve(listener, build_worker_router(Arc::clone(&wk), "cluster-tok".into(), signer)).await;
            });
            (url, task)
        }
    };

    // Worker B (initial host for parent) and Worker C (compatible new worker)
    let (url_b, task_b) = spawn_real_worker("node-b-orig", "wk_b").await;
    let (url_c, task_c) = spawn_real_worker("node-c-new", "wk_c").await;

    // Legacy v0.4.0 mock worker A (`node-a-legacy` sorts before `node-c-new`!) that fails if ever hit
    let legacy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let legacy_hits_bg = Arc::clone(&legacy_hits);
    let legacy_router = axum::Router::new().fallback(move || {
        let hits = Arc::clone(&legacy_hits_bg);
        async move {
            hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (
                axum::http::StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({ "error": { "code": "OBJECT_STORE_ERROR", "message": "remote config.json missing" } })),
            )
        }
    });
    let leg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url_a = format!("http://{}", leg_listener.local_addr().unwrap());
    let task_a = tokio::spawn(async move {
        let _ = axum::serve(leg_listener, legacy_router).await;
    });

    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl_state"),
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("p1-api-tok".to_string()),
            mcp_token: None,
            cluster_token: "cluster-tok".to_string(),
            node_timeout_secs: 60,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: Some("ctrl-mixed-fork".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .unwrap();
    ctrl.upsert_profile(make_profile("mixed-prof", false, 0)).await.unwrap();

    // Register Worker B first so parent runs and pushes versioned blobs on Worker B
    ctrl.register_node(WorkerRegisterRequest {
        node_id: "node-b-orig".to_string(),
        rpc_url: url_b,
        direct_url: None,
        capabilities: NodeCapabilities::detect_local(),
        max_sandboxes: 8,
        cache_budget_bytes: 512 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["p1-img".to_string()],
        image_digests: BTreeMap::new(),
    })
    .await
    .unwrap();

    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_ref = Arc::clone(&ctrl);
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, build_controller_router(ctrl)).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    // Create parent on Worker B, write data, and hibernate it to push versioned blobs
    let (st_p, parent): (u16, SandboxInstance) = post_json(
        format!("{ctrl_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "mixed-prof".to_string(),
            sandbox_type: None,
            name: Some("mixed-parent".to_string()),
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
    assert_eq!(st_p, 201);
    assert_eq!(parent.assigned_node.as_deref(), Some("node-b-orig"));

    let (st_w, _): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/write", parent.id),
        serde_json::to_value(FsWriteRequest {
            path: "/workspace/parent.txt".to_string(),
            content: "parent-versioned-data".to_string(),
            encoding: FsContentEncoding::Utf8,
            append: false,
            create_new: false,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_w, 200);

    let (st_hib, _): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/shutdown", parent.id),
        serde_json::json!({ "mode": "hibernate" }),
        auth.clone(),
    )
    .await;
    assert_eq!(st_hib, 200);

    // Drain Worker B, then register BOTH Legacy Worker A (`node-a-legacy`) AND New Worker C (`node-c-new`)
    let (st_dr, _): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/nodes/node-b-orig/drain"),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st_dr, 200);

    let mut legacy_caps = NodeCapabilities::detect_local();
    legacy_caps.versioned_object_blobs = false;
    legacy_caps.fs_create_new = false;
    ctrl_ref
        .register_node(WorkerRegisterRequest {
            node_id: "node-a-legacy".to_string(),
            rpc_url: url_a,
            direct_url: None,
            capabilities: legacy_caps,
            max_sandboxes: 8,
            cache_budget_bytes: 512 * 1024 * 1024,
            labels: BTreeMap::new(),
            images: vec!["p1-img".to_string()],
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

    ctrl_ref
        .register_node(WorkerRegisterRequest {
            node_id: "node-c-new".to_string(),
            rpc_url: url_c,
            direct_url: None,
            capabilities: NodeCapabilities::detect_local(),
            max_sandboxes: 8,
            cache_budget_bytes: 512 * 1024 * 1024,
            labels: BTreeMap::new(),
            images: vec!["p1-img".to_string()],
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

    // Fork hibernated parent: MUST skip `node-a-legacy`, place onto `node-c-new`, and copy parent data!
    let (st_fk, child): (u16, SandboxInstance) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fork", parent.id),
        serde_json::json!({ "name": "mixed-child", "start": true }),
        auth.clone(),
    )
    .await;
    assert_eq!(st_fk, 201, "mixed-version fork must succeed on compatible worker C");
    assert_eq!(child.assigned_node.as_deref(), Some("node-c-new"));
    assert_eq!(
        legacy_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "legacy worker A must NEVER be called for a versioned-blob parent fork"
    );

    let (st_rd, body_rd): (u16, Value) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/read", child.id),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/parent.txt".to_string(),
            max_bytes: 1024,
            auto_wake: true,
        })
        .unwrap(),
        auth,
    )
    .await;
    assert_eq!(st_rd, 200);
    assert_eq!(body_rd["content"], "parent-versioned-data");

    task_a.abort();
    task_b.abort();
    task_c.abort();
    ctrl_task.abort();
}

/// Round 4 P1-10: Synchronously exiting child subprocess stdout/stderr in Python (and Node) sessions
/// MUST be fully drained into Command A's response BEFORE `done` and NEVER leak into Command B.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn r4_p1_10_python_and_node_subprocess_output_does_not_leak_to_next_command() {
    let Some(py_bin) = ["/usr/bin/python3", "/bin/python3"].iter().map(std::path::Path::new).find(|p| p.is_file()) else {
        panic!("python3 binary required on OrbStack Linux for P1-10 test");
    };
    let node_bin = ["/usr/bin/node", "/usr/local/bin/node"].iter().map(std::path::Path::new).find(|p| p.is_file());

    let tmp = TempDir::new().unwrap();
    let bucket = tmp.path().join("bucket");
    let store_url = format!("file://{}", bucket.display());
    let home = tmp.path().join("wk_home");
    std::fs::create_dir_all(&home).unwrap();

    let rootfs = tmp.path().join("repl_rootfs");
    build_minimal_linux_rootfs(&rootfs);
    copy_linux_elf_with_libs(py_bin, &rootfs);
    if let Some(nb) = node_bin {
        copy_linux_elf_with_libs(nb, &rootfs);
        if std::path::Path::new("/usr/share/nodejs").is_dir() {
            let dst_share = rootfs.join("usr/share/nodejs");
            std::fs::create_dir_all(dst_share.parent().unwrap()).unwrap();
            rsandbox::image::import::copy_dir_rootless(std::path::Path::new("/usr/share/nodejs"), &dst_share).unwrap();
        }
    }
    if let Ok(rd) = std::fs::read_dir("/usr/lib") {
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("python3.") && entry.path().is_dir() {
                let dst = rootfs.join("usr/lib").join(&name);
                std::fs::create_dir_all(dst.parent().unwrap()).unwrap();
                rsandbox::image::import::copy_dir_rootless(&entry.path(), &dst).unwrap();
            }
        }
    }
    let ctx = rsandbox::config::AppContext {
        home_dir: home.clone(),
        sync_mode: rsandbox::config::SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    import_image(&ctx, "repl-img", &rootfs, true, None).unwrap();

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-repl".to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: home,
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
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let ticket_signer = TicketSigner::new("cluster-tok");
    let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_url = format!("http://{}", wk_listener.local_addr().unwrap());
    let wk_task = tokio::spawn(async move {
        let _ = axum::serve(wk_listener, build_worker_router(Arc::clone(&worker), "cluster-tok".into(), ticket_signer)).await;
    });
    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: tmp.path().join("ctrl_state"),
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("p1-api-tok".to_string()),
            mcp_token: None,
            cluster_token: "cluster-tok".to_string(),
            node_timeout_secs: 60,
            standalone_direct_url: Some(worker_url.clone()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: Some("ctrl-repl".to_string()),
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .unwrap();
    let mut prof = make_profile("repl-prof", false, 0);
    prof.image = "repl-img".to_string();
    ctrl.upsert_profile(prof).await.unwrap();
    ctrl.register_node(WorkerRegisterRequest {
        node_id: "node-repl".to_string(),
        rpc_url: worker_url,
        direct_url: None,
        capabilities: NodeCapabilities::detect_local(),
        max_sandboxes: 8,
        cache_budget_bytes: 512 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["repl-img".to_string()],
        image_digests: BTreeMap::new(),
    })
    .await
    .unwrap();
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_task = tokio::spawn(async move {
        let _ = axum::serve(ctrl_listener, build_controller_router(Arc::clone(&ctrl))).await;
    });
    let auth = vec![("Authorization".to_string(), "Bearer p1-api-tok".to_string())];

    let (st_c, sbx): (u16, SandboxInstance) = post_json(
        format!("{ctrl_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "repl-prof".to_string(),
            sandbox_type: None,
            name: Some("repl-subproc".to_string()),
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
    assert_eq!(st_c, 201);

    // --- 1) Python session: short subprocess stdout & stderr MUST belong to Command A, never B ---
    let (st_py, py_sess): (u16, SessionInfo) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/sessions", sbx.id),
        serde_json::to_value(CreateSessionRequest {
            kind: SessionKind::Python,
            workdir: "/workspace".to_string(),
            env: BTreeMap::new(),
            keychain_keys: None,
            idle_timeout_secs: Some(120),
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_py, 201);

    let (st_a, res_a): (u16, SessionExecResponse) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, py_sess.session_id),
        serde_json::to_value(SessionExecRequest {
            code: "import subprocess\n_ = subprocess.run(['/bin/sh', '-c', 'echo from_command_A && echo err_from_A >&2'], check=True)".to_string(),
            timeout_ms: Some(5_000),
            max_output_bytes: None,
            auto_attach_images: false,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_a, 200);
    assert_eq!(res_a.exit_code, 0);
    assert_eq!(res_a.stdout, "from_command_A\n", "Python Command A missed subprocess stdout: {:?}", res_a.stdout);
    assert_eq!(res_a.stderr, "err_from_A\n", "Python Command A missed subprocess stderr: {:?}", res_a.stderr);

    let (st_b, res_b): (u16, SessionExecResponse) = post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, py_sess.session_id),
        serde_json::to_value(SessionExecRequest {
            code: "import os\n_ = os.write(1, b'B' * 4096)\n".to_string(),
            timeout_ms: Some(5_000),
            max_output_bytes: None,
            auto_attach_images: false,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_b, 200);
    assert_eq!(res_b.exit_code, 0);
    assert!(
        !res_b.stdout.contains("from_command_A") && res_b.stdout == "B".repeat(4096),
        "Python Command B stdout polluted by Command A: prefix={:?} len={}",
        &res_b.stdout[..res_b.stdout.len().min(64)],
        res_b.stdout.len()
    );
    assert!(res_b.stderr.is_empty(), "Python Command B stderr polluted: {:?}", res_b.stderr);
    let _ = delete_json::<Value>(format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}", sbx.id, py_sess.session_id), auth.clone()).await;

    // --- 2) Node session (if node is installed): same guarantee for stdio: 'inherit' child ---
    if node_bin.is_some() {
        let (st_nd, nd_sess): (u16, SessionInfo) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions", sbx.id),
            serde_json::to_value(CreateSessionRequest {
                kind: SessionKind::Node,
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                keychain_keys: None,
                idle_timeout_secs: Some(120),
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_nd, 201);
        let (st_na, res_na): (u16, SessionExecResponse) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, nd_sess.session_id),
            serde_json::to_value(SessionExecRequest {
                code: "require('child_process').execFileSync('/bin/sh', ['-c', 'echo from_node_A && echo err_node_A >&2'], { stdio: 'inherit' }); undefined".to_string(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_na, 200);
        assert_eq!(res_na.exit_code, 0);
        assert_eq!(res_na.stdout, "from_node_A\n", "Node Command A missed child stdout: {:?}", res_na.stdout);
        assert_eq!(res_na.stderr, "err_node_A\n", "Node Command A missed child stderr: {:?}", res_na.stderr);

        let (st_nb, res_nb): (u16, SessionExecResponse) = post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}/exec", sbx.id, nd_sess.session_id),
            serde_json::to_value(SessionExecRequest {
                code: "require('fs').writeSync(1, 'N'.repeat(4096)); undefined".to_string(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_nb, 200);
        assert_eq!(res_nb.stdout, "N".repeat(4096));
        assert!(res_nb.stderr.is_empty());
        let _ = delete_json::<Value>(format!("{ctrl_url}/v1/sandboxes/{}/sessions/{}", sbx.id, nd_sess.session_id), auth).await;
    }

    wk_task.abort();
    ctrl_task.abort();
}
