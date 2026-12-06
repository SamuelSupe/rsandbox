use rsandbox::config::{NetworkPolicy, ResourceLimits, StorageDriverKind};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::local_bucket::LocalBucketStore;
use rsandbox_orch::api::{build_controller_router, build_worker_router};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    CreateSandboxRequest, FsReadRequest, FsWriteRequest, LeaseTicketRequest, LeaseTicketResponse,
    MetricsSnapshot, NodeRecord, NodeState, SandboxInstance, SandboxProfile, SandboxState,
    ShutdownMode, ShutdownSandboxRequest, SyncStrategy, VolumeKind, VolumeMountRequest,
    WorkerRegisterRequest,
};
#[cfg(target_os = "linux")]
use rsandbox_orch::model::{ExecRequest, ExecStreamEvent};
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

fn rsandbox_bin() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    // target/debug/deps/<test> -> target/debug/rsandbox
    let target_dir = exe.parent().unwrap().parent().unwrap();
    let candidate = target_dir.join("rsandbox");
    assert!(
        candidate.is_file(),
        "expected rsandbox binary at {} (run `cargo build --workspace` or `cargo test --workspace`)",
        candidate.display()
    );
    candidate
}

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
            "/bin/sleep",
            "/bin/touch",
            "/usr/bin/sleep",
            "/usr/bin/touch",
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

    let out = Command::new(rsandbox_bin())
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

fn make_profile(name: &str, image: &str, encrypted: bool, idle_ttl_secs: u64, min_warm: usize) -> SandboxProfile {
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
        idle_ttl_secs,
        min_warm_pool: min_warm,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    }
}

async fn http_post_json<T: serde::de::DeserializeOwned + Send + 'static>(
    url: String,
    body: Value,
    headers: Vec<(String, String)>,
) -> (u16, T) {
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
                let txt = resp.into_string().unwrap();
                let parsed: T = serde_json::from_str(&txt)
                    .unwrap_or_else(|e| panic!("parse failed for {url} ({status}): {e}\nbody={txt}"));
                (status, parsed)
            }
            Err(ureq::Error::Status(status, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                let parsed: T = serde_json::from_str(&txt)
                    .unwrap_or_else(|e| panic!("parse err body for {url} ({status}): {e}\nbody={txt}"));
                (status, parsed)
            }
            Err(e) => panic!("transport error calling {url}: {e}"),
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
                let status = resp.status();
                let txt = resp.into_string().unwrap();
                (status, serde_json::from_str(&txt).unwrap())
            }
            Err(ureq::Error::Status(status, resp)) => {
                let txt = resp.into_string().unwrap_or_default();
                (status, serde_json::from_str(&txt).unwrap())
            }
            Err(e) => panic!("GET {url} failed: {e}"),
        }
    })
    .await
    .unwrap()
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn standalone_restart_restores_running_sandbox_before_serving_requests() {
    use serde_json::json;

    for with_store in [false, true] {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("worker");
        let store_url = format!("file://{}", tmp.path().join("bucket").display());
        prepare_test_image(&home, &store_url, "restart-img", tmp.path());
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        drop(socket);
        let base = format!("http://{addr}");

        let start = || async {
            let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_rsandboxd"));
            cmd.kill_on_drop(true)
                .args(["standalone", "--listen", &addr.to_string(), "--data-dir"])
                .arg(tmp.path())
                .args(["--rsandbox-bin"])
                .arg(rsandbox_bin())
                .env_remove("RSANDBOX_STORE_URL")
                .env_remove("RSANDBOXD_DATABASE_URL")
                .env("RSANDBOX_MASTER_KEY", "standalone-restart-test-key");
            if with_store {
                cmd.args(["--store-url", &store_url]);
            }
            let mut child = cmd.spawn().unwrap();
            let url = format!("{base}/v1/readyz");
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    assert!(child.try_wait().unwrap().is_none(), "standalone exited");
                    let url = url.clone();
                    if tokio::task::spawn_blocking(move || {
                        ureq::AgentBuilder::new()
                            .timeout(Duration::from_millis(300))
                            .build()
                            .get(&url)
                            .call()
                            .is_ok()
                    })
                    .await
                    .unwrap()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("standalone must become ready");
            child
        };

        let execute = |path: String, script: &'static str| async move {
            let (status, response): (_, Value) = http_post_json(
                format!("{path}/exec"),
                json!({"command": ["/bin/sh", "-c", script], "auto_wake": false}),
                vec![],
            )
            .await;
            assert_eq!(status, 200, "{response}");
            assert_eq!(response["exit_code"], 0, "{response}");
            response
        };

        let mut child = start().await;
        let (status, profile): (_, Value) = http_post_json(
            format!("{base}/v1/profiles"),
            json!({"name": "restart", "image": "restart-img", "encrypted": with_store,
                   "idle_ttl_secs": 0, "checkpoint_interval_secs": 3600}),
            vec![],
        )
        .await;
        assert_eq!(status, 200, "{profile}");
        let mounts = if with_store {
            json!([{"kind": "object_store_rw", "name": "out", "source": "volumes/restart"}])
        } else {
            json!([])
        };
        let (status, sandbox): (_, SandboxInstance) = http_post_json(
            format!("{base}/v1/sandboxes"),
            json!({"profile": "restart", "auto_start": true, "mounts": mounts}),
            vec![],
        )
        .await;
        assert_eq!(status, 201);
        let path = format!("{base}/v1/sandboxes/{}", sandbox.id);
        execute(path.clone(), "echo restart-proof > /workspace/message").await;

        if with_store {
            // A graceful stop has to flush encrypted write-back state before it exits.
            let pid = child.id().unwrap() as libc::pid_t;
            assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
            let status = tokio::time::timeout(Duration::from_secs(15), child.wait())
                .await
                .unwrap()
                .unwrap();
            assert!(status.success());
            let cache = home.join("sandboxes").join(sandbox.rsandbox_id.as_ref().unwrap());
            rsandbox::image::force_remove_dir_all(&cache).unwrap();
        } else {
            child.kill().await.unwrap();
        }

        let child = start().await;
        let result = execute(path.clone(), "cat /workspace/message").await;
        assert_eq!(result["stdout"], "restart-proof\n");
        let (status, restored): (_, SandboxInstance) = http_get_json(path.clone(), vec![]).await;
        assert_eq!(status, 200);
        assert_eq!(restored.state, SandboxState::Running);
        assert_eq!(restored.lease_epoch, sandbox.lease_epoch);

        if with_store {
            let mut child = child;
            execute(
                path.clone(),
                "echo pending > /workspace/message && echo volume > /data/out/message",
            )
            .await;
            child.kill().await.unwrap();

            let _child = start().await;
            let result = execute(path.clone(), "cat /workspace/message /data/out/message").await;
            assert_eq!(result["stdout"], "pending\nvolume\n");
            let (status, checkpointed): (_, SandboxInstance) =
                http_post_json(format!("{path}/checkpoint"), json!({}), vec![]).await;
            assert_eq!(status, 200);
            assert!(checkpointed.sync_revision > sandbox.sync_revision);
        }
    }
}

#[tokio::test]
async fn test_standalone_warm_pool_singleflight_idle_ttl_streaming_and_encrypted_mounts() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());

    // Seed shared object store with a read-only dataset
    let store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    store
        .put("datasets/wiki/info.txt", b"WIKI_KNOWLEDGE_2026", None)
        .unwrap();

    prepare_test_image(&worker_home, &store_url, "testimg", tmp.path());

    let kms = Arc::new(
        LocalKeyProvider::from_sources(None, Some("standalone-master-kek-2026")).unwrap(),
    );
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "standalone-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
            home_dir: worker_home.clone(),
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
            mcp_token: Some("tools-only-test".into()),
            api_token: Some("api-tok-123".to_string()),
            cluster_token: "cluster-sec-123".to_string(),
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
    let auth = vec![("Authorization".to_string(), "Bearer api-tok-123".to_string())];

    // 1) Upsert encrypted Profile with min_warm_pool=1 and idle_ttl_secs=2
    let tool_auth = vec![(
        "Authorization".to_owned(),
        "Bearer tools-only-test".to_owned(),
    )];
    let (status, _): (_, Value) =
        http_get_json(format!("{base_url}/v1/profiles"), tool_auth.clone()).await;
    assert_eq!(status, 401);
    let (status, reply): (_, Value) = http_post_json(
        format!("{base_url}/mcp"),
        serde_json::json!({"jsonrpc":"2.0", "id":1, "method":"tools/list", "params":{}}),
        tool_auth,
    )
    .await;
    assert_eq!(status, 200);
    assert!(reply.get("result").is_some(), "{reply}");
    let mut prof = make_profile("agent-enc", "testimg", true, 2, 1);
    prof.limits.max_open_files = 72;
    prof.limits.storage_quota_bytes = 22 * 1024 * 1024 + 127;
    prof.limits.memory_limit_bytes = Some(64 * 1024 * 1024);
    prof.limits.max_file_size_bytes = 80000;
    prof.limits.max_output_bytes = 4096;
    prof.storage_driver = StorageDriverKind::Vfs;
    let (st, _): (u16, SandboxProfile) = http_post_json(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    // 2) Run reconcile tick -> pre-provisions 1 WarmPooled sandbox!
    ctrl.run_reconcile_tick().await;
    let (_, m0): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert_eq!(m0.sandboxes_warm_pooled, 1);

    let gate = Arc::new(tokio::sync::Barrier::new(24));
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let ctrl = Arc::clone(&ctrl);
        let gate = Arc::clone(&gate);
        tasks.push(tokio::spawn(async move {
            let req = serde_json::from_value(
                serde_json::json!({"profile": "agent-enc", "auto_start": false}),
            )
            .unwrap();
            gate.wait().await;
            ctrl.create_sandbox(req, Some("parallel-create"))
                .await
                .unwrap()
                .id
        }));
    }
    let mut ids = std::collections::BTreeSet::new();
    for task in tasks {
        ids.insert(task.await.unwrap());
    }
    assert_eq!(ids.len(), 1);
    let different = serde_json::from_value(
        serde_json::json!({"profile":"agent-enc", "name":"another", "auto_start":false}),
    )
    .unwrap();
    assert!(
        ctrl.create_sandbox(different, Some("parallel-create"))
            .await
            .is_err()
    );
    // 3) Claim sandbox with Idempotency-Key -> hits Warm Pool instantly!
    let mut create_hdrs = auth.clone();
    create_hdrs.push(("Idempotency-Key".to_string(), "req-idem-001".to_string()));
    let create_body = serde_json::to_value(CreateSandboxRequest {
        profile: "agent-enc".to_string(),
        sandbox_type: None,
        name: Some("claimed-agent".to_string()),
        mounts: Vec::new(),
        env: BTreeMap::new(),
        idle_ttl_secs: Some(2),
        auto_start: true,
        node_selector: BTreeMap::new(),
        require_linux_exec: false,
    })
    .unwrap();
    let (st, sbx1): (u16, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        create_body.clone(),
        create_hdrs.clone(),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(sbx1.state, SandboxState::Running);
    let local = worker
        .cfg
        .home_dir
        .join("sandboxes")
        .join(sbx1.rsandbox_id.as_ref().unwrap())
        .join("config.json");
    let saved: rsandbox::config::SandboxConfig =
        serde_json::from_slice(&fs::read(local).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(&saved.limits).unwrap(),
        serde_json::to_value(&prof.limits).unwrap()
    );
    assert_eq!(saved.storage_driver, prof.storage_driver);

    // Duplicate retry with same Idempotency-Key returns exact same sandbox ID!
    let (st_dup, sbx1_dup): (u16, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        create_body,
        create_hdrs,
    )
    .await;
    assert_eq!(st_dup, 201);
    assert_eq!(sbx1_dup.id, sbx1.id);

    let (_, m1): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert_eq!(m1.warm_pool_claims_total, 1);

    // 4) Write encrypted secret via FS API & Checkpoint to object store
    let (st, _): (u16, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes/{}/fs/write", sbx1.id),
        serde_json::to_value(FsWriteRequest {
            path: "/workspace/secret.txt".to_string(),
            content: "ENCRYPTED_ORCH_SECRET_777".to_string(),
            encoding: Default::default(),
            append: false,
            auto_wake: true,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    let (st, cp_sbx): (u16, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes/{}/checkpoint", sbx1.id),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(cp_sbx.sync_revision.unwrap_or(0) >= 1);

    // Verify ZERO plaintext in object storage!
    let rsbx_id = sbx1.rsandbox_id.as_ref().unwrap();
    let remote_blob = store
        .get(&format!("sandboxes/{rsbx_id}/workspace/secret.txt"))
        .unwrap()
        .expect("encrypted object must exist in bucket");
    assert!(remote_blob.starts_with(b"RSBXENC1"));
    assert!(
        !remote_blob
            .windows(b"ENCRYPTED_ORCH_SECRET_777".len())
            .any(|w| w == b"ENCRYPTED_ORCH_SECRET_777")
    );

    // 5) Wait past idle_ttl_secs=2 and trigger reconciler -> auto-hibernates & evicts local cache!
    tokio::time::sleep(Duration::from_millis(2200)).await;
    ctrl.run_reconcile_tick().await;
    let (_, after_idle): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx1.id), auth.clone()).await;
    assert_eq!(after_idle.state, SandboxState::Hibernated);
    assert!(!worker_home.join("sandboxes").join(rsbx_id).exists());

    // 6) Burst 6 concurrent `fs/read` calls with `auto_wake=true` -> Singleflight coalesces cleanly!
    let mut handles = Vec::new();
    for _ in 0..6 {
        let u = format!("{base_url}/v1/sandboxes/{}/fs/read", sbx1.id);
        let a = auth.clone();
        handles.push(tokio::spawn(async move {
            http_post_json::<Value>(
                u,
                serde_json::to_value(FsReadRequest {
                    path: "/workspace/secret.txt".to_string(),
                    max_bytes: 4096,
                    auto_wake: true,
                })
                .unwrap(),
                a,
            )
            .await
        }));
    }
    for h in handles {
        let (code, body) = h.await.unwrap();
        assert_eq!(code, 200, "concurrent singleflight wake failed: {body}");
        assert_eq!(body["content"], "ENCRYPTED_ORCH_SECRET_777");
    }

    let (_, m2): (u16, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert!(m2.auto_hibernations_total >= 1);
    assert!(m2.singleflight_coalesced_total >= 1);

    // 7) Linux-only real execution: RO dataset + Encrypted RW volume + Streaming Exec + Kill Exec
    #[cfg(target_os = "linux")]
    {
        let prof_exec = make_profile("exec-enc", "testimg", true, 300, 0);
        let (st, _): (u16, SandboxProfile) = http_post_json(
            format!("{base_url}/v1/profiles"),
            serde_json::to_value(&prof_exec).unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200);

        let (st, sbx_exec): (u16, SandboxInstance) = http_post_json(
            format!("{base_url}/v1/sandboxes"),
            serde_json::to_value(CreateSandboxRequest {
                profile: "exec-enc".to_string(),
                sandbox_type: None,
                name: Some("linux-exec-sbx".to_string()),
                mounts: vec![
                    VolumeMountRequest {
                        name: "wiki".to_string(),
                        kind: VolumeKind::ObjectStoreRo,
                        source: "datasets/wiki".to_string(),
                        target: None,
                        mode: None,
                        allow_exec: false,
                        plaintext: false,
                    },
                    VolumeMountRequest {
                        name: "outvol".to_string(),
                        kind: VolumeKind::ObjectStoreRw,
                        source: "volumes/job1".to_string(),
                        target: None,
                        mode: None,
                        allow_exec: false,
                        plaintext: false,
                    },
                ],
                env: BTreeMap::new(),
                idle_ttl_secs: Some(300),
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 201);

        // Unary exec verifying RO dataset read + EROFS + encrypted RW volume write
        let (st, exec_res): (u16, Value) = http_post_json(
            format!("{base_url}/v1/sandboxes/{}/exec", sbx_exec.id),
            serde_json::to_value(ExecRequest {
                keychain_keys: None,
                command: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "cat /data/wiki/info.txt; echo ''; if touch /data/wiki/x 2>/dev/null; then echo BAD_RO; else echo GOOD_RO; fi; echo VOL_CIPHER_888 > /data/outvol/res.txt; cat /data/outvol/res.txt".to_string(),
                ],
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: Some(15_000),
                max_output_bytes: None,
                auto_wake: true,
                extra_mounts: Vec::new(),
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st, 200, "exec failed: {exec_res}");
        let stdout = exec_res["stdout"].as_str().unwrap();
        assert!(stdout.contains("WIKI_KNOWLEDGE_2026"), "stdout={stdout}");
        assert!(stdout.contains("GOOD_RO"), "stdout={stdout}");
        assert!(stdout.contains("VOL_CIPHER_888"), "stdout={stdout}");

        // Real-time NDJSON streaming exec
        let stream_url = format!("{base_url}/v1/sandboxes/{}/exec/stream", sbx_exec.id);
        let stream_events = tokio::task::spawn_blocking(move || {
            let resp = ureq::post(&stream_url)
                .set("Content-Type", "application/json")
                .set("Authorization", "Bearer api-tok-123")
                .send_string(
                    &serde_json::to_string(&ExecRequest {
                        keychain_keys: None,
                        command: vec![
                            "/bin/sh".to_string(),
                            "-c".to_string(),
                            "echo STREAM_LINE_1; echo STREAM_LINE_2".to_string(),
                        ],
                        workdir: "/workspace".to_string(),
                        env: BTreeMap::new(),
                        stdin: None,
                        timeout_ms: Some(10_000),
                        max_output_bytes: None,
                        auto_wake: true,
                        extra_mounts: Vec::new(),
                    })
                    .unwrap(),
                )
                .unwrap();
            let mut evs = Vec::new();
            for line in BufReader::new(resp.into_reader()).lines().map_while(Result::ok) {
                if !line.trim().is_empty() {
                    evs.push(serde_json::from_str::<ExecStreamEvent>(&line).unwrap());
                }
            }
            evs
        })
        .await
        .unwrap();
        assert!(stream_events.iter().any(|e| matches!(e, ExecStreamEvent::Started { .. })));
        let joined_out: String = stream_events
            .iter()
            .filter_map(|e| match e {
                ExecStreamEvent::Stdout { data } => Some(data.as_str()),
                _ => None,
            })
            .collect();
        assert!(joined_out.contains("STREAM_LINE_1"), "joined={joined_out}");
        assert!(joined_out.contains("STREAM_LINE_2"), "joined={joined_out}");
        assert!(stream_events.iter().any(|e| matches!(e, ExecStreamEvent::Exit { exit_code: Some(0), .. })));

        // Launch a long-running exec and kill it specifically by `exec_id`!
        let slow_url = format!("{base_url}/v1/sandboxes/{}/exec/stream", sbx_exec.id);
        let (id_tx, id_rx) = tokio::sync::oneshot::channel::<String>();
        let slow_task = tokio::task::spawn_blocking(move || {
            let resp = ureq::post(&slow_url)
                .set("Content-Type", "application/json")
                .set("Authorization", "Bearer api-tok-123")
                .send_string(
                    &serde_json::to_string(&ExecRequest {
                        keychain_keys: None,
                        command: vec![
                            "/bin/sh".to_string(),
                            "-c".to_string(),
                            "sleep 30".to_string(),
                        ],
                        workdir: "/workspace".to_string(),
                        env: BTreeMap::new(),
                        stdin: None,
                        timeout_ms: Some(35_000),
                        max_output_bytes: None,
                        auto_wake: true,
                        extra_mounts: Vec::new(),
                    })
                    .unwrap(),
                )
                .unwrap();
            let mut tx_opt = Some(id_tx);
            let mut exit_seen = false;
            for line in BufReader::new(resp.into_reader()).lines().map_while(Result::ok) {
                if let Ok(ev) = serde_json::from_str::<ExecStreamEvent>(&line) {
                    match ev {
                        ExecStreamEvent::Started { exec_id, .. } => {
                            if let Some(t) = tx_opt.take() {
                                let _ = t.send(exec_id);
                            }
                        }
                        ExecStreamEvent::Exit { .. } => {
                            exit_seen = true;
                        }
                        _ => {}
                    }
                }
            }
            exit_seen
        });

        let exec_id = id_rx.await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let (kst, kbody): (u16, Value) = http_post_json(
            format!("{base_url}/v1/sandboxes/{}/execs/{exec_id}/kill", sbx_exec.id),
            serde_json::json!({}),
            auth.clone(),
        )
        .await;
        assert_eq!(kst, 200);
        assert_eq!(kbody["killed"], true);
        let exited = tokio::time::timeout(Duration::from_secs(5), slow_task)
            .await
            .expect("killed exec must terminate promptly")
            .unwrap();
        assert!(exited);

        // Hibernate & verify encrypted RW volume synced to object store with ZERO plaintext!
        let (hst, hsbx): (u16, SandboxInstance) = http_post_json(
            format!("{base_url}/v1/sandboxes/{}/shutdown", sbx_exec.id),
            serde_json::to_value(ShutdownSandboxRequest {
                mode: ShutdownMode::Hibernate,
                grace_ms: 3_000,
                keep_remote: false,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(hst, 200);
        assert_eq!(hsbx.state, SandboxState::Hibernated);
        let vol_blob = store
            .get("volumes/job1/blobs/res.txt")
            .unwrap()
            .expect("encrypted RW volume blob must be pushed to object storage");
        assert!(vol_blob.starts_with(b"RSBXENC1"));
        assert!(
            !vol_blob
                .windows(b"VOL_CIPHER_888".len())
                .any(|w| w == b"VOL_CIPHER_888")
        );
    }

    server_handle.abort();
}

#[tokio::test]
async fn test_cluster_multi_node_drain_migration_direct_ticket_and_lease_fencing() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("shared_bucket");
    let ctrl_state_dir = tmp.path().join("ctrl_state");
    let wk_a_home = tmp.path().join("worker_a_home");
    let wk_b_home = tmp.path().join("worker_b_home");
    let store_url = format!("file://{}", bucket_dir.display());
    let cluster_token = "cluster-shared-secret-xyz";

    let store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    store
        .put("datasets/shared/readme.txt", b"CLUSTER_DATASET_OK", None)
        .unwrap();

    // Import image onto shared bucket via worker_a
    prepare_test_image(&wk_a_home, &store_url, "clusterimg", tmp.path());

    // 1) Start Controller HTTP server
    let kms = Arc::new(
        LocalKeyProvider::from_sources(None, Some("cluster-master-kek-2026")).unwrap(),
    );
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: ctrl_state_dir,
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: None,
            cluster_token: cluster_token.to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        None,
    )
    .unwrap();
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_url = format!("http://{}", ctrl_listener.local_addr().unwrap());
    let ctrl_srv = tokio::spawn({
        let app = build_controller_router(Arc::clone(&ctrl));
        async move {
            let _ = axum::serve(ctrl_listener, app).await;
        }
    });

    // 2) Start Worker A and Worker B HTTP servers on separate ports & homes
    let mk_worker = |name: &str, home: PathBuf| {
        Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: name.to_string(),
                rsandbox_bin: rsandbox_bin(),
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
                cache_budget_bytes: 256 * 1024 * 1024,
                allowed_host_mount_roots: Vec::new(),
                labels: BTreeMap::from([("zone".to_string(), name.to_string())]),
                lease_ttl_secs: 30,
                cgroup_root: None,
                cgroup_mode: rsandbox::config::CgroupMode::Auto,
            })
            .unwrap(),
        )
    };

    let wk_a = mk_worker("worker-a", wk_a_home.clone());
    let wk_b = mk_worker("worker-b", wk_b_home.clone());
    let signer = TicketSigner::new(cluster_token);

    let wk_a_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wk_a_url = format!("http://{}", wk_a_listener.local_addr().unwrap());
    let wk_a_srv = tokio::spawn({
        let app = build_worker_router(Arc::clone(&wk_a), cluster_token.to_string(), signer.clone());
        async move {
            let _ = axum::serve(wk_a_listener, app).await;
        }
    });

    let wk_b_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wk_b_url = format!("http://{}", wk_b_listener.local_addr().unwrap());
    let wk_b_srv = tokio::spawn({
        let app = build_worker_router(Arc::clone(&wk_b), cluster_token.to_string(), signer.clone());
        async move {
            let _ = axum::serve(wk_b_listener, app).await;
        }
    });

    // Register both workers with Controller
    let cluster_hdr = vec![("X-Cluster-Token".to_string(), cluster_token.to_string())];
    for (wk, url) in [(&wk_a, &wk_a_url), (&wk_b, &wk_b_url)] {
        let (st, _): (u16, NodeRecord) = http_post_json(
            format!("{ctrl_url}/internal/v1/nodes/register"),
            serde_json::to_value(WorkerRegisterRequest {
                node_id: wk.cfg.node_id.clone(),
                rpc_url: url.clone(),
                direct_url: Some(url.clone()),
                capabilities: wk.capabilities.clone(),
                max_sandboxes: 8,
                cache_budget_bytes: 256 * 1024 * 1024,
                labels: wk.cfg.labels.clone(),
                images: wk.list_local_images(),
                image_digests: BTreeMap::new(),
            })
            .unwrap(),
            cluster_hdr.clone(),
        )
        .await;
        assert_eq!(st, 200);
    }

    let (_, nodes): (u16, Vec<NodeRecord>) =
        http_get_json(format!("{ctrl_url}/v1/nodes"), Vec::new()).await;
    assert_eq!(nodes.len(), 2);
    assert!(nodes.iter().all(|n| n.state == NodeState::Ready));

    // 3) Create encrypted Profile & launch sandbox S1 explicitly on worker-a (via image affinity / zone)
    let prof = make_profile("cluster-enc", "clusterimg", true, 300, 0);
    let (st, _): (u16, SandboxProfile) = http_post_json(
        format!("{ctrl_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);

    let (st, s1): (u16, SandboxInstance) = http_post_json(
        format!("{ctrl_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "cluster-enc".to_string(),
            sandbox_type: None,
            name: Some("roaming-sbx".to_string()),
            mounts: vec![
                VolumeMountRequest {
                    name: "shared".to_string(),
                    kind: VolumeKind::ObjectStoreRo,
                    source: "datasets/shared".to_string(),
                    target: None,
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                },
                VolumeMountRequest {
                    name: "rwvol".to_string(),
                    kind: VolumeKind::ObjectStoreRw,
                    source: "volumes/roam1".to_string(),
                    target: None,
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                },
            ],
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(s1.state, SandboxState::Running);
    // worker-a has image locality bonus (+15) -> scheduled to worker-a!
    assert_eq!(s1.assigned_node.as_deref(), Some("worker-a"));
    assert_eq!(s1.lease_epoch, 1);

    // 4) Request a 1-hop Direct Worker HMAC Lease Ticket and write directly to Worker A!
    let (st, ticket_resp): (u16, LeaseTicketResponse) = http_post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/lease-ticket", s1.id),
        serde_json::to_value(LeaseTicketRequest { ttl_secs: 60 }).unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ticket_resp.node_id, "worker-a");
    assert_eq!(ticket_resp.worker_direct_url, wk_a_url);

    let direct_hdr = vec![("X-Lease-Ticket".to_string(), ticket_resp.ticket.clone())];
    let (st, _): (u16, Value) = http_post_json(
        format!("{}/worker/v1/sandboxes/{}/fs/write", ticket_resp.worker_direct_url, s1.id),
        serde_json::to_value(FsWriteRequest {
            path: "/workspace/mission.txt".to_string(),
            content: "WRITTEN_ON_WORKER_A_DIRECT".to_string(),
            encoding: Default::default(),
            append: false,
            auto_wake: false,
        })
        .unwrap(),
        direct_hdr.clone(),
    )
    .await;
    assert_eq!(st, 200);

    // Verify wrong-sandbox ticket is rejected with 403 Forbidden
    let (bad_st, _): (u16, Value) = http_post_json(
        format!("{}/worker/v1/sandboxes/other_sbx/fs/read", ticket_resp.worker_direct_url),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/mission.txt".to_string(),
            max_bytes: 4096,
            auto_wake: false,
        })
        .unwrap(),
        direct_hdr.clone(),
    )
    .await;
    assert_eq!(bad_st, 403);

    // On Linux, also write inside encrypted RW volume via direct 1-hop exec on Worker A!
    #[cfg(target_os = "linux")]
    {
        let (est, eres): (u16, Value) = http_post_json(
            format!(
                "{}/worker/v1/sandboxes/{}/exec",
                ticket_resp.worker_direct_url, s1.id
            ),
            serde_json::to_value(ExecRequest {
                keychain_keys: None,
                command: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "echo ROAMING_VOL_SECRET_42 > /data/rwvol/v.txt && cat /data/shared/readme.txt".to_string(),
                ],
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: Some(15_000),
                max_output_bytes: None,
                auto_wake: false,
                extra_mounts: Vec::new(),
            })
            .unwrap(),
            direct_hdr.clone(),
        )
        .await;
        assert_eq!(est, 200, "direct exec failed: {eres}");
        assert!(eres["stdout"].as_str().unwrap().contains("CLUSTER_DATASET_OK"));
    }

    // 5) Drain worker-a -> S1 flushes encrypted workspace & RW vol to bucket, evicts worker-a, becomes Hibernated!
    let (st, drained): (u16, NodeRecord) = http_post_json(
        format!("{ctrl_url}/v1/nodes/worker-a/drain"),
        serde_json::json!({}),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(drained.state, NodeState::Draining);

    let (_, s1_hib): (u16, SandboxInstance) =
        http_get_json(format!("{ctrl_url}/v1/sandboxes/{}", s1.id), Vec::new()).await;
    assert_eq!(s1_hib.state, SandboxState::Hibernated);
    assert_eq!(s1_hib.assigned_node, None);
    let rsbx_id = s1_hib.rsandbox_id.as_ref().unwrap();
    assert!(!wk_a_home.join("sandboxes").join(rsbx_id).exists());

    // 6) Read S1 with auto_wake=true -> Scheduler automatically places S1 on worker-b (epoch 2)!
    let (st, read_res): (u16, Value) = http_post_json(
        format!("{ctrl_url}/v1/sandboxes/{}/fs/read", s1.id),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/mission.txt".to_string(),
            max_bytes: 4096,
            auto_wake: true,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200, "cross-node wake read failed: {read_res}");
    assert_eq!(read_res["content"], "WRITTEN_ON_WORKER_A_DIRECT");

    let (_, s1_on_b): (u16, SandboxInstance) =
        http_get_json(format!("{ctrl_url}/v1/sandboxes/{}", s1.id), Vec::new()).await;
    assert_eq!(s1_on_b.state, SandboxState::Running);
    assert_eq!(s1_on_b.assigned_node.as_deref(), Some("worker-b"));
    assert_eq!(s1_on_b.lease_epoch, 2);

    // On Linux, verify Worker B also transparently decrypted the encrypted RW volume written on Worker A!
    #[cfg(target_os = "linux")]
    {
        let (est, eres): (u16, Value) = http_post_json(
            format!("{ctrl_url}/v1/sandboxes/{}/exec", s1.id),
            serde_json::to_value(ExecRequest {
                keychain_keys: None,
                command: vec![
                    "/bin/sh".to_string(),
                    "-c".to_string(),
                    "cat /data/rwvol/v.txt && cat /data/shared/readme.txt".to_string(),
                ],
                workdir: "/workspace".to_string(),
                env: BTreeMap::new(),
                stdin: None,
                timeout_ms: Some(15_000),
                max_output_bytes: None,
                auto_wake: false,
                extra_mounts: Vec::new(),
            })
            .unwrap(),
            Vec::new(),
        )
        .await;
        assert_eq!(est, 200, "worker-b exec failed: {eres}");
        let out = eres["stdout"].as_str().unwrap();
        assert!(out.contains("ROAMING_VOL_SECRET_42"), "stdout={out}");
        assert!(out.contains("CLUSTER_DATASET_OK"), "stdout={out}");
    }

    // 7) Verify stale epoch-1 fencing on Worker B (returns 409 Conflict / LEASE_FENCED)
    let stale_ticket = signer
        .sign(&s1.id, rsbx_id, "worker-b", 1, 60)
        .unwrap()
        .0;
    let (fence_st, fence_body): (u16, Value) = http_post_json(
        format!("{wk_b_url}/worker/v1/sandboxes/{}/fs/read", s1.id),
        serde_json::to_value(FsReadRequest {
            path: "/workspace/mission.txt".to_string(),
            max_bytes: 4096,
            auto_wake: false,
        })
        .unwrap(),
        vec![("X-Lease-Ticket".to_string(), stale_ticket)],
    )
    .await;
    assert_eq!(fence_st, 409, "stale epoch must be rejected with 409: {fence_body}");
    assert_eq!(fence_body["error"]["code"], "LEASE_FENCED");

    // Model a completed append whose HTTP reply is truncated after the worker accepted it.
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let addr = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", addr.local_addr().unwrap());
    let counter = Arc::clone(&accepted);
    let app = axum::Router::new().route(
        "/internal/v1/fs",
        axum::routing::post(move || async move {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            "{"
        }),
    );
    let truncated = tokio::spawn(async move { axum::serve(addr, app).await.unwrap() });
    let node = ctrl
        .list_nodes()
        .await
        .into_iter()
        .find(|n| n.node_id == "worker-b")
        .unwrap();
    let mut registration: WorkerRegisterRequest =
        serde_json::from_value(serde_json::to_value(node).unwrap()).unwrap();
    registration.rpc_url = url;
    ctrl.register_node(registration).await.unwrap();
    let write: FsWriteRequest = serde_json::from_value(serde_json::json!({
        "path":"/workspace/count","content":"x","append":true, "auto_wake":true
    }))
    .unwrap();
    let previous_epoch = ctrl.get_sandbox(&s1.id).await.unwrap().lease_epoch;
    let err = ctrl.fs_write(&s1.id, write).await.unwrap_err();
    assert_eq!(
        err.code,
        rsandbox_orch::error::OrchErrorCode::OutcomeUnknown
    );
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        ctrl.get_sandbox(&s1.id).await.unwrap().lease_epoch,
        previous_epoch
    );
    truncated.abort();
    ctrl_srv.abort();
    wk_a_srv.abort();
    wk_b_srv.abort();
}

#[tokio::test]
async fn test_stability_concurrent_shutdown_direct_activity_and_graceful_drain() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());

    let store = LocalBucketStore::new(bucket_dir.clone(), String::new()).unwrap();
    prepare_test_image(&worker_home, &store_url, "stabimg", tmp.path());

    let kms = Arc::new(LocalKeyProvider::from_sources(None, Some("stab-kek-2026")).unwrap());
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "stab-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
            home_dir: worker_home.clone(),
            store: Some(WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 16,
            cache_budget_bytes: 256 * 1024 * 1024,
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
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: None,
            cluster_token: "stab-secret".to_string(),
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
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1) Create encrypted Write-Back profile with short idle_ttl_secs = 2
    let prof = make_profile("stab-prof", "stabimg", true, 2, 0);
    let (st, _): (u16, SandboxProfile) = http_post_json(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);

    let (st, sbx): (u16, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "stab-prof".to_string(),
            sandbox_type: None,
            name: Some("direct-active".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(2),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 201);

    // 2) Issue direct worker ticket & write directly to Worker (bypassing Controller!)
    let (_, ticket): (u16, LeaseTicketResponse) = http_post_json(
        format!("{base_url}/v1/sandboxes/{}/lease-ticket", sbx.id),
        serde_json::to_value(LeaseTicketRequest { ttl_secs: 60 }).unwrap(),
        Vec::new(),
    )
    .await;
    let direct_hdr = vec![("X-Lease-Ticket".to_string(), ticket.ticket)];

    // Sleep 1.4s, then perform direct Worker write -> Worker heartbeat must refresh last_active_at
    // so reconciler tick at t=2.2s does NOT prematurely hibernate the actively-used sandbox!
    tokio::time::sleep(Duration::from_millis(1400)).await;
    let (wst, _): (u16, Value) = http_post_json(
        format!("{}/worker/v1/sandboxes/{}/fs/write", ticket.worker_direct_url, sbx.id),
        serde_json::to_value(FsWriteRequest {
            path: "/workspace/live.txt".to_string(),
            content: "GRACEFUL_DRAIN_SURVIVOR".to_string(),
            encoding: Default::default(),
            append: false,
            auto_wake: false,
        })
        .unwrap(),
        direct_hdr,
    )
    .await;
    assert_eq!(wst, 200);

    tokio::time::sleep(Duration::from_millis(800)).await;
    ctrl.run_reconcile_tick().await;
    let (_, still_alive): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), Vec::new()).await;
    assert_eq!(
        still_alive.state,
        SandboxState::Running,
        "direct-ticket activity must prevent premature Idle TTL hibernation"
    );

    // 3) Graceful drain on daemon shutdown must flush the dirty Write-Back file to Object Storage!
    worker.graceful_drain_all().await.unwrap();
    ctrl.flush_state().await.unwrap();
    let rsbx_id = sbx.rsandbox_id.as_ref().unwrap();
    let blob = store
        .get(&format!("sandboxes/{rsbx_id}/workspace/live.txt"))
        .unwrap()
        .expect("graceful_drain_all must persist dirty Write-Back files to Object Storage");
    assert!(blob.starts_with(b"RSBXENC1"));

    // 4) Fire 5 concurrent shutdown(Hibernate) calls simultaneously -> exact atomic transition,
    // no double active_sandboxes underflow or failed state!
    let mut futs = Vec::new();
    for _ in 0..5 {
        let u = format!("{base_url}/v1/sandboxes/{}/shutdown", sbx.id);
        futs.push(tokio::spawn(async move {
            http_post_json::<Value>(
                u,
                serde_json::to_value(ShutdownSandboxRequest {
                    mode: ShutdownMode::Hibernate,
                    grace_ms: 2_000,
                    keep_remote: false,
                })
                .unwrap(),
                Vec::new(),
            )
            .await
        }));
    }
    let mut ok_count = 0usize;
    for f in futs {
        let (code, body) = f.await.unwrap();
        assert!(
            code == 200 || code == 409,
            "concurrent shutdown must return 200 or 409, got {code}: {body}"
        );
        if code == 200 {
            ok_count += 1;
        }
    }
    assert!(ok_count >= 1);

    let (_, final_sbx): (u16, SandboxInstance) =
        http_get_json(format!("{base_url}/v1/sandboxes/{}", sbx.id), Vec::new()).await;
    assert_eq!(final_sbx.state, SandboxState::Hibernated);

    server.abort();
}

#[tokio::test]
async fn restart_reconciles_destroy_with_its_original_keep_remote_policy() {
    use rsandbox_orch::state::{ClusterState, StateStore};
    let tmp = tempfile::tempdir().unwrap();
    let bucket = tmp.path().join("bucket");
    let store = LocalBucketStore::new(bucket.clone(), String::new()).unwrap();
    let state_dir = tmp.path().join("controller");
    let state_store = StateStore::new(&state_dir).unwrap();
    let mut state = ClusterState::default();
    let now = chrono::Utc::now();
    for (id, keep_remote) in [("keep", true), ("remove", false)] {
        let data = serde_json::json!({
            "id":id, "profile":"p", "state":"terminating", "rsandbox_id":id, "lease_epoch":3,
            "encrypted":false, "sync_strategy":"write_back", "idle_ttl_secs":0,
            "mounts":[], "env":{}, "node_selector":{}, "created_at":now,"updated_at":now,"last_active_at":now,
            "pending_shutdown":{"mode":"destroy","keep_remote":keep_remote}
        });
        state
            .sandboxes
            .insert(id.to_owned(), serde_json::from_value(data).unwrap());
        store
            .put(&format!("sandboxes/{id}/workspace/note"), b"retained", None)
            .unwrap();
    }
    state_store.save(&state).unwrap();
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(format!("file://{}", bucket.display())),
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: "fixture".into(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            database_url: None,
            default_idle_ttl_secs: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        None,
    )
    .unwrap();
    assert_eq!(
        ctrl.get_sandbox("remove").await.unwrap().state,
        SandboxState::Failed
    );
    ctrl.run_reconcile_tick().await;
    for id in ["keep", "remove"] {
        let slot = ctrl.get_sandbox(id).await.unwrap();
        assert_eq!(slot.state, SandboxState::Terminated);
        assert!(slot.pending_shutdown.is_none());
    }
    assert!(
        store
            .get("sandboxes/keep/workspace/note")
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .get("sandboxes/remove/workspace/note")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_controller_max_running_sandboxes_returns_429_and_excludes_hibernated() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();

    prepare_test_image(&worker_home, &store_url, "capimg", tmp.path());

    let kms = Arc::new(LocalKeyProvider::default());
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "cap-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
            home_dir: worker_home.clone(),
            store: Some(WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            // Worker capacity is 16, while Controller enforces a strict cap of 2 running sandboxes!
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
            api_token: Some("cap-tok".to_string()),
            mcp_token: None,
            cluster_token: "cap-cluster".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(base_url.clone()),
            max_running_sandboxes: Some(2),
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
    let auth = vec![("Authorization".to_string(), "Bearer cap-tok".to_string())];

    // Register a profile with min_warm_pool=1 to also verify WarmPooled slots are excluded until claimed
    let prof = SandboxProfile {
        name: "cap-prof".to_string(),
        image: "capimg".to_string(),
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
        idle_ttl_secs: 300,
        min_warm_pool: 1,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    };
    let (st, _): (_, Value) = http_post_json(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&prof).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    ctrl.run_reconcile_tick().await;

    // 1) Start 2 running sandboxes (s1 claims warm pool, s2 cold-starts) -> both succeed!
    for name in ["s1", "s2"] {
        let (st, sbx): (_, SandboxInstance) = http_post_json(
            format!("{base_url}/v1/sandboxes"),
            serde_json::to_value(CreateSandboxRequest {
                profile: "cap-prof".to_string(),
                sandbox_type: None,
                name: Some(name.to_string()),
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
        assert_eq!(st, 201, "creating {name} should succeed");
        assert_eq!(sbx.state, SandboxState::Running);
    }

    // 2) Creating a 3rd auto_start sandbox MUST return HTTP 429 TOO_MANY_REQUESTS + Retry-After!
    let (st_429, retry_after, body_429) = tokio::task::spawn_blocking({
        let url = format!("{base_url}/v1/sandboxes");
        let payload = serde_json::to_string(&CreateSandboxRequest {
            profile: "cap-prof".to_string(),
            sandbox_type: None,
            name: Some("s3-rejected".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap();
        move || {
            let resp = ureq::post(&url)
                .set("Authorization", "Bearer cap-tok")
                .set("Content-Type", "application/json")
                .send_string(&payload);
            match resp {
                Ok(r) => (r.status(), r.header("retry-after").map(str::to_string), r.into_string().unwrap()),
                Err(ureq::Error::Status(s, r)) => {
                    (s, r.header("retry-after").map(str::to_string), r.into_string().unwrap())
                }
                Err(e) => panic!("unexpected transport error: {e}"),
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(st_429, 429, "expected 429 when running limit reached: {body_429}");
    assert_eq!(retry_after.as_deref(), Some("1"));
    let err_v: Value = serde_json::from_str(&body_429).unwrap();
    assert_eq!(err_v["error"]["code"], "TOO_MANY_REQUESTS");

    // Verify rejected auto_start request left ZERO orphan sandbox behind
    let (st, list): (_, Vec<SandboxInstance>) =
        http_get_json(format!("{base_url}/v1/sandboxes"), auth.clone()).await;
    assert_eq!(st, 200);
    assert_eq!(list.len(), 2);

    // 3) Creating with auto_start=false succeeds (not running yet), but starting it returns 429!
    let (st, s3): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "cap-prof".to_string(),
            sandbox_type: None,
            name: Some("s3".to_string()),
            mounts: Vec::new(),
            env: BTreeMap::new(),
            idle_ttl_secs: Some(300),
            auto_start: false,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(s3.state, SandboxState::Created);

    let (st, err_start): (_, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes/s3/start"),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 429, "starting s3 at cap must return 429: {err_start}");
    assert_eq!(err_start["error"]["code"], "TOO_MANY_REQUESTS");

    // 4) Hibernate s1 -> Hibernated is EXCLUDED from running limit, so s3 can now start!
    let (st, s1_hib): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes/s1/shutdown"),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 5000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(s1_hib.state, SandboxState::Hibernated);

    let (st, s3_run): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes/s3/start"),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "s3 must start once s1 hibernates");
    assert_eq!(s3_run.state, SandboxState::Running);

    // 5) Auto-waking Hibernated s1 while {s2, s3} are Running MUST return 429!
    let (st, err_wake): (_, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes/s1/fs/list"),
        serde_json::json!({"path": "/workspace", "auto_wake": true}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 429, "auto-wake s1 while 2 running must return 429: {err_wake}");
    assert_eq!(err_wake["error"]["code"], "TOO_MANY_REQUESTS");

    // 6) Hibernate s2 -> now s1 auto-wakes cleanly!
    let (st, _): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes/s2/shutdown"),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 5000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    let (st, _): (_, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes/s1/fs/list"),
        serde_json::json!({"path": "/workspace", "auto_wake": true}),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200, "s1 must auto-wake once s2 hibernates");

    // 7) Verify /v1/metrics reports max_running_sandboxes and rate_limited_rejections_total
    let (st, metrics): (_, MetricsSnapshot) =
        http_get_json(format!("{base_url}/v1/metrics"), auth.clone()).await;
    assert_eq!(st, 200);
    assert_eq!(metrics.max_running_sandboxes, Some(2));
    assert_eq!(metrics.sandboxes_running, 2);
    assert_eq!(metrics.sandboxes_hibernated, 1);
    assert!(
        metrics.rate_limited_rejections_total >= 3,
        "expected >= 3 429 rejections, got {}",
        metrics.rate_limited_rejections_total
    );

    server_handle.abort();
}

#[tokio::test]
async fn test_pass2_auth_before_body_fs_max_bytes_cap_and_direct_list_execs_fencing() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();
    prepare_test_image(&worker_home, &store_url, "secimg", tmp.path());

    let kms = Arc::new(LocalKeyProvider::from_sources(None, Some("pass2-sec-kek")).unwrap());
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "sec-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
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
            cache_budget_bytes: 256 * 1024 * 1024,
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
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            mcp_token: None,
            api_token: Some("sec-api-token".to_string()),
            cluster_token: "sec-cluster-token".to_string(),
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
    let auth = vec![("Authorization".to_string(), "Bearer sec-api-token".to_string())];

    // 1) Auth middleware runs BEFORE JSON body deserialization: malformed JSON without auth -> 401 (NOT 400/422)
    let bad_url = format!("{base_url}/v1/sandboxes");
    let unauth_ctrl_status = tokio::task::spawn_blocking(move || {
        match ureq::post(&bad_url)
            .set("Content-Type", "application/json")
            .send_string("{invalid json body")
        {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(e) => panic!("unexpected err: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(
        unauth_ctrl_status, 401,
        "unauthenticated malformed JSON must fail with 401 before body parsing"
    );

    // Setup profile & running sandbox
    let (st, _): (_, Value) = http_post_json(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(make_profile("sec-prof", "secimg", false, 0, 300)).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let (st, sbx): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "sec-prof".to_string(),
            sandbox_type: None,
            name: Some("sec-sbx".to_string()),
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
    assert_eq!(st, 201);

    // 2) Direct worker `DirectTicket` extractor runs BEFORE JSON deserialization -> 401 on missing ticket + bad JSON
    let direct_bad_url = format!("{base_url}/worker/v1/sandboxes/{}/fs/write", sbx.id);
    let unauth_direct_status = tokio::task::spawn_blocking(move || {
        match ureq::post(&direct_bad_url)
            .set("Content-Type", "application/json")
            .send_string("{invalid json body")
        {
            Ok(r) => r.status(),
            Err(ureq::Error::Status(code, _)) => code,
            Err(e) => panic!("unexpected err: {e}"),
        }
    })
    .await
    .unwrap();
    assert_eq!(
        unauth_direct_status, 401,
        "missing X-Lease-Ticket with malformed JSON must fail with 401 before body parsing"
    );

    // 3) `fs/read` enforces `1..=MAX_FS_READ_BYTES` (16 MiB) on both controller & direct routes
    let (st_t, ticket): (_, LeaseTicketResponse) = http_post_json(
        format!("{base_url}/v1/sandboxes/{}/lease-ticket", sbx.id),
        serde_json::to_value(LeaseTicketRequest { ttl_secs: 60 }).unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_t, 200);
    let ticket_hdr = vec![("X-Lease-Ticket".to_string(), ticket.ticket.clone())];

    for bad_max in [0usize, 32 * 1024 * 1024] {
        let (st_c, _): (_, Value) = http_post_json(
            format!("{base_url}/v1/sandboxes/{}/fs/read", sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/a.txt".to_string(),
                max_bytes: bad_max,
                auto_wake: true,
            })
            .unwrap(),
            auth.clone(),
        )
        .await;
        assert_eq!(st_c, 400, "controller fs/read max_bytes={bad_max} must return 400");

        let (st_d, _): (_, Value) = http_post_json(
            format!("{base_url}/worker/v1/sandboxes/{}/fs/read", sbx.id),
            serde_json::to_value(FsReadRequest {
                path: "/workspace/a.txt".to_string(),
                max_bytes: bad_max,
                auto_wake: true,
            })
            .unwrap(),
            ticket_hdr.clone(),
        )
        .await;
        assert_eq!(st_d, 400, "direct fs/read max_bytes={bad_max} must return 400");
    }

    // 4) Direct `GET /worker/v1/sandboxes/{id}/execs` enforces lease epoch fencing!
    // Hibernate & re-wake so lease_epoch increments, invalidating the old ticket.
    let (st_ok_execs, _): (_, Value) = http_get_json(
        format!("{base_url}/worker/v1/sandboxes/{}/execs", sbx.id),
        ticket_hdr.clone(),
    )
    .await;
    assert_eq!(st_ok_execs, 200);

    let (st_hib, _): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes/{}/shutdown", sbx.id),
        serde_json::to_value(ShutdownSandboxRequest {
            mode: ShutdownMode::Hibernate,
            grace_ms: 3000,
            keep_remote: false,
        })
        .unwrap(),
        auth.clone(),
    )
    .await;
    assert_eq!(st_hib, 200);

    let (st_wake, sbx2): (_, SandboxInstance) = http_post_json(
        format!("{base_url}/v1/sandboxes/{}/start", sbx.id),
        serde_json::json!({}),
        auth.clone(),
    )
    .await;
    assert_eq!(st_wake, 200);
    assert!(sbx2.lease_epoch > sbx.lease_epoch);

    let (st_fenced, fenced_body): (_, Value) = http_get_json(
        format!("{base_url}/worker/v1/sandboxes/{}/execs", sbx.id),
        ticket_hdr,
    )
    .await;
    assert_eq!(st_fenced, 409, "stale ticket on direct /execs must be fenced: {fenced_body}");
    assert_eq!(fenced_body["error"]["code"], "LEASE_FENCED");

    server_handle.abort();
}

#[tokio::test]
async fn test_pass3_controller_fail_closed_key_ref_and_ro_prefix_validation() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    let store_url = format!("file://{}", bucket_dir.display());
    fs::create_dir_all(&bucket_dir).unwrap();
    prepare_test_image(&worker_home, &store_url, "p3img", tmp.path());

    let kms = Arc::new(LocalKeyProvider::from_sources(None, Some("p3-master-kek")).unwrap());
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "p3-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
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
            cache_budget_bytes: 128 * 1024 * 1024,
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
            mcp_token: None,
            api_token: None,
            cluster_token: "p3-cluster-secret".to_string(),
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

    // 1) Profile with `encrypted: false` + explicit unconfigured `key_ref` MUST fail closed (403)
    //    instead of silently ignoring the KMS resolution error!
    let mut bad_key_profile = make_profile("bad-keyref-plain", "p3img", false, 300, 0);
    bad_key_profile.key_ref = Some("nonexistent-tenant-kek".to_string());
    let (st, _): (u16, Value) = http_post_json(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&bad_key_profile).unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);

    let (st_create, err_body): (u16, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "bad-keyref-plain".to_string(),
            sandbox_type: None,
            name: Some("fail-closed-sbx".to_string()),
            mounts: Vec::new(),
            idle_ttl_secs: None,
            env: BTreeMap::new(),
            auto_start: true,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(
        st_create, 403,
        "unconfigured key_ref on plaintext profile must fail closed with 403: {err_body}"
    );
    assert_eq!(err_body["error"]["code"], "FORBIDDEN");

    // 2) Controller mount validation rejects `ObjectStoreRo` targeting `sandboxes/*` and duplicate names.
    let ok_profile = make_profile("ok-plain", "p3img", false, 300, 0);
    let (st, _): (u16, Value) = http_post_json(
        format!("{base_url}/v1/profiles"),
        serde_json::to_value(&ok_profile).unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);

    let (st_ro, ro_err): (u16, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "ok-plain".to_string(),
            sandbox_type: None,
            name: Some("ro-escape-sbx".to_string()),
            mounts: vec![VolumeMountRequest {
                name: "steal".to_string(),
                kind: VolumeKind::ObjectStoreRo,
                source: "sandboxes/other".to_string(),
                target: None,
                mode: None,
                allow_exec: false,
                plaintext: false,
            }],
            idle_ttl_secs: None,
            env: BTreeMap::new(),
            auto_start: false,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st_ro, 400, "RO mount targeting sandboxes/ must return 400: {ro_err}");

    let (st_dup, dup_err): (u16, Value) = http_post_json(
        format!("{base_url}/v1/sandboxes"),
        serde_json::to_value(CreateSandboxRequest {
            profile: "ok-plain".to_string(),
            sandbox_type: None,
            name: Some("dup-mount-sbx".to_string()),
            mounts: vec![
                VolumeMountRequest {
                    name: "same".to_string(),
                    kind: VolumeKind::ObjectStoreRo,
                    source: "datasets/a".to_string(),
                    target: Some("/data/a".to_string()),
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                },
                VolumeMountRequest {
                    name: "same".to_string(),
                    kind: VolumeKind::ObjectStoreRo,
                    source: "datasets/b".to_string(),
                    target: Some("/data/b".to_string()),
                    mode: None,
                    allow_exec: false,
                    plaintext: false,
                },
            ],
            idle_ttl_secs: None,
            env: BTreeMap::new(),
            auto_start: false,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        })
        .unwrap(),
        Vec::new(),
    )
    .await;
    assert_eq!(st_dup, 400, "duplicate mount names must return 400: {dup_err}");

    server_handle.abort();
}

#[tokio::test]
async fn test_pass5_worker_router_ndjson_stream_silent_disconnect_and_delete_warm_profile() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("state");
    prepare_test_image(&worker_home, &store_url, "p5-e2e-img", tmp.path());

    let cluster_token = "p5-cluster-secret".to_string();
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "wk-p5".to_string(),
            rsandbox_bin: rsandbox_bin(),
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
            cache_budget_bytes: 32 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );

    // 1) Start standalone worker HTTP server via `build_worker_router(...)` (no explicit shutdown_rx):
    //    verifies OnceLock sender fix so NDJSON streams are NEVER prematurely truncated!
    let wk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wk_addr = wk_listener.local_addr().unwrap();
    let wk_url = format!("http://{wk_addr}");
    let wk_app = build_worker_router(
        Arc::clone(&worker),
        cluster_token.clone(),
        TicketSigner::new(&cluster_token),
    );
    let wk_handle = tokio::spawn(async move {
        axum::serve(wk_listener, wk_app).await.unwrap();
    });

    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: cluster_token.clone(),
            node_timeout_secs: 30,
            standalone_direct_url: Some(wk_url.clone()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        None,
    )
    .unwrap();

    ctrl.register_node(WorkerRegisterRequest {
        node_id: "wk-p5".to_string(),
        rpc_url: wk_url.clone(),
        direct_url: Some(wk_url.clone()),
        capabilities: worker.capabilities.clone(),
        max_sandboxes: 8,
        cache_budget_bytes: 32 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: worker.list_local_images(),
        image_digests: BTreeMap::new(),
    })
    .await
    .unwrap();

    // 2) Deleting an unused profile with `min_warm_pool = 1` MUST auto-evict its hidden
    //    WarmPooled slot and succeed instead of returning 409 Conflict!
    ctrl.upsert_profile(SandboxProfile {
        name: "warm-del-prof".to_string(),
        image: "p5-e2e-img".to_string(),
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
        idle_ttl_secs: 300,
        min_warm_pool: 1,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    })
    .await
    .unwrap();
    ctrl.run_reconcile_tick().await;
    assert_eq!(ctrl.metrics().await.sandboxes_warm_pooled, 1);
    ctrl.delete_profile("warm-del-prof")
        .await
        .expect("deleting unused profile with hidden WarmPooled slots must succeed");
    assert_eq!(ctrl.metrics().await.sandboxes_warm_pooled, 0);

    // 3) Verify `build_worker_router` NDJSON stream is NOT truncated on first frame, AND on Linux
    //    verify silent command disconnect immediately kills remote child process!
    ctrl.upsert_profile(SandboxProfile {
        name: "stream-prof".to_string(),
        image: "p5-e2e-img".to_string(),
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
        idle_ttl_secs: 300,
        min_warm_pool: 0,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    })
    .await
    .unwrap();
    let sbx = ctrl
        .create_sandbox(
            CreateSandboxRequest {
                profile: "stream-prof".to_string(),
                sandbox_type: None,
                name: Some("p5-stream-sbx".to_string()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            },
            None,
        )
        .await
        .unwrap();

    #[cfg(target_os = "linux")]
    {
        // 3a) Full NDJSON stream through `build_worker_router` delivers Started + Stdout + Exit!
        let mut rx = ctrl
            .exec_sandbox_stream(
                &sbx.id,
                ExecRequest {
                    keychain_keys: None,
                    command: vec![
                        "sh".to_string(),
                        "-c".to_string(),
                        "echo STREAM_OK_P5".to_string(),
                    ],
                    workdir: "/workspace".to_string(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(10_000),
                    max_output_bytes: None,
                    auto_wake: true,
                    extra_mounts: Vec::new(),
                },
            )
            .await
            .unwrap();
        let mut saw_started = false;
        let mut stdout_acc = String::new();
        let mut saw_exit_zero = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                ExecStreamEvent::Started { .. } => saw_started = true,
                ExecStreamEvent::Stdout { data } => stdout_acc.push_str(&data),
                ExecStreamEvent::Exit { exit_code, .. } => {
                    saw_exit_zero = exit_code == Some(0);
                }
                _ => {}
            }
        }
        assert!(saw_started, "build_worker_router stream must emit Started");
        assert!(
            stdout_acc.contains("STREAM_OK_P5"),
            "build_worker_router stream must deliver stdout without truncation: {stdout_acc}"
        );
        assert!(saw_exit_zero, "build_worker_router stream must emit Exit(0)");

        // 3b) Silent command (`sleep 30`): dropping downstream `rx` MUST immediately cancel
        //     and kill the remote worker child instead of waiting for output!
        let mut silent_rx = ctrl
            .exec_sandbox_stream(
                &sbx.id,
                ExecRequest {
                    keychain_keys: None,
                    command: vec!["sleep".to_string(), "30".to_string()],
                    workdir: "/workspace".to_string(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(30_000),
                    max_output_bytes: None,
                    auto_wake: true,
                    extra_mounts: Vec::new(),
                },
            )
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(5), silent_rx.recv())
            .await
            .expect("must receive Started event promptly");
        assert!(matches!(first, Some(ExecStreamEvent::Started { .. })));
        // Drop receiver while `sleep 30` produces zero output!
        drop(silent_rx);

        let mut killed = false;
        for _ in 0..30 {
            if ctrl.list_execs(&sbx.id).await.unwrap().is_empty() {
                killed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            killed,
            "dropping silent exec_sandbox_stream receiver must kill remote child promptly"
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        // On non-Linux hosts, verify `build_worker_router`'s `/worker/v1/sandboxes/{id}/exec/stream`
        // delivers a complete NDJSON event (never 0 bytes truncated by dropped watch::Sender!).
        let ticket = ctrl
            .issue_lease_ticket(&sbx.id, LeaseTicketRequest { ttl_secs: 60 })
            .await
            .unwrap();
        let stream_url = format!("{wk_url}/worker/v1/sandboxes/{}/exec/stream", sbx.id);
        let tok = ticket.ticket;
        let body = tokio::task::spawn_blocking(move || {
            let resp = ureq::post(&stream_url)
                .set("X-Lease-Ticket", &tok)
                .set("Content-Type", "application/json")
                .send_string(r#"{"command":["/bin/sh","-c","echo hi"]}"#)
                .unwrap();
            assert_eq!(resp.status(), 200);
            resp.into_string().unwrap()
        })
        .await
        .unwrap();
        assert!(
            body.contains("\"event\":\"started\""),
            "build_worker_router NDJSON stream must not truncate on dropped shutdown sender: {body}"
        );
    }

    wk_handle.abort();
}

#[tokio::test]
async fn test_cgroups_v2_profile_validation_capabilities_and_worker_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("worker");
    let state_dir = tmp.path().join("controller");
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store_url = format!("file://{}", bucket.display());
    prepare_test_image(&home, &store_url, "cg-e2e-img", tmp.path());

    let explicit_cg_root = std::env::var_os("RSANDBOXD_CGROUP_ROOT")
        .or_else(|| std::env::var_os("RSANDBOX_CGROUP_ROOT"))
        .map(std::path::PathBuf::from);
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "cg-e2e-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
            home_dir: home.clone(),
            store: Some(WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".into(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 4,
            cache_budget_bytes: 0,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: explicit_cg_root.clone(),
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );
    let kms: Arc<dyn rsandbox_orch::kms::KeyProvider> =
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: "cg-test-token".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        kms,
        Some(Arc::clone(&worker)),
    )
    .unwrap();

    // 1) Controller MUST reject invalid ResourceLimits at profile upsert time (BadRequest).
    let mut bad_prof: SandboxProfile = serde_json::from_value(serde_json::json!({
        "name": "bad-limits",
        "image": "cg-e2e-img"
    }))
    .unwrap();
    bad_prof.limits.memory_limit_bytes = Some(16 * 1024 * 1024);
    bad_prof.limits.memory_high_bytes = Some(32 * 1024 * 1024);
    let bad_err = ctrl.upsert_profile(bad_prof).await.unwrap_err();
    assert_eq!(bad_err.code, rsandbox_orch::error::OrchErrorCode::BadRequest);

    // 2) Verify `NodeCapabilities` accurately reports cgroups v2 status matching host probe.
    let host_caps = rsandbox::runtime::linux::cgroup::detect_capabilities(explicit_cg_root.as_deref());
    let nodes = ctrl.list_nodes().await;
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].capabilities.cgroup_v2, host_caps.available);

    // 3) If host lacks writable cgroups v2, a `CgroupMode::Required` profile MUST be rejected by
    //    the Scheduler with NoCapacity (never silently scheduled onto an incapable node!).
    let mut req_prof: SandboxProfile = serde_json::from_value(serde_json::json!({
        "name": "cg-required",
        "image": "cg-e2e-img",
        "limits": {
            "memory_limit_bytes": 67108864,
            "cpu_quota_us": 50000,
            "cpu_period_us": 100000,
            "pids_max": 32,
            "cgroup_mode": "required"
        }
    }))
    .unwrap();
    req_prof = ctrl.upsert_profile(req_prof).await.unwrap();
    assert_eq!(req_prof.limits.pids_max, Some(32));

    let sbx_res = ctrl
        .create_sandbox(
            CreateSandboxRequest {
                profile: "cg-required".into(),
                sandbox_type: None,
                name: Some("cg-sbx-1".into()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: Some(0),
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            },
            None,
        )
        .await;

    if !host_caps.available {
        let err = sbx_res.unwrap_err();
        assert_eq!(
            err.code,
            rsandbox_orch::error::OrchErrorCode::NoCapacity,
            "CgroupMode::Required must fail scheduling with NoCapacity when no cgroup v2 worker exists"
        );
    } else {
        #[cfg(target_os = "linux")]
        {
            let sbx = sbx_res.unwrap();
            // Unary exec returns cgroup_enforced=true telemetry.
            let exec_res = ctrl
                .exec_sandbox(
                    &sbx.id,
                    ExecRequest {
                        keychain_keys: None,
                        command: vec!["/bin/sh".into(), "-c".into(), "echo CG_WORKER_OK".into()],
                        workdir: "/workspace".into(),
                        env: BTreeMap::new(),
                        stdin: None,
                        timeout_ms: Some(10_000),
                        max_output_bytes: None,
                        auto_wake: false,
                        extra_mounts: Vec::new(),
                    },
                )
                .await
                .unwrap();
            assert_eq!(exec_res.exit_code, Some(0));
            assert_eq!(exec_res.stdout, "CG_WORKER_OK\n");
            assert!(!exec_res.oom_killed);
            assert_eq!(
                exec_res.resource_usage.as_ref().map(|u| u.cgroup_enforced),
                Some(true)
            );

            // Streaming exec also reports cgroup telemetry on `ExecStreamEvent::Exit` and cleans up its leaf!
            let mut rx = ctrl
                .exec_sandbox_stream(
                    &sbx.id,
                    ExecRequest {
                        keychain_keys: None,
                        command: vec!["/bin/sh".into(), "-c".into(), "echo CG_STREAM_OK".into()],
                        workdir: "/workspace".into(),
                        env: BTreeMap::new(),
                        stdin: None,
                        timeout_ms: Some(10_000),
                        max_output_bytes: None,
                        auto_wake: false,
                        extra_mounts: Vec::new(),
                    },
                )
                .await
                .unwrap();
            let mut saw_enforced_exit = false;
            while let Some(ev) = rx.recv().await {
                if let ExecStreamEvent::Exit {
                    exit_code,
                    oom_killed,
                    resource_usage,
                    ..
                } = ev
                {
                    assert_eq!(exit_code, Some(0));
                    assert!(!oom_killed);
                    assert_eq!(
                        resource_usage.as_ref().map(|u| u.cgroup_enforced),
                        Some(true)
                    );
                    saw_enforced_exit = true;
                }
            }
            assert!(
                saw_enforced_exit,
                "streaming exec must emit Exit with cgroup resource_usage"
            );

            // Shutdown destroys the sandbox cgroup cleanly with zero leftover dirs.
            ctrl.shutdown_sandbox(
                &sbx.id,
                ShutdownSandboxRequest {
                    mode: ShutdownMode::Destroy,
                    grace_ms: 500,
                    keep_remote: true,
                },
            )
            .await
            .unwrap();
            if let Some(root) = host_caps.root {
                let sbx_cg_dir = root
                    .join("workers")
                    .join("cg-e2e-node")
                    .join("sandboxes")
                    .join(&sbx.id);
                assert!(
                    !sbx_cg_dir.exists(),
                    "sandbox cgroup dir '{}' must be cleaned up on Destroy",
                    sbx_cg_dir.display()
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sbx_res;
        }
    }
}

#[tokio::test]
async fn test_orchestrator_oci_image_pull_list_profile_and_mcp_isolation() {
    use sha2::{Digest, Sha256};
    use std::io::{BufRead as StdBufRead, BufReader as StdBufReader, Write as StdWrite};

    fn build_ustar_single_file(rel_path: &str, mode: u32, body: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let name_b = rel_path.as_bytes();
        hdr[..name_b.len()].copy_from_slice(name_b);
        let mode_s = format!("{mode:07o}\0");
        hdr[100..108].copy_from_slice(mode_s.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", body.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let ck_s = format!("{cksum:06o}\0 ");
        hdr[148..156].copy_from_slice(ck_s.as_bytes());

        let mut out = Vec::with_capacity(512 + body.len().div_ceil(512) * 512 + 1024);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(body);
        let rem = body.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    let tmp = TempDir::new().unwrap();
    let layer_tar = build_ustar_single_file(
        "usr/local/bin/hello-oci",
        0o755,
        b"#!/bin/sh\necho HELLO_FROM_OCI\n",
    );
    let layer_digest = format!("sha256:{}", hex::encode(Sha256::digest(&layer_tar)));

    let host_plat = rsandbox::image::oci::OciPlatform::default_linux_host();
    let config_json = serde_json::to_vec(&serde_json::json!({
        "architecture": host_plat.architecture,
        "os": "linux",
        "config": {
            "Env": [
                "PATH=/usr/local/bin:/usr/bin:/bin",
                "OCI_ORCH_TAG=v1",
                "LD_PRELOAD=/tmp/bad.so"
            ]
        },
        "rootfs": { "type": "layers", "diff_ids": [layer_digest] }
    }))
    .unwrap();
    let config_digest = format!("sha256:{}", hex::encode(Sha256::digest(&config_json)));

    let manifest_json = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "size": config_json.len(),
            "digest": config_digest
        },
        "layers": [
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "size": layer_tar.len(),
                "digest": layer_digest
            }
        ]
    }))
    .unwrap();

    // Minimal local mock OCI Distribution v2 registry over loopback HTTP
    let reg_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let reg_addr = reg_listener.local_addr().unwrap();
    let m_bytes = manifest_json.clone();
    let c_dig = config_digest.clone();
    let c_bytes = config_json.clone();
    let l_dig = layer_digest.clone();
    let l_bytes = layer_tar.clone();
    std::thread::spawn(move || {
        for stream in reg_listener.incoming().flatten() {
            let mb = m_bytes.clone();
            let cd = c_dig.clone();
            let cb = c_bytes.clone();
            let ld = l_dig.clone();
            let lb = l_bytes.clone();
            std::thread::spawn(move || {
                let mut reader = StdBufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    return;
                }
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                        break;
                    }
                }
                let (status, ct, body): (u16, &str, Vec<u8>) =
                    if path == "/v2/team/py-demo/manifests/3.12" {
                        (200, "application/vnd.oci.image.manifest.v1+json", mb)
                    } else if path == format!("/v2/team/py-demo/blobs/{cd}") {
                        (200, "application/vnd.oci.image.config.v1+json", cb)
                    } else if path == format!("/v2/team/py-demo/blobs/{ld}") {
                        (200, "application/octet-stream", lb)
                    } else {
                        (404, "text/plain", b"not found".to_vec())
                    };
                let resp = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let mut s = stream;
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(&body);
                let _ = s.flush();
            });
        }
    });

    let home = tmp.path().join("worker");
    let state_dir = tmp.path().join("controller");
    let bucket = tmp.path().join("bucket");
    fs::create_dir_all(&bucket).unwrap();
    let store_url = format!("file://{}", bucket.display());

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "oci-e2e-node".to_string(),
            rsandbox_bin: rsandbox_bin(),
            home_dir: home.clone(),
            store: Some(WorkerStoreConfig {
                store_url: store_url.clone(),
                s3_endpoint: None,
                s3_region: "us-east-1".into(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes: 4,
            cache_budget_bytes: 0,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Auto,
        })
        .unwrap(),
    );
    let kms: Arc<dyn rsandbox_orch::kms::KeyProvider> =
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("admin-oci-tok".to_string()),
            mcp_token: Some("mcp-oci-tok".to_string()),
            cluster_token: "cluster-oci-tok".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1) MCP token MUST be rejected on Admin `POST /v1/images/pull` (401 Unauthorized)
    let pull_url = format!("http://{api_addr}/v1/images/pull");
    let list_url = format!("http://{api_addr}/v1/images");
    let mcp_url = format!("http://{api_addr}/mcp");
    let oci_ref = format!("oci://{reg_addr}/team/py-demo:3.12");

    let (mcp_reject_status, pulled_json, listed_json, mcp_tools_json) =
        tokio::task::spawn_blocking(move || {
            let pull_body = serde_json::json!({
                "reference": oci_ref,
                "name": "py-demo",
                "insecure_http": true
            })
            .to_string();
            let reject_status = match ureq::post(&pull_url)
                .set("Authorization", "Bearer mcp-oci-tok")
                .set("Content-Type", "application/json")
                .send_string(&pull_body)
            {
                Ok(r) => r.status(),
                Err(ureq::Error::Status(code, _)) => code,
                Err(e) => panic!("unexpected transport error: {e}"),
            };

            // 2) Admin token pulls OCI image cleanly via `POST /v1/images/pull`
            let pull_str = ureq::post(&pull_url)
                .set("Authorization", "Bearer admin-oci-tok")
                .set("Content-Type", "application/json")
                .send_string(&pull_body)
                .unwrap()
                .into_string()
                .unwrap();
            let pull_resp: Value = serde_json::from_str(&pull_str).unwrap();

            // 3) Admin `GET /v1/images` lists the newly pulled OCI image
            let list_str = ureq::get(&list_url)
                .set("Authorization", "Bearer admin-oci-tok")
                .call()
                .unwrap()
                .into_string()
                .unwrap();
            let list_resp: Value = serde_json::from_str(&list_str).unwrap();

            // 4) MCP `tools/list` never exposes image pull/admin operations
            let mcp_body = serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            })
            .to_string();
            let mcp_str = ureq::post(&mcp_url)
                .set("Authorization", "Bearer mcp-oci-tok")
                .set("Content-Type", "application/json")
                .send_string(&mcp_body)
                .unwrap()
                .into_string()
                .unwrap();
            let mcp_resp: Value = serde_json::from_str(&mcp_str).unwrap();

            (reject_status, pull_resp, list_resp, mcp_resp)
        })
        .await
        .unwrap();

    assert_eq!(mcp_reject_status, 401);
    assert_eq!(pulled_json["name"], "py-demo");
    assert_eq!(pulled_json["default_env"]["OCI_ORCH_TAG"], "v1");
    assert!(pulled_json["default_env"].get("LD_PRELOAD").is_none());
    assert!(pulled_json["oci_digest"].as_str().unwrap().starts_with("sha256:"));
    assert!(
        listed_json
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "py-demo")
    );
    let mcp_tools = mcp_tools_json["result"]["tools"].as_array().unwrap();
    assert!(
        !mcp_tools
            .iter()
            .any(|t| t["name"].as_str().unwrap_or("").contains("image"))
    );

    // 5) Bind Profile to the OCI-pulled image, create a sandbox, and perform FS roundtrip
    let prof: SandboxProfile = serde_json::from_value(serde_json::json!({
        "name": "py-oci-prof",
        "image": "py-demo"
    }))
    .unwrap();
    ctrl.upsert_profile(prof).await.unwrap();

    let sbx = ctrl
        .create_sandbox(
            CreateSandboxRequest {
                profile: "py-oci-prof".to_string(),
                sandbox_type: None,
                name: Some("py-oci-sbx".to_string()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(sbx.state, SandboxState::Running);

    ctrl.fs_write(
        &sbx.id,
        FsWriteRequest {
            path: "/workspace/oci.txt".to_string(),
            content: "pulled-via-controller".to_string(),
            encoding: Default::default(),
            append: false,
            auto_wake: true,
        },
    )
    .await
    .unwrap();
    let read_back = ctrl
        .fs_read(
            &sbx.id,
            FsReadRequest {
                path: "/workspace/oci.txt".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(read_back["content"], "pulled-via-controller");

    // 6) Pass 7: Multi-node Controller (no local worker) pulls OCI image -> publishes to S3,
    //    leaves ZERO unpacked rootfs staging dirs behind, caches compressed blobs under `oci-blobs`,
    //    maps upstream registry failures to HTTP 502 `UPSTREAM_ERROR`, and rejects invalid env keys.
    let mn_state = tmp.path().join("multinode-ctrl");
    let mn_bucket = tmp.path().join("multinode-bucket");
    fs::create_dir_all(&mn_bucket).unwrap();
    let mn_ctrl = ControllerEngine::new(
        ControllerConfig {
            state_dir: mn_state.clone(),
            store_url: Some(format!("file://{}", mn_bucket.display())),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: Some("mn-admin-tok".to_string()),
            mcp_token: None,
            cluster_token: "mn-cluster-tok".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 8,
            controller_id: None,
            controller_lease_ttl_secs: 6,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        None,
    )
    .unwrap();

    let mn_manifest = mn_ctrl
        .pull_image(rsandbox_orch::model::PullImageRequest {
            reference: format!("oci://{reg_addr}/team/py-demo:3.12"),
            name: Some("_py-mn".to_string()),
            platform: None,
            username: None,
            password: None,
            registry_token: None,
            insecure_http: true,
            max_unpacked_mb: None,
            use_blob_cache: true,
            force: false,
        })
        .await
        .unwrap();
    assert_eq!(mn_manifest.name, "_py-mn");
    let listed = mn_ctrl.list_images().await.unwrap();
    assert!(listed.iter().any(|image| image.name == "_py-mn"));
    // Staging dir MUST have zero residual unpacked rootfs directories!
    let leftover_staging = fs::read_dir(mn_state.join("oci-staging"))
        .map(|rd| rd.flatten().count())
        .unwrap_or(0);
    assert_eq!(
        leftover_staging, 0,
        "multi-node controller must delete ephemeral unpacked staging dirs after S3 publish"
    );
    assert!(
        mn_state.join("oci-blobs").join("sha256").is_dir(),
        "multi-node controller must persist bounded shared blob cache under state_dir/oci-blobs"
    );

    let cold_worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "cold-oci-worker".into(),
            home_dir: tmp.path().join("cold-worker"),
            store: Some(WorkerStoreConfig {
                store_url: format!("file://{}", mn_bucket.display()),
                ..worker.cfg.store.clone().unwrap()
            }),
            ..worker.cfg.clone()
        })
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let router = build_worker_router(
        Arc::clone(&cold_worker),
        "mn-cluster-tok".into(),
        TicketSigner::new("mn-cluster-tok"),
    );
    let cold_server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    mn_ctrl
        .register_node(WorkerRegisterRequest {
            node_id: cold_worker.cfg.node_id.clone(),
            rpc_url: url,
            direct_url: None,
            capabilities: cold_worker.capabilities.clone(),
            max_sandboxes: cold_worker.cfg.max_sandboxes,
            cache_budget_bytes: cold_worker.cfg.cache_budget_bytes,
            labels: BTreeMap::new(),
            images: Vec::new(),
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();
    mn_ctrl
        .upsert_profile(make_profile("remote-oci", "_py-mn", false, 0, 0))
        .await
        .unwrap();
    let remote = mn_ctrl
        .create_sandbox(
            serde_json::from_value(serde_json::json!({
                "profile": "remote-oci", "auto_start": true
            }))
            .unwrap(),
            None,
        )
        .await
        .unwrap();
    assert_eq!(remote.image_digest, mn_manifest.digest);
    let heartbeat = cold_worker.snapshot_heartbeat_request().await;
    assert!(heartbeat.images.iter().any(|image| image == "_py-mn"));
    assert_eq!(heartbeat.image_digests.get("_py-mn"), mn_manifest.digest.as_ref());
    mn_ctrl.heartbeat_node(heartbeat).await.unwrap();
    let nodes = mn_ctrl.list_nodes().await;
    assert_eq!(nodes[0].image_digests.get("_py-mn"), mn_manifest.digest.as_ref());
    cold_server.abort();

    // Missing tag on upstream registry (HTTP 404) MUST map to 404 NOT_FOUND;
    // unreachable/failing upstream registry MUST map to HTTP 502 UPSTREAM_ERROR (not 500)!
    let not_found_err = mn_ctrl
        .pull_image(rsandbox_orch::model::PullImageRequest {
            reference: format!("oci://{reg_addr}/team/nonexistent:v9"),
            name: Some("py-missing".to_string()),
            platform: None,
            username: None,
            password: None,
            registry_token: None,
            insecure_http: true,
            max_unpacked_mb: None,
            use_blob_cache: true,
            force: false,
        })
        .await
        .unwrap_err();
    assert_eq!(
        not_found_err.code,
        rsandbox_orch::error::OrchErrorCode::NotFound
    );

    let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_reg_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);
    let bad_pull_err = mn_ctrl
        .pull_image(rsandbox_orch::model::PullImageRequest {
            reference: format!("oci://{dead_reg_addr}/team/unreachable:v1"),
            name: Some("py-dead".to_string()),
            platform: None,
            username: None,
            password: None,
            registry_token: None,
            insecure_http: true,
            max_unpacked_mb: None,
            use_blob_cache: true,
            force: false,
        })
        .await
        .unwrap_err();
    assert_eq!(
        bad_pull_err.code,
        rsandbox_orch::error::OrchErrorCode::UpstreamError
    );
    assert_eq!(
        bad_pull_err.code.http_status(),
        axum::http::StatusCode::BAD_GATEWAY
    );

    // Invalid env key containing '=' MUST be rejected with 400 BAD_REQUEST!
    let mut bad_prof: SandboxProfile = serde_json::from_value(serde_json::json!({
        "name": "bad-env-prof",
        "image": "py-mn"
    }))
    .unwrap();
    bad_prof.env.insert("BAD=KEY".to_string(), "1".to_string());
    let env_err = mn_ctrl.upsert_profile(bad_prof).await.unwrap_err();
    assert_eq!(env_err.code, rsandbox_orch::error::OrchErrorCode::BadRequest);

    srv.abort();
}
