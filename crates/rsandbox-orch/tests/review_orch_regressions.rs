mod common;

use axum::http::Method;
use common::bin_path;
use rsandbox::config::{CgroupMode, NetworkPolicy, ResourceLimits, StorageDriverKind};
use rsandbox::image::import::import_image;
use rsandbox::secret::{
    ResolverConfig, SecretResolver, VaultAuthConfig, VaultClientConfig, VaultKvVersion,
    VaultTlsConfig,
};
use rsandbox_orch::api::{
    ControllerRouterOptions, build_controller_router, build_controller_router_with_options,
    build_worker_router,
};
use rsandbox_orch::controller::{
    ControllerConfig, ControllerEngine, ControllerVaultOptions, LiveAuthTokens,
};
use rsandbox_orch::error::{FALLBACK_SAFE_PRE_EXEC, HEADER_FALLBACK_SAFE};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    ArgSpec, CreateSandboxRequest, ExecRequest, ForkSandboxRequest, FsReadRequest, FsWriteRequest,
    KeychainSetRequest, LeaseTicketRequest, SandboxProfile, SandboxToolSpec, SandboxType,
    SnapshotCreateRequest, SyncStrategy, ToolBinding, ToolOutputFormat, TypeSessionMode,
    WorkerRegisterRequest,
};
#[cfg(target_os = "linux")]
use rsandbox_orch::model::{
    CreateSessionRequest, PtyTicketResponse, SessionExecRequest, SessionKind, SessionStatus,
};
use rsandbox_orch::pg_store::PgBusEvent;
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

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
    if let Ok(out) = std::process::Command::new("ldd").arg(host_bin).output() {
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

fn build_minimal_linux_rootfs(dir: &Path) {
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::create_dir_all(dir.join("usr/bin")).unwrap();
    #[cfg(target_os = "linux")]
    {
        for tool in [
            "/bin/sh",
            "/bin/cat",
            "/bin/echo",
            "/bin/mkdir",
            "/bin/sleep",
            "/bin/false",
            "/bin/true",
            "/usr/bin/cat",
            "/usr/bin/echo",
            "/usr/bin/sleep",
            "/usr/bin/printf",
            "/usr/bin/false",
            "/usr/bin/true",
        ] {
            let src = Path::new(tool);
            if src.is_file() {
                copy_linux_elf_with_libs(src, dir);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::write(dir.join("bin/sh"), b"#!/bin/sh\n").unwrap();
    }
}

fn import_test_image(home_dir: &Path, store_url: Option<&str>, name: &str, tmp: &Path) {
    let rootfs = tmp.join(format!("rootfs_{name}"));
    build_minimal_linux_rootfs(&rootfs);
    let obj_store = store_url.map(|u| {
        let parsed = rsandbox::storage::object_store::parse_object_store_config(
            u,
            None,
            "us-east-1".to_string(),
            None,
            None,
            true,
        )
        .unwrap();
        rsandbox::storage::object_store::build_object_store(&parsed).unwrap()
    });
    let ctx = rsandbox::config::AppContext {
        home_dir: home_dir.to_path_buf(),
        sync_mode: rsandbox::config::SyncMode::Off,
        object_store_cfg: None,
        master_kek: None,
    };
    import_image(&ctx, name, &rootfs, true, obj_store.as_deref()).unwrap();
}

fn make_profile(name: &str, image: &str) -> SandboxProfile {
    SandboxProfile {
        name: name.to_string(),
        image: image.to_string(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Auto,
        network_policy: NetworkPolicy::default(),
        allow_cmds: None,
        bind_cli_net: Vec::new(),
        max_net_mb: 16,
        allow_private_net: false,
        limits: ResourceLimits {
            cgroup_mode: CgroupMode::Off,
            ..ResourceLimits::default()
        },
        encrypted: false,
        key_ref: None,
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 0,
        idle_ttl_secs: 0,
        min_warm_pool: 0,
        default_mounts: Vec::new(),
        env: BTreeMap::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    }
}

fn mk_create_req(
    profile: &str,
    sandbox_type: Option<&str>,
    node_selector: BTreeMap<String, String>,
) -> CreateSandboxRequest {
    CreateSandboxRequest {
        profile: profile.to_string(),
        sandbox_type: sandbox_type.map(str::to_string),
        name: None,
        mounts: Vec::new(),
        env: BTreeMap::new(),
        idle_ttl_secs: None,
        auto_start: true,
        node_selector,
        require_linux_exec: false,
    }
}

async fn http_req_with_headers(
    method: &str,
    url: String,
    body: Option<Value>,
    headers: Vec<(String, String)>,
) -> (u16, HashMap<String, String>, String) {
    let method = method.to_string();
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(15))
            .build();
        let mut req = agent.request(&method, &url);
        for (k, v) in &headers {
            req = req.set(k, v);
        }
        let resp = match body {
            Some(v) => req
                .set("Content-Type", "application/json")
                .send_string(&v.to_string()),
            None => req.call(),
        };
        let extract = |r: ureq::Response| {
            let status = r.status();
            let mut hdrs = HashMap::new();
            for name in r.headers_names() {
                if let Some(val) = r.header(&name) {
                    hdrs.insert(name.to_ascii_lowercase(), val.to_string());
                }
            }
            let text = r.into_string().unwrap_or_default();
            (status, hdrs, text)
        };
        match resp {
            Ok(r) => extract(r),
            Err(ureq::Error::Status(_, r)) => extract(r),
            Err(e) => panic!("HTTP {method} {url} transport error: {e}"),
        }
    })
    .await
    .unwrap()
}

// -------------------- Minimal Mock Vault Server --------------------

struct MockVault {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockVault {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(hp) = self.addr.strip_prefix("http://") {
            let _ = std::net::TcpStream::connect(hp);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_vault(kv2: HashMap<String, Value>) -> MockVault {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let kv2 = Arc::new(kv2);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let kv = Arc::clone(&kv2);
            thread::spawn(move || {
                let _ = handle_mock_vault_conn(stream, &kv);
            });
        }
    });
    MockVault {
        addr: format!("http://127.0.0.1:{port}"),
        stop,
        handle: Some(handle),
    }
}

fn handle_mock_vault_conn(
    mut stream: std::net::TcpStream,
    kv2: &HashMap<String, Value>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(&stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let path = parts[1].split('?').next().unwrap_or(parts[1]).to_string();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        if line.trim().is_empty() {
            break;
        }
    }
    drop(reader);
    let (status, body) = if path == "/v1/auth/kubernetes/login" {
        (
            200,
            serde_json::to_vec(&json!({
                "auth": { "client_token": "hvs.mock-tok", "lease_duration": 300, "renewable": true }
            }))
            .unwrap(),
        )
    } else if let Some(rel) = path.strip_prefix("/v1/")
        && let Some(doc) = kv2.get(rel)
    {
        (
            200,
            serde_json::to_vec(&json!({ "data": { "data": doc, "metadata": { "version": 1 } } }))
                .unwrap(),
        )
    } else {
        (404, br#"{"errors":[]}"#.to_vec())
    };
    let resp = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()
}

// ==================== OR-03 + OR-04 + SU-13 (Vault Direct Guards & Snapshot Restore Sync) ====================

#[tokio::test]
async fn or_03_and_or_04_vault_keychain_direct_guards_and_snapshot_restore_sync() {
    let tmp = TempDir::new().unwrap();
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("ctrl");
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    import_test_image(&worker_home, None, "img-vault", tmp.path());

    let mut kv2 = HashMap::new();
    kv2.insert(
        "secret/data/app".to_string(),
        json!({ "api_key": "VAULT_SECRET_OR04_VALUE" }),
    );
    let vault = spawn_mock_vault(kv2);

    let jwt_path = tmp.path().join("sa.jwt");
    fs::write(&jwt_path, "mock-sa-jwt").unwrap();
    let resolver = Arc::new(
        SecretResolver::from_config(ResolverConfig {
            vault_client_cfg: Some(VaultClientConfig {
                addr: vault.addr.clone(),
                namespace: None,
                auth: VaultAuthConfig::Kubernetes {
                    role: "rsandbox-controller".into(),
                    mount: "kubernetes".into(),
                    jwt_path,
                },
                tls: VaultTlsConfig::default(),
                default_kv_version: VaultKvVersion::V2,
                explicit_kv_mount: None,
                timeout: Duration::from_secs(5),
            }),
            vault_config_error: None,
            secret_path: None,
            secret_file: None,
            cache_ttl: Duration::from_secs(5),
            keychain_allowed_prefixes: vec!["secret/app".into()],
        })
        .unwrap(),
    );

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-vault".into(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 8,
            cache_budget_bytes: 256 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );

    let cluster_tok = "private-cluster-tok-or03-04";
    let api_tok = "private-api-tok-or03-04";
    let ctrl = ControllerEngine::new_async_with_options(
        ControllerConfig {
            state_dir,
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: false,
            api_token: Some(api_tok.into()),
            mcp_token: None,
            cluster_token: cluster_tok.into(),
            node_timeout_secs: 30,
            standalone_direct_url: Some("http://127.0.0.1:0".into()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-vault".into()),
            controller_lease_ttl_secs: 10,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        Some(Arc::clone(&worker)),
        ControllerVaultOptions {
            secret_resolver: Some(resolver),
            live_auth: Some(Arc::new(LiveAuthTokens::new(Some(api_tok.into()), None))),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let app = build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions {
            expose_mcp: false,
            ui_enabled: false,
            ui_dir: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    ctrl.upsert_profile(make_profile("p-vault", "img-vault"))
        .await
        .unwrap();
    let sbx = ctrl
        .create_sandbox(mk_create_req("p-vault", None, BTreeMap::new()), None)
        .await
        .unwrap();

    // Seed both a Vault ref and a literal keychain entry.
    ctrl.keychain_set(
        &sbx.id,
        "api_secret",
        KeychainSetRequest {
            value: None,
            vault_ref: Some("vault://secret/app#api_key".into()),
            db_path: "/workspace/data.db".into(),
            auto_wake: true,
        },
    )
    .await
    .unwrap();
    ctrl.keychain_set(
        &sbx.id,
        "plain_key",
        KeychainSetRequest {
            value: Some("PLAIN_LITERAL_42".into()),
            vault_ref: None,
            db_path: "/workspace/data.db".into(),
            auto_wake: true,
        },
    )
    .await
    .unwrap();
    assert!(ctrl.get_sandbox(&sbx.id).await.unwrap().has_vault_keychain);

    // Mint a direct worker lease ticket and test OR-03 direct guards + SU-13 header.
    let ticket = ctrl
        .issue_lease_ticket(&sbx.id, LeaseTicketRequest { ttl_secs: 60 })
        .await
        .unwrap();
    let tick_hdrs = vec![("X-Lease-Ticket".to_string(), ticket.ticket.clone())];

    // 1. Direct GET on Vault key MUST fail with 403 + pre-exec fallback header, without disclosing vault_ref.
    let (st, hdrs, body) = http_req_with_headers(
        "GET",
        format!("{base}/worker/v1/sandboxes/{}/keychain/api_secret", sbx.id),
        None,
        tick_hdrs.clone(),
    )
    .await;
    assert_eq!(st, 403, "direct GET of Vault key must be 403: {body}");
    assert_eq!(
        hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str),
        Some(FALLBACK_SAFE_PRE_EXEC)
    );
    assert!(!body.contains("vault://"), "must not disclose raw vault_ref: {body}");

    // 2. Direct GET on literal key on the same sandbox still succeeds.
    let (st_lit, _, body_lit) = http_req_with_headers(
        "GET",
        format!("{base}/worker/v1/sandboxes/{}/keychain/plain_key", sbx.id),
        None,
        tick_hdrs.clone(),
    )
    .await;
    assert_eq!(st_lit, 200, "literal key GET failed: {body_lit}");
    assert!(body_lit.contains("PLAIN_LITERAL_42"));

    // 3. Direct PUT attempting to overwrite Vault key with a literal MUST fail with 403 + pre-exec header.
    let (st_put, hdrs_put, body_put) = http_req_with_headers(
        "PUT",
        format!("{base}/worker/v1/sandboxes/{}/keychain/api_secret", sbx.id),
        Some(json!({ "value": "clobbered" })),
        tick_hdrs.clone(),
    )
    .await;
    assert_eq!(st_put, 403, "direct PUT on Vault sandbox must be 403: {body_put}");
    assert_eq!(
        hdrs_put.get(HEADER_FALLBACK_SAFE).map(String::as_str),
        Some(FALLBACK_SAFE_PRE_EXEC)
    );
    assert!(worker.slot_has_vault_keychain(&sbx.id).await);

    // 4. Direct DELETE MUST also fail with 403 + pre-exec header.
    let (st_del, hdrs_del, _) = http_req_with_headers(
        "DELETE",
        format!("{base}/worker/v1/sandboxes/{}/keychain/api_secret", sbx.id),
        None,
        tick_hdrs.clone(),
    )
    .await;
    assert_eq!(st_del, 403);
    assert_eq!(
        hdrs_del.get(HEADER_FALLBACK_SAFE).map(String::as_str),
        Some(FALLBACK_SAFE_PRE_EXEC)
    );

    // 5. OR-04: Snapshot with Vault ref -> delete Vault ref -> restore snapshot -> Controller syncs has_vault_keychain=true!
    ctrl.snapshot_create(
        &sbx.id,
        SnapshotCreateRequest {
            name: "snap_with_vault".into(),
            auto_wake: true,
        },
    )
    .await
    .unwrap();
    ctrl.keychain_delete(&sbx.id, "api_secret", None, true)
        .await
        .unwrap();
    assert!(
        !ctrl.get_sandbox(&sbx.id).await.unwrap().has_vault_keychain,
        "has_vault_keychain must become false after deleting the only Vault key"
    );
    ctrl.snapshot_create(
        &sbx.id,
        SnapshotCreateRequest {
            name: "snap_without_vault".into(),
            auto_wake: true,
        },
    )
    .await
    .unwrap();

    let restore_val = ctrl
        .snapshot_restore(&sbx.id, "snap_with_vault", true)
        .await
        .unwrap();
    assert!(
        restore_val.get("_has_vault_refs").is_none(),
        "internal _has_vault_refs marker must be stripped before returning to callers"
    );
    assert!(
        ctrl.get_sandbox(&sbx.id).await.unwrap().has_vault_keychain,
        "OR-04: Controller has_vault_keychain must resync to true after snapshot_restore"
    );

    #[cfg(target_os = "linux")]
    {
        // Controller exec MUST succeed (previously failed with 403 because Controller passed resolved_keychain_values=None!).
        let exec_res = ctrl
            .exec_sandbox(
                &sbx.id,
                ExecRequest {
                    keychain_keys: None,
                    command: vec!["/bin/sh".into(), "-c".into(), "echo EXEC_AFTER_RESTORE_OK".into()],
                    workdir: "/workspace".into(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(10_000),
                    max_output_bytes: None,
                    auto_wake: true,
                    extra_mounts: Vec::new(),
                },
            )
            .await
            .expect("Controller exec after Vault snapshot_restore must succeed");
        assert_eq!(exec_res.exit_code, Some(0));
        assert!(exec_res.stdout.contains("EXEC_AFTER_RESTORE_OK"));
    }

    // Reverse restore (back to pre-Vault snapshot) also resets Controller flag to false.
    ctrl.snapshot_restore(&sbx.id, "snap_without_vault", true)
        .await
        .unwrap();
    assert!(
        !ctrl.get_sandbox(&sbx.id).await.unwrap().has_vault_keychain,
        "Controller has_vault_keychain must resync to false after restoring pre-Vault snapshot"
    );

    srv.abort();
}

// ==================== OR-05 (Cross-Node Fork Overwrites Stale Local Cache) ====================

#[tokio::test]
async fn or_05_cross_node_fork_overwrites_stale_dirty_local_cache() {
    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let home_a = tmp.path().join("worker_a");
    let home_b = tmp.path().join("worker_b");
    let state_dir = tmp.path().join("ctrl");
    for d in [&bucket_dir, &home_a, &home_b, &state_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let store_url = format!("file://{}", bucket_dir.display());
    import_test_image(&home_a, Some(&store_url), "img-fork", tmp.path());

    let cluster_tok = "cluster-tok-or05";
    let mk_worker = |node_id: &str, home: std::path::PathBuf| {
        Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: node_id.into(),
                rsandbox_bin: bin_path("rsandbox"),
                home_dir: home,
                store: Some(WorkerStoreConfig {
                    store_url: store_url.clone(),
                    s3_endpoint: None,
                    s3_region: "us-east-1".into(),
                    s3_access_key: None,
                    s3_secret_key: None,
                    s3_path_style: false,
                }),
                max_sandboxes: 8,
                cache_budget_bytes: 256 * 1024 * 1024,
                allowed_host_mount_roots: Vec::new(),
                labels: BTreeMap::from([("zone".into(), node_id.into())]),
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Off,
            })
            .unwrap(),
        )
    };
    let worker_a = mk_worker("node-a", home_a.clone());
    let worker_b = mk_worker("node-b", home_b.clone());

    let signer = TicketSigner::new(cluster_tok);
    let serve_worker = |w: Arc<WorkerEngine>, tok: String, s: TicketSigner| async move {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let app = build_worker_router(w, tok, s);
        let h = tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        (url, h)
    };
    let (url_a, srv_a) = serve_worker(Arc::clone(&worker_a), cluster_tok.into(), signer.clone()).await;
    let (url_b, srv_b) = serve_worker(Arc::clone(&worker_b), cluster_tok.into(), signer).await;

    let ctrl = ControllerEngine::new_async_with_options(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: false,
            api_token: None,
            mcp_token: None,
            cluster_token: cluster_tok.into(),
            node_timeout_secs: 60,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-or05".into()),
            controller_lease_ttl_secs: 10,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        None,
        ControllerVaultOptions::default(),
    )
    .await
    .unwrap();

    for (w, url) in [(&worker_a, &url_a), (&worker_b, &url_b)] {
        let (imgs, digests) = w.scan_local_images_async().await;
        ctrl.register_node(WorkerRegisterRequest {
            node_id: w.cfg.node_id.clone(),
            rpc_url: url.clone(),
            direct_url: Some(url.clone()),
            capabilities: w.capabilities.clone(),
            max_sandboxes: w.cfg.max_sandboxes,
            cache_budget_bytes: w.cfg.cache_budget_bytes,
            labels: w.cfg.labels.clone(),
            images: imgs,
            image_digests: digests,
        })
        .await
        .unwrap();
    }

    ctrl.upsert_profile(make_profile("p-fork", "img-fork"))
        .await
        .unwrap();

    let src = ctrl
        .create_sandbox(
            mk_create_req("p-fork", None, BTreeMap::from([("zone".into(), "node-a".into())])),
            None,
        )
        .await
        .unwrap();
    assert_eq!(src.assigned_node.as_deref(), Some("node-a"));
    let src_rsbx_id = src.rsandbox_id.clone().unwrap();

    ctrl.fs_write(
        &src.id,
        FsWriteRequest {
            path: "/workspace/hello.txt".into(),
            content: "authoritative-from-a".into(),
            encoding: Default::default(),
            append: false,
            create_new: false,
            auto_wake: true,
        },
    )
    .await
    .unwrap();
    ctrl.checkpoint_sandbox(&src.id).await.unwrap();

    // Plant a stale dirty local cache copy of `src_rsbx_id` on `node-b` (with missing sync state
    // and conflicting local file contents, simulating a prior crash/eviction on `node-b`).
    let stale_src_dir = home_b.join("sandboxes").join(&src_rsbx_id);
    fs::create_dir_all(stale_src_dir.join("workspace")).unwrap();
    fs::copy(
        home_a.join("sandboxes").join(&src_rsbx_id).join("config.json"),
        stale_src_dir.join("config.json"),
    )
    .unwrap();
    fs::write(
        stale_src_dir.join("workspace").join("hello.txt"),
        b"STALE_CONFLICTING_DIRTY_DATA",
    )
    .unwrap();

    // Cross-node fork scheduled onto `node-b` MUST force-pull remote authoritative state and succeed!
    let child = ctrl
        .fork_sandbox(
            &src.id,
            ForkSandboxRequest {
                node_selector: BTreeMap::from([("zone".into(), "node-b".into())]),
                start: true,
                ..Default::default()
            },
            None,
        )
        .await
        .expect("OR-05: cross-node fork onto node with stale dirty local cache must succeed");
    assert_eq!(child.assigned_node.as_deref(), Some("node-b"));

    let read_val = ctrl
        .fs_read(
            &child.id,
            FsReadRequest {
                path: "/workspace/hello.txt".into(),
                max_bytes: 1024,
                auto_wake: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(read_val["content"].as_str(), Some("authoritative-from-a"));

    srv_a.abort();
    srv_b.abort();
}

// ==================== OR-08 (MCP Sessionless Progress & Cancel Isolation) ====================

#[cfg(target_os = "linux")]
#[tokio::test]
async fn or_08_mcp_sessionless_progress_and_cancel_isolation() {
    let tmp = TempDir::new().unwrap();
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("ctrl");
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    import_test_image(&worker_home, None, "img-mcp", tmp.path());

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-mcp".into(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 8,
            cache_budget_bytes: 256 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let ctrl = ControllerEngine::new_async_with_options(
        ControllerConfig {
            state_dir,
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: false,
            api_token: Some("api-tok-or08".into()),
            mcp_token: Some("mcp-tok-or08".into()),
            cluster_token: "cluster-tok-or08".into(),
            node_timeout_secs: 30,
            standalone_direct_url: Some("http://127.0.0.1:0".into()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-or08".into()),
            controller_lease_ttl_secs: 10,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        Some(Arc::clone(&worker)),
        ControllerVaultOptions {
            live_auth: Some(Arc::new(LiveAuthTokens::new(
                Some("api-tok-or08".into()),
                Some("mcp-tok-or08".into()),
            ))),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    ctrl.upsert_profile(make_profile("p-mcp", "img-mcp"))
        .await
        .unwrap();
    ctrl.upsert_type(SandboxType {
        name: "t-mcp".into(),
        profile: "p-mcp".into(),
        description: "MCP isolation test".into(),
        session_mode: TypeSessionMode::Stateful,
        default_mounts: Vec::new(),
        tools: vec![SandboxToolSpec {
            name: "run_sh".into(),
            description: "run sh".into(),
            input_schema: json!({
                "type": "object",
                "properties": { "cmd": { "type": "string" } },
                "required": ["cmd"],
                "additionalProperties": false
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/sh".into(),
                args: vec![
                    ArgSpec::Literal { value: "-c".into() },
                    ArgSpec::Param {
                        name: "cmd".into(),
                        prefix: None,
                        omit_if_empty: false,
                    },
                ],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: BTreeMap::new(),
                workdir: "/workspace".into(),
                timeout_ms: Some(15_000),
                output_format: ToolOutputFormat::Text,
            },
        }],
        updated_at: chrono::Utc::now(),
    })
    .await
    .unwrap();

    let sbx = ctrl
        .create_sandbox(mk_create_req("p-mcp", Some("t-mcp"), BTreeMap::new()), None)
        .await
        .unwrap();

    let app = build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions {
            expose_mcp: true,
            ui_enabled: false,
            ui_dir: None,
        },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mcp_url = format!("{base}/mcp/sandboxes/{}", sbx.id);
    let mcp_auth = vec![("Authorization".to_string(), "Bearer mcp-tok-or08".to_string())];

    // Open a sessionless SSE stream (no Mcp-Session-Id) and assert it receives NO progress frames.
    let (sse_ready_tx, sse_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let leaked_progress = Arc::new(AtomicBool::new(false));
    let leaked_bg = Arc::clone(&leaked_progress);
    let sse_url = mcp_url.clone();
    let sse_task = tokio::task::spawn_blocking(move || {
        let resp = ureq::get(&sse_url)
            .set("Authorization", "Bearer mcp-tok-or08")
            .call()
            .unwrap();
        let reader = BufReader::new(resp.into_reader());
        let mut ready = Some(sse_ready_tx);
        for line in reader.lines().map_while(std::result::Result::ok) {
            if line.starts_with(": connected")
                && let Some(tx) = ready.take()
            {
                let _ = tx.send(());
            }
            if let Some(data) = line.strip_prefix("data: ")
                && let Ok(v) = serde_json::from_str::<Value>(data)
                && v["method"] == "notifications/progress"
            {
                leaked_bg.store(true, Ordering::Release);
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(5), sse_ready_rx)
        .await
        .unwrap()
        .unwrap();

    // 1. Pre-cancel with sessionless notifications/cancelled MUST NOT pre-cancel the next sessionless call!
    let (st_c, _, _) = http_req_with_headers(
        "POST",
        mcp_url.clone(),
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "shared-id-1" }
        })),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st_c, 202);

    let (st_call, _, body_call) = http_req_with_headers(
        "POST",
        mcp_url.clone(),
        Some(json!({
            "jsonrpc": "2.0",
            "id": "shared-id-1",
            "method": "tools/call",
            "params": {
                "name": "run_sh",
                "arguments": { "cmd": "echo SESSIONLESS_SECRET_PROGRESS_LINE" },
                "_meta": { "progressToken": "tok-sessionless" }
            }
        })),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(st_call, 200, "sessionless tools/call failed: {body_call}");
    let v: Value = serde_json::from_str(&body_call).unwrap();
    assert_eq!(v["result"]["isError"], false, "must not be pre-cancelled: {body_call}");
    assert!(v["result"]["content"][0]["text"].as_str().unwrap().contains("SESSIONLESS_SECRET_PROGRESS_LINE"));

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !leaked_progress.load(Ordering::Acquire),
        "OR-08: sessionless SSE stream MUST NOT receive progress events"
    );

    // 2. Initialize a real session and verify sessionless cancel cannot kill its in-flight call.
    let (init_st, init_hdrs, _) = http_req_with_headers(
        "POST",
        mcp_url.clone(),
        Some(json!({
            "jsonrpc": "2.0",
            "id": "i1",
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } }
        })),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(init_st, 200);
    let sid = init_hdrs.get("mcp-session-id").unwrap().clone();
    let mut sess_hdrs = mcp_auth.clone();
    sess_hdrs.push(("Mcp-Session-Id".into(), sid));

    let call_url = mcp_url.clone();
    let call_hdrs = sess_hdrs.clone();
    let slow_task = tokio::spawn(async move {
        http_req_with_headers(
            "POST",
            call_url,
            Some(json!({
                "jsonrpc": "2.0",
                "id": "shared-id-2",
                "method": "tools/call",
                "params": { "name": "run_sh", "arguments": { "cmd": "sleep 10" } }
            })),
            call_hdrs,
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Sessionless cancel with same requestId must be ignored.
    let (sc_st, _, _) = http_req_with_headers(
        "POST",
        mcp_url.clone(),
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "shared-id-2" }
        })),
        mcp_auth.clone(),
    )
    .await;
    assert_eq!(sc_st, 202);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(!slow_task.is_finished(), "sessionless cancel must NOT kill session-scoped call");

    // Matching session cancel DOES cancel promptly.
    let (ok_c, _, _) = http_req_with_headers(
        "POST",
        mcp_url.clone(),
        Some(json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": "shared-id-2" }
        })),
        sess_hdrs,
    )
    .await;
    assert_eq!(ok_c, 202);
    let (res_st, _, res_body) = tokio::time::timeout(Duration::from_secs(5), slow_task)
        .await
        .expect("matching session cancel must stop call promptly")
        .unwrap();
    assert_eq!(res_st, 200);
    assert!(res_body.contains("cancelled"), "expected cancelled result: {res_body}");

    sse_task.abort();
    srv.abort();
}

// ==================== OR-09 (Hardened eval_shell in Persistent Shell Session) ====================

#[cfg(target_os = "linux")]
#[tokio::test]
async fn or_09_eval_shell_resists_printf_cat_shadowing_empty_path_and_set_e() {
    let tmp = TempDir::new().unwrap();
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("ctrl");
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    import_test_image(&worker_home, None, "img-sh", tmp.path());

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-sh".into(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 8,
            cache_budget_bytes: 256 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let ctrl = ControllerEngine::new_async_with_options(
        ControllerConfig {
            state_dir,
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: false,
            api_token: None,
            mcp_token: None,
            cluster_token: "cluster-tok-or09".into(),
            node_timeout_secs: 30,
            standalone_direct_url: Some("http://127.0.0.1:0".into()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-or09".into()),
            controller_lease_ttl_secs: 10,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        Some(Arc::clone(&worker)),
        ControllerVaultOptions::default(),
    )
    .await
    .unwrap();

    ctrl.upsert_profile(make_profile("p-sh", "img-sh"))
        .await
        .unwrap();
    let sbx = ctrl
        .create_sandbox(mk_create_req("p-sh", None, BTreeMap::new()), None)
        .await
        .unwrap();

    let sess = ctrl
        .session_create(
            &sbx.id,
            CreateSessionRequest {
                kind: SessionKind::Shell,
                workdir: "/workspace".into(),
                env: BTreeMap::new(),
                keychain_keys: Some(Vec::new()),
                idle_timeout_secs: None,
                auto_wake: true,
            },
        )
        .await
        .unwrap();

    // Turn 1: shadow printf & cat as functions AND clear PATH -> must NOT hang!
    let r1 = ctrl
        .session_exec(
            &sbx.id,
            &sess.session_id,
            SessionExecRequest {
                code: "printf() { echo SHADOWED; }; cat() { echo BADCAT; }; PATH=\"\"; echo TURN_1_OK".into(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(r1.exit_code, 0, "turn 1 failed: {r1:?}");
    assert!(!r1.timed_out);
    assert!(r1.stdout.contains("TURN_1_OK"), "turn 1 stdout: {:?}", r1.stdout);

    // Turn 2: still with PATH="" and shadowed printf/cat + single quotes inside code!
    let r2 = ctrl
        .session_exec(
            &sbx.id,
            &sess.session_id,
            SessionExecRequest {
                code: "echo 'TURN_2_QUOTE_OK'; export PATH=/bin:/usr/bin".into(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(r2.exit_code, 0, "turn 2 failed: {r2:?}");
    assert!(r2.stdout.contains("TURN_2_QUOTE_OK"), "turn 2 stdout: {:?}", r2.stdout);

    // Turn 3: `set -e; false` must return exit_code=1 WITHOUT killing the persistent shell!
    let r3 = ctrl
        .session_exec(
            &sbx.id,
            &sess.session_id,
            SessionExecRequest {
                code: "set -e; false".into(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(r3.exit_code, 1, "expected exit_code 1 from `set -e; false`, got: {r3:?}");

    // Turn 4: session is still alive and Running!
    let list = ctrl.session_list(&sbx.id).await.unwrap();
    assert!(
        list.iter()
            .any(|s| s.session_id == sess.session_id && s.status == SessionStatus::Running),
        "shell session must remain Running after `set -e; false`: {list:?}"
    );
    let r4 = ctrl
        .session_exec(
            &sbx.id,
            &sess.session_id,
            SessionExecRequest {
                code: "echo ALIVE_AFTER_SET_E".into(),
                timeout_ms: Some(5_000),
                max_output_bytes: None,
                auto_attach_images: false,
                auto_wake: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(r4.exit_code, 0);
    assert!(r4.stdout.contains("ALIVE_AFTER_SET_E"));
}

// ==================== SU-05 (PTY WebSocket First-Frame Auth) ====================

#[cfg(target_os = "linux")]
fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x31u8, 0x41, 0x59, 0x26];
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

#[cfg(target_os = "linux")]
async fn open_raw_ws(
    host_port: &str,
    path_and_query: &str,
    origin: Option<&str>,
) -> (String, tokio::net::TcpStream) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(host_port).await.unwrap();
    let origin_line = origin
        .map(|o| format!("Origin: {o}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         {origin_line}\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut hdr_buf = Vec::new();
    let mut b = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut b).await.unwrap();
        assert!(n > 0, "unexpected EOF reading WS response headers");
        hdr_buf.push(b[0]);
    }
    (String::from_utf8_lossy(&hdr_buf).into_owned(), stream)
}

#[cfg(target_os = "linux")]
async fn read_ws_until_close_or_marker(
    stream: &mut tokio::net::TcpStream,
    marker: Option<&str>,
    max_wait: Duration,
) -> (String, Option<u16>) {
    use tokio::io::AsyncReadExt;
    let mut captured = Vec::new();
    let mut close_code = None;
    let deadline = tokio::time::Instant::now() + max_wait;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let mut b2 = [0u8; 2];
        match tokio::time::timeout(rem, stream.read_exact(&mut b2)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let opcode = b2[0] & 0x0f;
        let len_byte = b2[1] & 0x7f;
        let len: usize = match len_byte {
            126 => {
                let mut ext = [0u8; 2];
                if stream.read_exact(&mut ext).await.is_err() {
                    break;
                }
                u16::from_be_bytes(ext) as usize
            }
            127 => {
                let mut ext = [0u8; 8];
                if stream.read_exact(&mut ext).await.is_err() {
                    break;
                }
                u64::from_be_bytes(ext) as usize
            }
            n => n as usize,
        };
        let mut payload = vec![0u8; len];
        if len > 0 && stream.read_exact(&mut payload).await.is_err() {
            break;
        }
        if opcode == 0x8 {
            if payload.len() >= 2 {
                close_code = Some(u16::from_be_bytes([payload[0], payload[1]]));
            }
            break;
        }
        if opcode == 0x1 || opcode == 0x2 {
            captured.extend_from_slice(&payload);
            if let Some(m) = marker
                && String::from_utf8_lossy(&captured).contains(m)
            {
                break;
            }
        }
    }
    (String::from_utf8_lossy(&captured).into_owned(), close_code)
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn su_05_pty_ws_first_frame_auth_rejects_query_invalid_replay_origin_and_timeout() {
    use tokio::io::AsyncWriteExt;

    let tmp = TempDir::new().unwrap();
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("ctrl");
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    import_test_image(&worker_home, None, "img-pty", tmp.path());

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-pty".into(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 8,
            cache_budget_bytes: 256 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let ctrl = ControllerEngine::new_async_with_options(
        ControllerConfig {
            state_dir,
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: false,
            api_token: Some("api-tok-su05".into()),
            mcp_token: None,
            cluster_token: "cluster-tok-su05".into(),
            node_timeout_secs: 30,
            standalone_direct_url: Some("http://127.0.0.1:0".into()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-su05".into()),
            controller_lease_ttl_secs: 10,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        Some(Arc::clone(&worker)),
        ControllerVaultOptions {
            live_auth: Some(Arc::new(LiveAuthTokens::new(Some("api-tok-su05".into()), None))),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    ctrl.upsert_profile(make_profile("p-pty", "img-pty"))
        .await
        .unwrap();
    let sbx = ctrl
        .create_sandbox(mk_create_req("p-pty", None, BTreeMap::new()), None)
        .await
        .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_port = listener.local_addr().unwrap().to_string();
    let base = format!("http://{host_port}");
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let auth_hdr = vec![("Authorization".to_string(), "Bearer api-tok-su05".to_string())];
    let mint_ticket = || async {
        let (st, _, b) = http_req_with_headers(
            "POST",
            format!("{base}/v1/sandboxes/{}/pty/ticket", sbx.id),
            Some(json!({ "auto_wake": true })),
            auth_hdr.clone(),
        )
        .await;
        assert_eq!(st, 200, "mint pty ticket failed: {b}");
        serde_json::from_str::<PtyTicketResponse>(&b).unwrap()
    };

    let pt = mint_ticket().await;

    // 1. `?ticket=...` on BOTH controller and worker PTY WS routes MUST return 400 Bad Request.
    for path in [
        format!("{}?ticket={}&cols=80&rows=24", pt.ws_path, pt.ticket),
        format!("/worker/v1/sandboxes/{}/pty?ticket={}&cols=80&rows=24", sbx.id, pt.ticket),
    ] {
        let (hdr, _) = open_raw_ws(&host_port, &path, None).await;
        assert!(hdr.starts_with("HTTP/1.1 400"), "expected 400 for query ticket on {path}, got: {hdr}");
    }

    // 2. Cross-origin header on controller PTY WS rejected at upgrade with 403.
    let (hdr_origin, _) = open_raw_ws(
        &host_port,
        &format!("{}?cols=80&rows=24", pt.ws_path),
        Some("https://evil.example"),
    )
    .await;
    assert!(hdr_origin.starts_with("HTTP/1.1 403"), "expected 403 for cross-origin, got: {hdr_origin}");

    // 3. Non-auth first frame (`resize`) MUST close with 1008 auth error without spawning PTY.
    let (hdr, mut ws) = open_raw_ws(&host_port, &format!("{}?cols=80&rows=24", pt.ws_path), None).await;
    assert!(hdr.starts_with("HTTP/1.1 101"));
    ws.write_all(&encode_ws_client_frame(0x1, br#"{"type":"resize","cols":80,"rows":24}"#))
        .await
        .unwrap();
    let (out, code) = read_ws_until_close_or_marker(&mut ws, None, Duration::from_secs(3)).await;
    assert_eq!(code, Some(1008), "expected 1008 policy close on non-auth frame: {out:?}");
    assert!(out.contains("PTY auth error"), "expected auth error message: {out:?}");
    assert!(ctrl.list_execs(&sbx.id).await.unwrap().is_empty());

    // 4. Invalid ticket in auth frame MUST close with 1008 without spawning PTY.
    let (hdr, mut ws) = open_raw_ws(&host_port, &format!("{}?cols=80&rows=24", pt.ws_path), None).await;
    assert!(hdr.starts_with("HTTP/1.1 101"));
    ws.write_all(&encode_ws_client_frame(0x1, br#"{"type":"auth","ticket":"forged.ticket"}"#))
        .await
        .unwrap();
    let (out, code) = read_ws_until_close_or_marker(&mut ws, None, Duration::from_secs(3)).await;
    assert_eq!(code, Some(1008));
    assert!(out.contains("PTY auth error"));
    assert!(ctrl.list_execs(&sbx.id).await.unwrap().is_empty());

    // 5. Auth timeout (send nothing) closes cleanly after ~5s without spawning PTY.
    let (hdr, mut ws) = open_raw_ws(&host_port, &format!("{}?cols=80&rows=24", pt.ws_path), None).await;
    assert!(hdr.starts_with("HTTP/1.1 101"));
    let (out_to, code_to) = read_ws_until_close_or_marker(&mut ws, None, Duration::from_secs(7)).await;
    assert_eq!(code_to, Some(1008), "expected 1008 on auth timeout: {out_to:?}");
    assert!(out_to.contains("timed out"), "expected timeout error: {out_to:?}");
    assert!(ctrl.list_execs(&sbx.id).await.unwrap().is_empty());

    // 6. Valid first-frame auth on worker direct route succeeds AND replay fails!
    let worker_ws_path = format!("/worker/v1/sandboxes/{}/pty?cols=80&rows=24&shell=/bin/sh", sbx.id);
    let (hdr, mut ws) = open_raw_ws(&host_port, &worker_ws_path, None).await;
    assert!(hdr.starts_with("HTTP/1.1 101"));
    let auth_frame = json!({ "type": "auth", "ticket": pt.ticket }).to_string();
    ws.write_all(&encode_ws_client_frame(0x1, auth_frame.as_bytes()))
        .await
        .unwrap();
    ws.write_all(&encode_ws_client_frame(0x2, b"echo SU05_FIRST_FRAME_OK; exit 0\n"))
        .await
        .unwrap();
    let (out_ok, _) =
        read_ws_until_close_or_marker(&mut ws, Some("SU05_FIRST_FRAME_OK"), Duration::from_secs(10))
            .await;
    assert!(out_ok.contains("SU05_FIRST_FRAME_OK"), "valid first-frame PTY failed: {out_ok:?}");

    // Replay of the exact same single-use ticket MUST be rejected with 1008.
    let (hdr, mut ws_rep) = open_raw_ws(&host_port, &worker_ws_path, None).await;
    assert!(hdr.starts_with("HTTP/1.1 101"));
    ws_rep
        .write_all(&encode_ws_client_frame(0x1, auth_frame.as_bytes()))
        .await
        .unwrap();
    let (out_rep, code_rep) =
        read_ws_until_close_or_marker(&mut ws_rep, None, Duration::from_secs(3)).await;
    assert_eq!(code_rep, Some(1008), "replayed ticket must close with 1008: {out_rep:?}");
    assert!(out_rep.contains("already been used"), "expected replay message: {out_rep:?}");

    srv.abort();
}

// ==================== SU-13 (Direct Worker X-Rsandbox-Fallback-Safe Header) ====================

#[tokio::test]
async fn su_13_direct_worker_fallback_header_present_pre_exec_and_absent_post_exec() {
    let tmp = TempDir::new().unwrap();
    let worker_home = tmp.path().join("worker");
    let state_dir = tmp.path().join("ctrl");
    fs::create_dir_all(&worker_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    import_test_image(&worker_home, None, "img-fb", tmp.path());

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "node-fb".into(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 8,
            cache_budget_bytes: 256 * 1024 * 1024,
            allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(),
            lease_ttl_secs: 60,
            cgroup_root: None,
            cgroup_mode: CgroupMode::Off,
        })
        .unwrap(),
    );
    let cluster_tok = "cluster-tok-su13";
    let ctrl = ControllerEngine::new_async_with_options(
        ControllerConfig {
            state_dir,
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: false,
            api_token: None,
            mcp_token: None,
            cluster_token: cluster_tok.into(),
            node_timeout_secs: 30,
            standalone_direct_url: Some("http://127.0.0.1:0".into()),
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: None,
            db_max_connections: 4,
            controller_id: Some("ctrl-su13".into()),
            controller_lease_ttl_secs: 10,
        },
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        Some(Arc::clone(&worker)),
        ControllerVaultOptions::default(),
    )
    .await
    .unwrap();

    ctrl.upsert_profile(make_profile("p-fb", "img-fb"))
        .await
        .unwrap();
    let sbx = ctrl
        .create_sandbox(mk_create_req("p-fb", None, BTreeMap::new()), None)
        .await
        .unwrap();

    let app = build_controller_router(Arc::clone(&ctrl));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let signer = TicketSigner::new(cluster_tok);
    let rsbx = sbx.rsandbox_id.clone().unwrap();

    // Pre-exec failures MUST include `X-Rsandbox-Fallback-Safe: pre-exec`:
    // 1) Missing ticket
    let (st, hdrs, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/read", sbx.id),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![],
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str), Some(FALLBACK_SAFE_PRE_EXEC));

    // 2) Invalid ticket
    let (st, hdrs, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/read", sbx.id),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![("X-Lease-Ticket".into(), "bogus.sig".into())],
    )
    .await;
    assert_eq!(st, 401);
    assert_eq!(hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str), Some(FALLBACK_SAFE_PRE_EXEC));

    // 3) Wrong node ticket
    let (wrong_node_tok, _) = signer.sign(&sbx.id, &rsbx, "other-node", sbx.lease_epoch, 60).unwrap();
    let (st, hdrs, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/read", sbx.id),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![("X-Lease-Ticket".into(), wrong_node_tok)],
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str), Some(FALLBACK_SAFE_PRE_EXEC));

    // 4) Wrong sandbox ticket
    let (wrong_sbx_tok, _) = signer.sign("orch_other", &rsbx, "node-fb", sbx.lease_epoch, 60).unwrap();
    let (st, hdrs, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/read", sbx.id),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![("X-Lease-Ticket".into(), wrong_sbx_tok)],
    )
    .await;
    assert_eq!(st, 403);
    assert_eq!(hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str), Some(FALLBACK_SAFE_PRE_EXEC));

    // 5) Wrong lease epoch
    let (wrong_ep_tok, _) = signer.sign(&sbx.id, &rsbx, "node-fb", sbx.lease_epoch + 9, 60).unwrap();
    let (st, hdrs, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/read", sbx.id),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![("X-Lease-Ticket".into(), wrong_ep_tok)],
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str), Some(FALLBACK_SAFE_PRE_EXEC));

    // 6) Unloaded slot on worker (404 pre-exec)
    let (unloaded_tok, _) = signer.sign("orch_missing", "rsbx_missing", "node-fb", 1, 60).unwrap();
    let (st, hdrs, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/orch_missing/fs/read"),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![("X-Lease-Ticket".into(), unloaded_tok)],
    )
    .await;
    assert_eq!(st, 404);
    assert_eq!(hdrs.get(HEADER_FALLBACK_SAFE).map(String::as_str), Some(FALLBACK_SAFE_PRE_EXEC));

    // Non-pre-exec / user / in-execution errors MUST NOT include `X-Rsandbox-Fallback-Safe`:
    let valid_ticket = ctrl
        .issue_lease_ticket(&sbx.id, LeaseTicketRequest { ttl_secs: 60 })
        .await
        .unwrap();
    let valid_hdrs = vec![("X-Lease-Ticket".into(), valid_ticket.ticket)];

    // A) Missing workspace file 404 (not a routing/slot failure!)
    let (st_mf, hdrs_mf, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/read", sbx.id),
        Some(json!({ "path": "/workspace/no_such_file.txt" })),
        valid_hdrs.clone(),
    )
    .await;
    assert_eq!(st_mf, 404);
    assert!(
        !hdrs_mf.contains_key(HEADER_FALLBACK_SAFE),
        "missing file 404 must NOT carry fallback-safe header: {hdrs_mf:?}"
    );

    // B) BadRequest invalid env key
    let (st_env, hdrs_env, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/exec", sbx.id),
        Some(json!({ "command": ["/bin/sh", "-c", "true"], "env": { "BAD=KEY": "1" } })),
        valid_hdrs.clone(),
    )
    .await;
    assert_eq!(st_env, 400);
    assert!(!hdrs_env.contains_key(HEADER_FALLBACK_SAFE));

    // C) create_new conflict on existing file (409 from in-process fs op, NOT pre-exec slot/fence)
    ctrl.fs_write(
        &sbx.id,
        FsWriteRequest {
            path: "/workspace/exists.txt".into(),
            content: "first".into(),
            encoding: Default::default(),
            append: false,
            create_new: true,
            auto_wake: true,
        },
    )
    .await
    .unwrap();
    let (st_cn, hdrs_cn, _) = http_req_with_headers(
        "POST",
        format!("{base}/worker/v1/sandboxes/{}/fs/write", sbx.id),
        Some(json!({ "path": "/workspace/exists.txt", "content": "second", "create_new": true })),
        valid_hdrs.clone(),
    )
    .await;
    assert_eq!(st_cn, 409);
    assert!(
        !hdrs_cn.contains_key(HEADER_FALLBACK_SAFE),
        "in-process FileAlreadyExists 409 must NOT carry fallback-safe header: {hdrs_cn:?}"
    );

    // D) Controller API route errors MUST NEVER leak `X-Rsandbox-Fallback-Safe`.
    let (st_ctrl, hdrs_ctrl, _) = http_req_with_headers(
        "POST",
        format!("{base}/v1/sandboxes/orch_nonexistent/fs/read"),
        Some(json!({ "path": "/workspace/a.txt" })),
        vec![],
    )
    .await;
    assert_eq!(st_ctrl, 404);
    assert!(!hdrs_ctrl.contains_key(HEADER_FALLBACK_SAFE));

    // Verify Method::GET import doesn't warn (also confirm required_role_for_route stays clean).
    assert_eq!(
        rsandbox_orch::api::required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/pty/ticket"),
        rsandbox_orch::model::ConsoleRole::Admin
    );

    srv.abort();
}

// ==================== OR-02 (PgBusEvent::ListenReconnected & OIDC Revocation Reload) ====================

#[test]
fn or_02_pg_bus_listen_reconnected_event_roundtrip() {
    let ev = PgBusEvent::ListenReconnected {
        origin_controller_id: "ctrl-a".into(),
    };
    let raw = serde_json::to_string(&ev).unwrap();
    let decoded: PgBusEvent = serde_json::from_str(&raw).unwrap();
    assert!(matches!(
        decoded,
        PgBusEvent::ListenReconnected { origin_controller_id } if origin_controller_id == "ctrl-a"
    ));
}
