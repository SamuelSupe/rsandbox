mod common;

use common::bin_path;
use rsandbox::config::{NetworkPolicy, ResourceLimits, StorageDriverKind};
use rsandbox_orch::api::{build_controller_router, build_worker_router};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::endpoint_pool::EndpointPool;
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    CreateSandboxRequest, ForkSandboxRequest, FsReadRequest, FsWriteRequest, MetricsSnapshot,
    MigrateSandboxRequest, ReadinessResponse, SandboxInstance, SandboxProfile, SandboxState,
    SandboxType, ShutdownMode, ShutdownSandboxRequest, SyncStrategy, TypeSessionMode,
    WorkerRegisterRequest,
};
use rsandbox_orch::pg_store::PgStore;
use rsandbox_orch::state::{ClusterState, IdempotencyRecord, StateStore};
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine, WorkerStoreConfig};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct TestPostgresInstance {
    url: String,
    container_id: Option<String>,
    admin_url_and_db: Option<(String, String)>,
}

static TEST_DB_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn replace_pg_db_in_url(base_url: &str, new_db: &str) -> String {
    let (without_query, query) = match base_url.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (base_url, None),
    };
    let prefix = match without_query.rfind('/') {
        Some(idx) if idx > "postgres://".len() => &without_query[..idx],
        _ => without_query.trim_end_matches('/'),
    };
    match query {
        Some(q) => format!("{prefix}/{new_db}?{q}"),
        None => format!("{prefix}/{new_db}"),
    }
}

impl TestPostgresInstance {
    async fn start() -> Option<Self> {
        if let Ok(base_url) = std::env::var("RSANDBOXD_TEST_POSTGRES_URL")
            && !base_url.trim().is_empty()
        {
            let seq = TEST_DB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let db_name = format!("rsb_ha_{}_{seq}", std::process::id());
            let (client, conn) = tokio_postgres::connect(&base_url, tokio_postgres::NoTls)
                .await
                .expect("connect to RSANDBOXD_TEST_POSTGRES_URL");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            client
                .batch_execute(&format!("CREATE DATABASE {db_name}"))
                .await
                .expect("create isolated test database");
            let test_url = replace_pg_db_in_url(&base_url, &db_name);
            return Some(Self {
                url: test_url,
                container_id: None,
                admin_url_and_db: Some((base_url, db_name)),
            });
        }

        let docker_ok = Command::new("docker")
            .args(["info", "--format", "{{.ServerVersion}}"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !docker_ok {
            if matches!(std::env::var("RSANDBOX_REQUIRE_REAL_PG").as_deref(), Ok("1" | "true" | "TRUE")) {
                panic!("RSANDBOX_REQUIRE_REAL_PG=1 is set, but docker is unavailable and RSANDBOXD_TEST_POSTGRES_URL is unset");
            }
            eprintln!("SKIP pg_ha_e2e: docker unavailable and RSANDBOXD_TEST_POSTGRES_URL unset");
            return None;
        }

        let seq = TEST_DB_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let db_name = format!("rsb_ha_{}_{seq}", std::process::id());
        let out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "-e",
                "POSTGRES_USER=postgres",
                "-e",
                "POSTGRES_PASSWORD=postgres",
                "-e",
                &format!("POSTGRES_DB={db_name}"),
                "-p",
                "127.0.0.1::5432",
                "postgres:16-alpine",
            ])
            .output()
            .expect("spawn ephemeral postgres:16-alpine container");
        assert!(
            out.status.success(),
            "docker run postgres failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let cid = String::from_utf8_lossy(&out.stdout).trim().to_string();

        let port_out = Command::new("docker")
            .args(["port", &cid, "5432/tcp"])
            .output()
            .expect("docker port");
        let port_str = String::from_utf8_lossy(&port_out.stdout)
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .rsplit(':')
            .next()
            .expect("parse mapped postgres port")
            .to_string();

        let url = format!("postgres://postgres:postgres@127.0.0.1:{port_str}/{db_name}");

        // Wait up to 25s for PostgreSQL to accept SQL queries
        let mut ready = false;
        for _ in 0..100 {
            if let Ok((client, conn)) =
                tokio_postgres::connect(&url, tokio_postgres::NoTls).await
            {
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                if client.simple_query("SELECT 1").await.is_ok() {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(ready, "ephemeral postgres container did not become ready in time");

        Some(Self {
            url,
            container_id: Some(cid),
            admin_url_and_db: None,
        })
    }
}

impl Drop for TestPostgresInstance {
    fn drop(&mut self) {
        if let Some(ref cid) = self.container_id {
            let _ = Command::new("docker").args(["rm", "-f", cid]).output();
        }
        if let Some((admin_url, db_name)) = self.admin_url_and_db.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                if let Ok((client, conn)) =
                    tokio_postgres::connect(&admin_url, tokio_postgres::NoTls).await
                {
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let _ = client
                        .batch_execute(&format!(
                            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}'; \
                             DROP DATABASE IF EXISTS {db_name};"
                        ))
                        .await;
                }
            });
        }
    }
}

fn prepare_test_image(worker_homes: &[&Path], store_url: &str, image_name: &str, tmp_root: &Path) {
    let rootfs_src = tmp_root.join(format!("rootfs-{image_name}"));
    fs::create_dir_all(rootfs_src.join("bin")).unwrap();
    fs::create_dir_all(rootfs_src.join("workspace")).unwrap();
    fs::write(rootfs_src.join("hello.txt"), "pg-ha-rootfs\n").unwrap();

    for (idx, wh) in worker_homes.iter().enumerate() {
        let out = Command::new(bin_path("rsandbox"))
            .args([
                "--home",
                wh.to_str().unwrap(),
                "--store-url",
                store_url,
                "--json",
                "image",
                "import",
                image_name,
                "--from",
                rootfs_src.to_str().unwrap(),
                "--force",
            ])
            .output()
            .expect("rsandbox image import");
        assert!(
            out.status.success(),
            "image import on worker {idx} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn make_profile(name: &str, image: &str, idle_ttl_secs: u64) -> SandboxProfile {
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
        encrypted: false,
        key_ref: None,
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 60,
        idle_ttl_secs,
        min_warm_pool: 0,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    }
}

async fn http_req_json<T: DeserializeOwned + Send + 'static>(
    method: &'static str,
    url: String,
    body: Option<Value>,
    headers: Vec<(String, String)>,
) -> (u16, T) {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        let mut req = agent.request(method, &url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let res = if let Some(b) = body {
            req.set("Content-Type", "application/json")
                .send_string(&serde_json::to_string(&b).unwrap())
        } else {
            req.call()
        };
        match res {
            Ok(resp) => {
                let code = resp.status();
                let txt = resp.into_string().unwrap();
                (code, serde_json::from_str(&txt).expect(&txt))
            }
            Err(ureq::Error::Status(code, resp)) => {
                let txt = resp.into_string().unwrap();
                (code, serde_json::from_str(&txt).expect(&txt))
            }
            Err(e) => panic!("{method} {url} transport error: {e}"),
        }
    })
    .await
    .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn spawn_pg_controller(
    db_url: &str,
    state_dir: PathBuf,
    store_url: &str,
    controller_id: &str,
    cluster_token: &str,
    api_token: Option<&str>,
    max_running: Option<usize>,
    default_idle_ttl: Option<u64>,
    lease_ttl_secs: u64,
    kms: Arc<dyn rsandbox_orch::kms::KeyProvider>,
) -> (Arc<ControllerEngine>, String, tokio::task::JoinHandle<()>) {
    let ctrl = ControllerEngine::new_async(
        ControllerConfig {
            state_dir,
            store_url: Some(store_url.to_string()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: api_token.map(str::to_string),
            mcp_token: None,
            cluster_token: cluster_token.to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: max_running,
            default_idle_ttl_secs: default_idle_ttl,
            database_url: Some(db_url.to_string()),
            db_max_connections: 12,
            controller_id: Some(controller_id.to_string()),
            controller_lease_ttl_secs: lease_ttl_secs,
        },
        kms,
        None,
    )
    .await
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = build_controller_router(Arc::clone(&ctrl));
    let ctrl_hb = Arc::clone(&ctrl);
    let handle = tokio::spawn(async move {
        let hb_task = tokio::spawn(async move {
            let interval_ms = (lease_ttl_secs.max(2) * 1000 / 3).clamp(300, 2_000);
            let mut tick = tokio::time::interval(Duration::from_millis(interval_ms));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            loop {
                tick.tick().await;
                let _ = ctrl_hb.run_ha_heartbeat_tick().await;
            }
        });
        struct AbortGuard(tokio::task::JoinHandle<()>);
        impl Drop for AbortGuard {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let _hb_guard = AbortGuard(hb_task);
        let _ = axum::serve(listener, app).await;
    });
    (ctrl, url, handle)
}

async fn spawn_cluster_worker(
    node_id: &str,
    home_dir: PathBuf,
    store_url: &str,
    cluster_token: &str,
    max_sandboxes: usize,
) -> (Arc<WorkerEngine>, String, tokio::task::JoinHandle<()>) {
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: node_id.to_string(),
            rsandbox_bin: bin_path("rsandbox"),
            home_dir,
            store: Some(WorkerStoreConfig {
                store_url: store_url.to_string(),
                s3_endpoint: None,
                s3_region: "us-east-1".to_string(),
                s3_access_key: None,
                s3_secret_key: None,
                s3_path_style: true,
            }),
            max_sandboxes,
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
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = build_worker_router(
        Arc::clone(&worker),
        cluster_token.to_string(),
        TicketSigner::new(cluster_token),
    );
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (worker, url, handle)
}

#[tokio::test]
async fn test_pg_ha_concurrent_boot_active_active_mcp_sse_and_secret_guard() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let w1_home = tmp.path().join("w1");
    let w2_home = tmp.path().join("w2");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    prepare_test_image(&[&w1_home, &w2_home], &store_url, "haimg", tmp.path());

    let cluster_tok = "ha-shared-cluster-secret";
    let api_tok = "ha-api-token";
    let auth = vec![("Authorization".to_string(), format!("Bearer {api_tok}"))];
    let kms: Arc<dyn rsandbox_orch::kms::KeyProvider> = Arc::new(LocalKeyProvider::default());

    // 1) Concurrent cold-start schema migration race across 3 Controller replicas!
    let (r1, r2, r3) = tokio::join!(
        spawn_pg_controller(
            &pg.url,
            tmp.path().join("c1"),
            &store_url,
            "ctrl-1",
            cluster_tok,
            Some(api_tok),
            None,
            Some(45),
            6,
            Arc::clone(&kms),
        ),
        spawn_pg_controller(
            &pg.url,
            tmp.path().join("c2"),
            &store_url,
            "ctrl-2",
            cluster_tok,
            Some(api_tok),
            None,
            Some(45),
            6,
            Arc::clone(&kms),
        ),
        spawn_pg_controller(
            &pg.url,
            tmp.path().join("c3"),
            &store_url,
            "ctrl-3",
            cluster_tok,
            Some(api_tok),
            None,
            Some(45),
            6,
            Arc::clone(&kms),
        ),
    );
    let (ctrl1, url1, h1) = r1;
    let (ctrl2, url2, h2) = r2;
    let (ctrl3, url3, h3) = r3;

    // 2) Cluster secret fingerprint guard: wrong cluster_token OR mismatched KEK MUST fail fast!
    let bad_tok_res = ControllerEngine::new_async(
        ControllerConfig {
            state_dir: tmp.path().join("bad-tok"),
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: "WRONG-TOKEN".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: Some(pg.url.clone()),
            db_max_connections: 4,
            controller_id: Some("ctrl-bad-tok".to_string()),
            controller_lease_ttl_secs: 6,
        },
        Arc::clone(&kms),
        None,
    )
    .await;
    assert!(
        bad_tok_res.is_err(),
        "controller with mismatched cluster_token must be rejected"
    );

    let bad_kek_res = ControllerEngine::new_async(
        ControllerConfig {
            state_dir: tmp.path().join("bad-kek"),
            store_url: Some(store_url.clone()),
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: cluster_tok.to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: Some(pg.url.clone()),
            db_max_connections: 4,
            controller_id: Some("ctrl-bad-kek".to_string()),
            controller_lease_ttl_secs: 6,
        },
        Arc::new(LocalKeyProvider::from_sources(None, Some("unexpected-kek-123")).unwrap()),
        None,
    )
    .await;
    assert!(
        bad_kek_res.is_err(),
        "controller with mismatched master KEK must be rejected"
    );

    // 3) Verify /v1/readyz: all 3 ready, active_controllers == 3, EXACTLY ONE reconcile leader!
    let mut leaders = 0usize;
    for u in [&url1, &url2, &url3] {
        let (st, rz): (u16, ReadinessResponse) =
            http_req_json("GET", format!("{u}/v1/readyz"), None, Vec::new()).await;
        assert_eq!(st, 200);
        assert!(rz.ok);
        assert_eq!(rz.ha_mode, "postgres_active_active");
        assert_eq!(rz.active_controllers, 3);
        if rz.is_reconcile_leader {
            leaders += 1;
        }
    }
    assert_eq!(leaders, 1, "exactly one replica must hold the reconciler leader lease");

    // 4) Spawn 2 cluster Workers and register worker-1 via ctrl-1, worker-2 via ctrl-2!
    let (w1, w1_url, wh1) = spawn_cluster_worker("worker-1", w1_home, &store_url, cluster_tok, 8).await;
    let (w2, w2_url, wh2) = spawn_cluster_worker("worker-2", w2_home, &store_url, cluster_tok, 8).await;
    for (ctrl_ref, w, wu) in [(&ctrl1, &w1, &w1_url), (&ctrl2, &w2, &w2_url)] {
        ctrl_ref
            .register_node(WorkerRegisterRequest {
                node_id: w.cfg.node_id.clone(),
                rpc_url: wu.clone(),
                direct_url: Some(wu.clone()),
                capabilities: w.capabilities.clone(),
                max_sandboxes: w.cfg.max_sandboxes,
                cache_budget_bytes: w.cfg.cache_budget_bytes,
                labels: BTreeMap::new(),
                images: w.list_local_images(),
                image_digests: BTreeMap::new(),
            })
            .await
            .unwrap();
    }
    // ctrl-3 must immediately see both workers!
    assert_eq!(ctrl3.list_nodes().await.len(), 2);

    // 5) Profile created on ctrl-1 (inheriting default_idle_ttl_secs=45) -> visible on ctrl-2!
    let (st, prof): (u16, SandboxProfile) = http_req_json(
        "POST",
        format!("{url1}/v1/profiles"),
        Some(json!({ "name": "ha-prof", "image": "haimg" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(prof.idle_ttl_secs, 45);

    let (st, prof_from_c2): (u16, SandboxProfile) = http_req_json(
        "GET",
        format!("{url2}/v1/profiles/ha-prof"),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(prof_from_c2.name, "ha-prof");

    // 6) Cross-replica MCP SSE broadcast via PG LISTEN/NOTIFY:
    // Subscribe GET /mcp on ctrl-1, register SandboxType on ctrl-2 -> ctrl-1 pushes listChanged!
    let sse_url = format!("{url1}/mcp");
    let sse_tok = format!("Bearer {api_tok}");
    let sse_task = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_read(Duration::from_secs(10))
            .build();
        let resp = agent
            .get(&sse_url)
            .set("Authorization", &sse_tok)
            .call()
            .expect("connect SSE on ctrl-1");
        assert_eq!(resp.status(), 200);
        let reader = BufReader::new(resp.into_reader());
        for line in reader.lines().take(12) {
            let l = line.unwrap();
            if l.contains("notifications/tools/list_changed") {
                return true;
            }
        }
        false
    });
    tokio::time::sleep(Duration::from_millis(250)).await;

    let stype = SandboxType::standard_workspace(
        "ha_ws",
        "ha-prof",
        TypeSessionMode::Stateful,
        false,
        true,
        "/workspace/data.db",
    );
    let (st, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url2}/v1/types"),
        Some(serde_json::to_value(&stype).unwrap()),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        sse_task.await.unwrap(),
        "ctrl-1 SSE subscriber must receive notifications/tools/list_changed from ctrl-2 via PG LISTEN/NOTIFY"
    );

    // 7) Active-Active cross-replica CRUD + Keychain sharing + Cross-Worker migration!
    let (st, sbx): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url1}/v1/sandboxes"),
        Some(
            serde_json::to_value(CreateSandboxRequest {
                profile: String::new(),
                sandbox_type: Some("ha_ws".to_string()),
                name: Some("ha-sbx-1".to_string()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: Some(300),
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 201);
    let first_node = sbx.assigned_node.clone().unwrap();

    // Write file via MCP on ctrl-1 & set Keychain secret via ctrl-1
    let (st, w_res): (u16, Value) = http_req_json(
        "POST",
        format!("{url1}/mcp/sandboxes/{}", sbx.id),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "fs_write", "arguments": { "path": "cross.txt", "content": "FROM_CTRL_1" } }
        })),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(w_res["result"]["isError"], false);

    let (st, _): (u16, Value) = http_req_json(
        "PUT",
        format!("{url1}/v1/sandboxes/{}/keychain/api.secret", sbx.id),
        Some(json!({ "value": "shared_ha_secret_777" })),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    // Read file via MCP on ctrl-2 AND read Keychain secret via ctrl-3 (verifying shared KEK!)
    let (st, r_res): (u16, Value) = http_req_json(
        "POST",
        format!("{url2}/mcp/sandboxes/{}", sbx.id),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "fs_read", "arguments": { "path": "cross.txt" } }
        })),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(r_res["result"]["content"][0]["text"], "FROM_CTRL_1");

    let (st, kc_res): (u16, Value) = http_req_json(
        "GET",
        format!("{url3}/v1/sandboxes/{}/keychain/api.secret", sbx.id),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(kc_res["value"], "shared_ha_secret_777");

    // Migrate to the OTHER worker via ctrl-2 and verify both file & Keychain survive!
    let other_node = if first_node == "worker-1" {
        "worker-2"
    } else {
        "worker-1"
    };
    let (st, migrated): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url2}/v1/sandboxes/{}/migrate", sbx.id),
        Some(
            serde_json::to_value(MigrateSandboxRequest {
                target_node: Some(other_node.to_string()),
                grace_ms: 2_000,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(migrated.assigned_node.as_deref(), Some(other_node));

    let (st, kc_after_mig): (u16, Value) = http_req_json(
        "GET",
        format!("{url1}/v1/sandboxes/{}/keychain/api.secret", sbx.id),
        None,
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(kc_after_mig["value"], "shared_ha_secret_777");

    ctrl1.flush_state().await.unwrap();
    ctrl2.flush_state().await.unwrap();
    ctrl3.flush_state().await.unwrap();
    h1.abort();
    h2.abort();
    h3.abort();
    wh1.abort();
    wh2.abort();
}

#[tokio::test]
async fn test_pg_ha_cross_replica_429_singleflight_failover_and_idle_mcp_wake() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let w1_home = tmp.path().join("w1");
    let w2_home = tmp.path().join("w2");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    prepare_test_image(&[&w1_home, &w2_home], &store_url, "capimg", tmp.path());

    let cluster_tok = "ha-failover-cluster-tok";
    let api_tok = "ha-failover-api-tok";
    let auth = vec![("Authorization".to_string(), format!("Bearer {api_tok}"))];
    let kms: Arc<dyn rsandbox_orch::kms::KeyProvider> = Arc::new(LocalKeyProvider::default());

    // 2 Active-Active Controllers enforcing global `max_running_sandboxes = 3`, short 2s lease TTL
    let (ctrl1, url1, h1) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("c1"),
        &store_url,
        "ctrl-alpha",
        cluster_tok,
        Some(api_tok),
        Some(3),
        None,
        2,
        Arc::clone(&kms),
    )
    .await;
    let (ctrl2, url2, h2) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("c2"),
        &store_url,
        "ctrl-beta",
        cluster_tok,
        Some(api_tok),
        Some(3),
        None,
        2,
        Arc::clone(&kms),
    )
    .await;

    let (w1, w1_url, wh1) = spawn_cluster_worker("w-alpha", w1_home, &store_url, cluster_tok, 16).await;
    let (w2, w2_url, wh2) = spawn_cluster_worker("w-beta", w2_home, &store_url, cluster_tok, 16).await;
    for (w, wu) in [(&w1, &w1_url), (&w2, &w2_url)] {
        ctrl1
            .register_node(WorkerRegisterRequest {
                node_id: w.cfg.node_id.clone(),
                rpc_url: wu.clone(),
                direct_url: Some(wu.clone()),
                capabilities: w.capabilities.clone(),
                max_sandboxes: w.cfg.max_sandboxes,
                cache_budget_bytes: w.cfg.cache_budget_bytes,
                labels: BTreeMap::new(),
                images: w.list_local_images(),
                image_digests: BTreeMap::new(),
            })
            .await
            .unwrap();
    }

    // Register Profile + SandboxType
    let prof = make_profile("cap-prof", "capimg", 300);
    let (st, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url1}/v1/profiles"),
        Some(serde_json::to_value(&prof).unwrap()),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    let stype = SandboxType::standard_workspace(
        "cap_ws",
        "cap-prof",
        TypeSessionMode::Stateful,
        false,
        false,
        "/workspace/data.db",
    );
    let (st, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url2}/v1/types"),
        Some(serde_json::to_value(&stype).unwrap()),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);

    // 1) Cross-replica atomic `max_running_sandboxes = 3` burst:
    // Fire 8 concurrent `POST /v1/sandboxes` (4 -> ctrl1, 4 -> ctrl2) -> EXACT 3x 201 + 5x 429!
    let mut handles = Vec::new();
    for i in 0..8 {
        let target_url = if i % 2 == 0 {
            format!("{url1}/v1/sandboxes")
        } else {
            format!("{url2}/v1/sandboxes")
        };
        let a = auth.clone();
        handles.push(tokio::spawn(async move {
            http_req_json::<Value>(
                "POST",
                target_url,
                Some(json!({
                    "sandbox_type": "cap_ws",
                    "name": format!("burst-{i}"),
                    "auto_start": true
                })),
                a,
            )
            .await
        }));
    }
    let mut created_ids = Vec::new();
    let mut rejected_429 = 0usize;
    for h in handles {
        let (code, body) = h.await.unwrap();
        if code == 201 {
            created_ids.push(body["id"].as_str().unwrap().to_string());
        } else if code == 429 {
            rejected_429 += 1;
        } else {
            panic!("unexpected status {code}: {body}");
        }
    }
    assert_eq!(created_ids.len(), 3, "exact 3 running sandboxes must succeed across replicas");
    assert_eq!(rejected_429, 5, "exact 5 excess requests must receive 429 Too Many Requests");
    assert_eq!(
        ctrl1.list_sandboxes().await.len(),
        3,
        "429 rollbacks must leave zero orphan Created records in PostgreSQL"
    );

    // 2) Write marker file into sbx[0], Hibernate via ctrl-2, verify Hibernated excluded from 429!
    let sbx0 = created_ids[0].clone();
    let (st, wr): (u16, Value) = http_req_json(
        "POST",
        format!("{url1}/mcp/sandboxes/{sbx0}"),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "fs_write", "arguments": { "path": "ha.txt", "content": "SURVIVED_HA_FAILOVER" } }
        })),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(wr["result"]["isError"], false);

    let (st, hib0): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url2}/v1/sandboxes/{sbx0}/shutdown"),
        Some(
            serde_json::to_value(ShutdownSandboxRequest {
                mode: ShutdownMode::Hibernate,
                grace_ms: 2_000,
                keep_remote: false,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(hib0.state, SandboxState::Hibernated);
    let epoch_before_wake = hib0.lease_epoch;

    // 3) Cross-replica Singleflight wake storm: 6 concurrent MCP calls (3 -> ctrl1, 3 -> ctrl2)!
    let mut wake_futs = Vec::new();
    for i in 0..6 {
        let u = if i % 2 == 0 {
            format!("{url1}/mcp/sandboxes/{sbx0}")
        } else {
            format!("{url2}/mcp/sandboxes/{sbx0}")
        };
        let a = auth.clone();
        wake_futs.push(tokio::spawn(async move {
            http_req_json::<Value>(
                "POST",
                u,
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": 10 + i,
                    "method": "tools/call",
                    "params": { "name": "fs_read", "arguments": { "path": "ha.txt" } }
                })),
                a,
            )
            .await
        }));
    }
    for f in wake_futs {
        let (code, body) = f.await.unwrap();
        assert_eq!(code, 200);
        assert_eq!(body["result"]["isError"], false, "singleflight read failed: {body}");
        assert_eq!(body["result"]["content"][0]["text"], "SURVIVED_HA_FAILOVER");
    }
    let woken0 = ctrl2.get_sandbox(&sbx0).await.unwrap();
    assert_eq!(woken0.state, SandboxState::Running);
    assert_eq!(
        woken0.lease_epoch,
        epoch_before_wake + 1,
        "cross-replica Singleflight must perform exactly ONE Worker wake & epoch increment"
    );

    // 4) Configure `idle_ttl_secs = 1` on sbx0 via PATCH, then KILL the current Reconciler Leader!
    let (st, patched): (u16, SandboxInstance) = http_req_json(
        "PATCH",
        format!("{url2}/v1/sandboxes/{sbx0}"),
        Some(json!({ "idle_ttl_secs": 1 })),
        auth.clone(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(patched.idle_ttl_secs, 1);

    let r1_ready = ctrl1.readiness().await.unwrap();
    let (dead_url, live_ctrl, live_url, dead_ctrl, dead_handle, live_handle) =
        if r1_ready.is_reconcile_leader {
            (url1.clone(), Arc::clone(&ctrl2), url2.clone(), Arc::clone(&ctrl1), h1, h2)
        } else {
            (url2.clone(), Arc::clone(&ctrl1), url1.clone(), Arc::clone(&ctrl2), h2, h1)
        };

    // Simulate Leader stopping (graceful flush releases lease immediately; abort listener immediately!)
    dead_handle.abort();
    dead_ctrl.flush_state().await.unwrap();

    // Wait > 1.2s so sbx0 expires its 1s idle_ttl_secs, then tick surviving replica!
    tokio::time::sleep(Duration::from_millis(1250)).await;
    live_ctrl.run_reconcile_tick().await;

    // Surviving replica MUST have promoted to Reconciler Leader AND auto-hibernated sbx0!
    let live_rz = live_ctrl.readiness().await.unwrap();
    assert!(
        live_rz.is_reconcile_leader,
        "surviving controller must take over Reconciler Leader lease"
    );
    let sbx0_hib = live_ctrl.get_sandbox(&sbx0).await.unwrap();
    assert_eq!(
        sbx0_hib.state,
        SandboxState::Hibernated,
        "new Reconciler Leader must auto-hibernate idle sandbox after failover"
    );
    let m_live: MetricsSnapshot = live_ctrl.try_metrics().await.unwrap();
    assert!(m_live.is_reconcile_leader);
    assert!(m_live.auto_hibernations_total >= 1);

    // 5) EndpointPool failover from dead Leader -> live Controller + Agent MCP auto-activation!
    let pool = EndpointPool::parse(&format!("{dead_url},{live_url}")).unwrap();
    let sbx0_for_mcp = sbx0.clone();
    let mcp_failover_resp: Value = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(15))
            .build();
        let payload = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": "fs_read", "arguments": { "path": "ha.txt" } }
        }))
        .unwrap();
        let resp = pool
            .execute_ureq(|base| {
                agent
                    .post(&format!("{base}/mcp/sandboxes/{sbx0_for_mcp}"))
                    .set("Authorization", &format!("Bearer {api_tok}"))
                    .set("Content-Type", "application/json")
                    .send_string(&payload)
                    .map_err(Box::new)
            })
            .expect("EndpointPool must automatically fail over from dead leader to live replica");
        assert_eq!(resp.status(), 200);
        assert_eq!(pool.primary_or_current(), live_url);
        serde_json::from_str(&resp.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(mcp_failover_resp["result"]["isError"], false);
    assert_eq!(
        mcp_failover_resp["result"]["content"][0]["text"],
        "SURVIVED_HA_FAILOVER"
    );
    assert_eq!(
        live_ctrl.get_sandbox(&sbx0).await.unwrap().state,
        SandboxState::Running,
        "Agent MCP call via failover replica must reactivate Hibernated sandbox to Running"
    );

    live_ctrl.flush_state().await.unwrap();
    live_handle.abort();
    wh1.abort();
    wh2.abort();
}

#[tokio::test]
async fn test_pg_ha_state_json_migration_roundtrip() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let local_dir = tmp.path().join("legacy-state");
    let local_store = StateStore::new(&local_dir).unwrap();

    let mut st = ClusterState::default();
    let prof = make_profile("mig-prof", "default", 120);
    st.profiles.insert(prof.name.clone(), prof);
    let stype = SandboxType::standard_workspace(
        "mig_ws",
        "mig-prof",
        TypeSessionMode::Stateful,
        false,
        false,
        "/workspace/data.db",
    );
    st.types.insert(stype.name.clone(), stype);
    let now = chrono::Utc::now();
    st.sandboxes.insert(
        "orch_mig_1".to_string(),
        SandboxInstance {
            pending_shutdown: None,
            shutdown_generation: 0,
            is_warm_provisioning: false,
            fork_pending_hibernate: false,
            requires_versioned_blobs: false,
            profile_updated_at: None,
            image_digest: None,
            id: "orch_mig_1".to_string(),
            name: Some("legacy-agent".to_string()),
            profile: "mig-prof".to_string(),
            sandbox_type: Some("mig_ws".to_string()),
            state: SandboxState::Hibernated,
            rsandbox_id: Some("sbx_legacy_001".to_string()),
            assigned_node: None,
            last_node: Some("old-worker".to_string()),
            lease_epoch: 5,
            sync_revision: Some(9),
            encrypted: false,
            sync_strategy: SyncStrategy::WriteBack,
            idle_ttl_secs: 120,
            mounts: Vec::new(),
            env: BTreeMap::new(),
            node_selector: BTreeMap::new(),
            created_at: now,
            updated_at: now,
            last_active_at: now,
            last_error: None,
            forked_from: None,
            forked_from_snapshot: None,
            has_vault_keychain: false,
        },
    );
    st.idempotency.insert(
        "idem-legacy-1".to_string(),
        IdempotencyRecord {
            sandbox_id: "orch_mig_1".to_string(),
            request_hash: Some("deadbeef".to_string()),
            created_at: now,
        },
    );
    local_store.import_state(&st).unwrap();

    // Migrate state.json -> PostgreSQL
    let loaded = local_store.export_state().unwrap();
    let (tx, _) = tokio::sync::broadcast::channel(8);
    let (pg_store, _) = PgStore::connect_and_init(
        &pg.url,
        4,
        "migrator-test".to_string(),
        None,
        6,
        "mig-cluster-tok",
        None,
        tx,
    )
    .await
    .unwrap();
    let (p, t, s) = pg_store.import_cluster_state(&loaded).await.unwrap();
    assert_eq!((p, t, s), (1, 1, 1));
    pg_store.shutdown().await;

    // Boot fresh PG Controller and verify migrated records are live!
    let ctrl = ControllerEngine::new_async(
        ControllerConfig {
            state_dir: tmp.path().join("pg-ctrl"),
            store_url: None,
            s3_endpoint: None,
            s3_region: "us-east-1".to_string(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            api_token: None,
            mcp_token: None,
            cluster_token: "mig-cluster-tok".to_string(),
            node_timeout_secs: 30,
            standalone_direct_url: None,
            max_running_sandboxes: None,
            default_idle_ttl_secs: None,
            database_url: Some(pg.url.clone()),
            db_max_connections: 4,
            controller_id: Some("post-mig-ctrl".to_string()),
            controller_lease_ttl_secs: 6,
        },
        Arc::new(LocalKeyProvider::default()),
        None,
    )
    .await
    .unwrap();

    assert_eq!(ctrl.get_profile("mig-prof").await.unwrap().idle_ttl_secs, 120);
    assert_eq!(ctrl.get_type("mig_ws").await.unwrap().profile, "mig-prof");
    let mig_sbx = ctrl.get_sandbox("legacy-agent").await.unwrap();
    assert_eq!(mig_sbx.id, "orch_mig_1");
    assert_eq!(mig_sbx.lease_epoch, 5);
    assert_eq!(mig_sbx.state, SandboxState::Hibernated);
    ctrl.flush_state().await.unwrap();
}

#[tokio::test]
async fn test_pg_ha_ungraceful_crash_lease_expiry_orphan_recovery_and_cli_migrate() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    let w1_home = tmp.path().join("w1");
    fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    prepare_test_image(&[&w1_home], &store_url, "crashimg", tmp.path());

    // 1) Verify `rsandboxd migrate-state` CLI subcommand imports local state.json into PG cleanly
    let local_dir = tmp.path().join("cli-state");
    let local_store = StateStore::new(&local_dir).unwrap();
    let mut legacy = ClusterState::default();
    let prof = make_profile("crash-prof", "crashimg", 300);
    legacy.profiles.insert(prof.name.clone(), prof);
    let stype = SandboxType::standard_workspace(
        "crash_ws",
        "crash-prof",
        TypeSessionMode::Stateful,
        false,
        false,
        "/workspace/data.db",
    );
    legacy.types.insert(stype.name.clone(), stype);
    local_store.import_state(&legacy).unwrap();

    let rsandboxd_bin = bin_path("rsandboxd");
    let mig_out = Command::new(&rsandboxd_bin)
        .args([
            "migrate-state",
            "--from-state-dir",
            local_dir.to_str().unwrap(),
            "--database-url",
            &pg.url,
            "--cluster-token",
            "crash-cluster-tok",
        ])
        .output()
        .expect("run rsandboxd migrate-state");
    assert!(
        mig_out.status.success(),
        "rsandboxd migrate-state failed: stdout={} stderr={}",
        String::from_utf8_lossy(&mig_out.stdout),
        String::from_utf8_lossy(&mig_out.stderr)
    );
    let mig_json: Value = serde_json::from_slice(&mig_out.stdout).unwrap();
    assert_eq!(mig_json["ok"], true);
    assert_eq!(mig_json["imported_profiles"], 1);
    assert_eq!(mig_json["imported_types"], 1);

    // 2) Boot 2 Active-Active Controllers with short 2s lease TTL (simulating SIGKILL on leader)
    let kms: Arc<dyn rsandbox_orch::kms::KeyProvider> = Arc::new(LocalKeyProvider::default());
    let (ctrl1, url1, h1) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("c1"),
        &store_url,
        "ctrl-crash-1",
        "crash-cluster-tok",
        None,
        None,
        None,
        2,
        Arc::clone(&kms),
    )
    .await;
    let (ctrl2, url2, h2) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("c2"),
        &store_url,
        "ctrl-crash-2",
        "crash-cluster-tok",
        None,
        None,
        None,
        2,
        Arc::clone(&kms),
    )
    .await;

    let (w1, w1_url, wh1) =
        spawn_cluster_worker("w-crash", w1_home, &store_url, "crash-cluster-tok", 8).await;
    ctrl1
        .register_node(WorkerRegisterRequest {
            node_id: w1.cfg.node_id.clone(),
            rpc_url: w1_url.clone(),
            direct_url: Some(w1_url.clone()),
            capabilities: w1.capabilities.clone(),
            max_sandboxes: w1.cfg.max_sandboxes,
            cache_budget_bytes: w1.cfg.cache_budget_bytes,
            labels: BTreeMap::new(),
            images: w1.list_local_images(),
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

    // Identify leader vs standby
    let c1_is_leader = ctrl1.readiness().await.unwrap().is_reconcile_leader;
    let (leader_id, dead_url, live_ctrl, live_url, dead_handle, live_handle) = if c1_is_leader {
        (
            "ctrl-crash-1",
            url1.clone(),
            Arc::clone(&ctrl2),
            url2.clone(),
            h1,
            h2,
        )
    } else {
        (
            "ctrl-crash-2",
            url2.clone(),
            Arc::clone(&ctrl1),
            url1.clone(),
            h2,
            h1,
        )
    };

    // Create a sandbox and inject a simulated SIGKILL mid-Provisioning orphan owned by `leader_id`
    let sbx = live_ctrl
        .create_sandbox(
            CreateSandboxRequest {
                profile: String::new(),
                sandbox_type: Some("crash_ws".to_string()),
                name: Some("orphan-sbx".to_string()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: Some(300),
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            },
            None,
        )
        .await
        .unwrap();

    // Simulate leader dying abruptly WITHOUT calling flush_state() (SIGKILL) while holding an orphan transition
    dead_handle.abort();
    {
        let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
            .execute(
                "UPDATE orch_sandboxes \
                 SET state = 'provisioning', transition_owner = $2, \
                     spec = jsonb_set(spec, '{state}', '\"provisioning\"'::jsonb) \
                 WHERE id = $1",
                &[&sbx.id, &leader_id],
            )
            .await
            .unwrap();
    }

    // Before 2s lease expiry, live_ctrl is NOT leader yet; after 2.3s expiry, live_ctrl MUST seize leadership
    // AND automatically recover the orphaned `provisioning` sandbox owned by dead `leader_id`!
    tokio::time::sleep(Duration::from_millis(2300)).await;
    live_ctrl.run_reconcile_tick().await;

    let rz = live_ctrl.readiness().await.unwrap();
    assert!(
        rz.is_reconcile_leader,
        "surviving controller must seize reconciler lease automatically after SIGKILL lease expiry"
    );
    let recovered = live_ctrl.get_sandbox(&sbx.id).await.unwrap();
    assert_eq!(
        recovered.state,
        SandboxState::Failed,
        "orphaned Provisioning sandbox from crashed replica must be recovered to Failed"
    );

    // Worker heartbeat via EndpointPool (dead_url, live_url) seamlessly fails over to live_url!
    let hb_req = w1.snapshot_heartbeat_request().await;
    let pool = EndpointPool::parse(&format!("{dead_url},{live_url}")).unwrap();
    let expected_live_url = live_url.clone();
    let hb_ok: Value = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(10))
            .build();
        let payload = serde_json::to_string(&hb_req).unwrap();
        let resp = pool
            .execute_ureq(|base| {
                agent
                    .post(&format!("{base}/internal/v1/nodes/heartbeat"))
                    .set("Content-Type", "application/json")
                    .set("X-Cluster-Token", "crash-cluster-tok")
                    .send_string(&payload)
                    .map_err(Box::new)
            })
            .expect("worker heartbeat must fail over to surviving controller");
        assert_eq!(resp.status(), 200);
        assert_eq!(pool.primary_or_current(), expected_live_url);
        serde_json::from_str(&resp.into_string().unwrap()).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(hb_ok["node_state"], "ready");

    // Next Agent MCP call cleanly reactivates the recovered sandbox back to Running!
    let (st, mcp_res): (u16, Value) = http_req_json(
        "POST",
        format!("{}/mcp/sandboxes/{}", live_url, sbx.id),
        Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "fs_write", "arguments": { "path": "after_crash.txt", "content": "RECOVERED_OK" } }
        })),
        Vec::new(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(mcp_res["result"]["isError"], false, "post-crash MCP wake failed: {mcp_res}");
    assert_eq!(
        live_ctrl.get_sandbox(&sbx.id).await.unwrap().state,
        SandboxState::Running
    );

    live_ctrl.flush_state().await.unwrap();
    live_handle.abort();
    wh1.abort();
}

#[tokio::test]
async fn test_pass5_pg_ha_migrate_preserves_keychain_kek_and_offline_wake_guard() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };

    let tmp = TempDir::new().unwrap();
    let rsandboxd_bin = env!("CARGO_BIN_EXE_rsandboxd");

    // 1) `migrate-state` MUST fail closed on a nonexistent state dir and MUST NOT create it!
    let missing_dir = tmp.path().join("does-not-exist-state");
    let out_missing = Command::new(rsandboxd_bin)
        .args([
            "migrate-state",
            "--from-state-dir",
            missing_dir.to_str().unwrap(),
            "--database-url",
            &pg.url,
            "--cluster-token",
            "p5-mig-tok",
        ])
        .output()
        .expect("run rsandboxd migrate-state on missing dir");
    assert!(
        !out_missing.status.success(),
        "migrate-state must fail on missing state dir"
    );
    assert!(
        !missing_dir.exists(),
        "migrate-state must not create nonexistent state directory"
    );

    // 2) `migrate-state` with an existing `.keychain_master.key` MUST preserve that exact KEK
    //    into PostgreSQL `orch_cluster_kv` (`default_keychain_kek_b64`)!
    let local_dir = tmp.path().join("local-state");
    let store = StateStore::new(&local_dir).unwrap();
    let mut st = ClusterState::default();
    st.profiles.insert(
        "mig-prof".to_string(),
        SandboxProfile {
            name: "mig-prof".to_string(),
            image: "default".to_string(),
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
        },
    );
    store.save(&st).unwrap();
    let expected_kek_b64 =
        rsandbox_orch::kms::load_or_init_keychain_kek_b64(&local_dir.join(".keychain_master.key"))
            .unwrap();

    let wrong_key = tmp.path().join("different-key");
    std::fs::write(&wrong_key, b"different fixture key").unwrap();
    let migrate_external = |key_path: &std::path::Path| {
        Command::new(rsandboxd_bin).args(["migrate-state", "--from-state-dir", local_dir.to_str().unwrap(),
            "--database-url", &pg.url, "--cluster-token", "p5-mig-tok", "--vault-default-keychain-key-ref"])
            .arg(format!("file://{}", key_path.display())).output().unwrap()
    };
    let mismatch = migrate_external(&wrong_key);
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("local Keychain KEK does not match"));

    let out_ok = Command::new(rsandboxd_bin)
        .args([
            "migrate-state",
            "--from-state-dir",
            local_dir.to_str().unwrap(),
            "--database-url",
            &pg.url,
            "--cluster-token",
            "p5-mig-tok",
        ])
        .output()
        .expect("run rsandboxd migrate-state");
    assert!(
        out_ok.status.success(),
        "migrate-state failed: stdout='{}' stderr='{}'",
        String::from_utf8_lossy(&out_ok.stdout),
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let mig_json: Value = serde_json::from_slice(&out_ok.stdout).unwrap();
    assert_eq!(mig_json["imported_keychain_kek"], true);

    // Connecting a PG Store replica MUST load the exact migrated `default_keychain_kek_b64`!
    let (mcp_tx, _) = tokio::sync::broadcast::channel(16);
    let mixed_mode = migrate_external(&local_dir.join(".keychain_master.key"));
    assert!(!mixed_mode.status.success());
    assert!(String::from_utf8_lossy(&mixed_mode.stderr).contains("management mode differs"));
    let (pg_store, loaded_kek) = PgStore::connect_and_init(
        &pg.url,
        8,
        "ctrl-p5-check".to_string(),
        None,
        6,
        "p5-mig-tok",
        None,
        mcp_tx,
    )
    .await
    .unwrap();
    assert_eq!(
        loaded_kek,
        expected_kek_b64.as_str(),
        "PG HA cluster must preserve migrated local .keychain_master.key"
    );

    // 3) `complete_wake_tx` MUST reject committing `Running` onto a node already marked `offline`!
    pg_store
        .register_node(WorkerRegisterRequest {
            node_id: "node-off".to_string(),
            rpc_url: "http://127.0.0.1:1".to_string(),
            direct_url: None,
            capabilities: rsandbox_orch::model::NodeCapabilities::detect_local(),
            max_sandboxes: 4,
            cache_budget_bytes: 0,
            labels: BTreeMap::new(),
            images: vec!["default".to_string()],
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();
    let prof = pg_store.get_profile("mig-prof").await.unwrap();
    let now = chrono::Utc::now();
    let cand = SandboxInstance {
        id: "sbx_p5_off".to_string(),
        name: Some("p5-off".to_string()),
        profile: "mig-prof".to_string(),
        sandbox_type: None,
        state: SandboxState::Created,
        shutdown_generation: 0,
        rsandbox_id: None,
        assigned_node: None,
        last_node: None,
        lease_epoch: 0,
        sync_revision: None,
        encrypted: false,
        sync_strategy: SyncStrategy::WriteBack,
        idle_ttl_secs: 300,
        mounts: Vec::new(),
        env: BTreeMap::new(),
        node_selector: BTreeMap::new(),
        created_at: now,
        updated_at: now,
        last_active_at: now,
        last_error: None,
        profile_updated_at: Some(prof.updated_at),
        image_digest: None,
        fork_pending_hibernate: false,
        requires_versioned_blobs: false,
        is_warm_provisioning: false,
        pending_shutdown: None,
        forked_from: None,
        forked_from_snapshot: None,
        has_vault_keychain: false,
    };
    pg_store
        .create_or_claim_sandbox_tx(cand, true, false, false, None, &prof, None, "", None)
        .await
        .unwrap();
    let wake_dec = pg_store
        .begin_wake_tx(
            "sbx_p5_off",
            &rsandbox_orch::model::StartSandboxRequest::default(),
            None,
            true,
            None,
            false,
            true,
            None,
        )
        .await
        .unwrap();
    let new_epoch = match wake_dec {
        rsandbox_orch::pg_store::PgWakeDecision::Leader(p) => p.new_epoch,
        _ => panic!("expected Leader decision"),
    };

    // Simulate node going offline while wake RPC was in flight!
    {
        let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
            .execute(
                "UPDATE orch_nodes SET state = 'offline', spec = jsonb_set(spec, '{state}', '\"offline\"'::jsonb) WHERE node_id = 'node-off'",
                &[],
            )
            .await
            .unwrap();
    }

    let complete_err = pg_store
        .complete_wake_tx(
            "sbx_p5_off",
            new_epoch,
            "node-off",
            prof.updated_at,
            Ok(("rsbx_123456".to_string(), Some(1), None, false)),
            false,
        )
        .await
        .unwrap_err();
    assert_eq!(
        complete_err.code,
        rsandbox_orch::error::OrchErrorCode::WorkerUnavailable,
        "complete_wake_tx must reject committing Running onto an offline node: {complete_err:?}"
    );
    let after = pg_store.get_sandbox("sbx_p5_off").await.unwrap();
    assert_eq!(after.state, SandboxState::Failed);
    assert!(after.assigned_node.is_none());

    // 4) Even if a row is already `Running` on an already-`offline` node, `reconcile_housekeeping_tx`
    //    MUST sweep it to `Hibernated` (with store) / `Failed` (without store) and clear `assigned_node`!
    {
        let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
            .execute(
                "UPDATE orch_sandboxes SET state = 'running', assigned_node = 'node-off', \
                 spec = spec || '{\"state\":\"running\",\"assigned_node\":\"node-off\"}'::jsonb \
                 WHERE id = 'sbx_p5_off'",
                &[],
            )
            .await
            .unwrap();
    }
    pg_store
        .reconcile_housekeeping_tx(30, true, None)
        .await
        .unwrap();
    let swept = pg_store.get_sandbox("sbx_p5_off").await.unwrap();
    assert_eq!(
        swept.state,
        SandboxState::Hibernated,
        "reconcile_housekeeping_tx must sweep sandboxes stuck on already-offline nodes"
    );
    assert!(swept.assigned_node.is_none());

    pg_store.shutdown().await;
}

/// P1 #2: Retrying a fork with the same `Idempotency-Key` after a controller crash
/// (with child persisted in `Created`, `Failed`, or dead-controller `Provisioning` and
/// `rsandbox_id = None`) MUST resume the original fork and deliver parent data, rather
/// than falling back to `start_sandbox` and returning an empty child sandbox.
#[tokio::test]
async fn test_p1_02_pg_ha_fork_crash_retry_resumes_fork_with_parent_data() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };
    let tmp = TempDir::new().unwrap();
    let store_dir = tmp.path().join("bucket");
    fs::create_dir_all(&store_dir).unwrap();
    let store_url = format!("file://{}", store_dir.display());
    let wk_home = tmp.path().join("wk-home");
    fs::create_dir_all(&wk_home).unwrap();
    prepare_test_image(&[wk_home.as_path()], &store_url, "fork-ha-img", tmp.path());

    let kms = Arc::new(LocalKeyProvider::from_sources(None, None).unwrap());
    let cluster_tok = "pg-fork-cluster-tok";
    let api_tok = "pg-fork-api-tok";
    let auth = vec![("Authorization".to_string(), format!("Bearer {api_tok}"))];

    let (ctrl_a, url_a, h_a) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("ctrl-a"),
        &store_url,
        "ctrl-fork-a",
        cluster_tok,
        Some(api_tok),
        None,
        None,
        4,
        Arc::clone(&kms) as Arc<dyn rsandbox_orch::kms::KeyProvider>,
    )
    .await;
    let (_ctrl_b, url_b, h_b) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("ctrl-b"),
        &store_url,
        "ctrl-fork-b",
        cluster_tok,
        Some(api_tok),
        None,
        None,
        4,
        kms as Arc<dyn rsandbox_orch::kms::KeyProvider>,
    )
    .await;

    let (wk, wk_url, h_wk) =
        spawn_cluster_worker("node-fork-1", wk_home, &store_url, cluster_tok, 16).await;
    ctrl_a
        .register_node(WorkerRegisterRequest {
            node_id: wk.cfg.node_id.clone(),
            rpc_url: wk_url.clone(),
            direct_url: Some(wk_url.clone()),
            capabilities: wk.capabilities.clone(),
            max_sandboxes: wk.cfg.max_sandboxes,
            cache_budget_bytes: wk.cfg.cache_budget_bytes,
            labels: BTreeMap::new(),
            images: wk.list_local_images(),
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

    ctrl_a
        .upsert_profile(make_profile("fork-prof", "fork-ha-img", 300))
        .await
        .unwrap();

    // 1) Create parent sandbox, write `/workspace/marker`, and checkpoint to shared object store.
    let (st_p, parent): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_a}/v1/sandboxes"),
        Some(
            serde_json::to_value(CreateSandboxRequest {
                profile: "fork-prof".to_string(),
                sandbox_type: None,
                name: Some("parent-box".to_string()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_p, 201);

    let (st_w, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url_a}/v1/sandboxes/{}/fs/write", parent.id),
        Some(
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/marker".to_string(),
                content: "PARENT_MARKER_P1_02".to_string(),
                encoding: Default::default(),
                append: false,
                create_new: false,
                auto_wake: true,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_w, 200);

    let (st_cp, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url_a}/v1/sandboxes/{}/shutdown", parent.id),
        Some(
            serde_json::to_value(ShutdownSandboxRequest {
                mode: ShutdownMode::Hibernate,
                grace_ms: 2_000,
                keep_remote: true,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_cp, 200);

    // 2) Simulate a true controller crash mid-fork by hanging the worker RPC on a silent TCP
    //    listener until the child row + idempotency key are persisted in PostgreSQL, then
    //    killing the controller's heartbeat/lease and restoring the real worker URL.
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_wk_url = format!("http://{}", hang_listener.local_addr().unwrap());
    let held_conns = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let held_bg = Arc::clone(&held_conns);
    let h_hang = tokio::spawn(async move {
        while let Ok((stream, _)) = hang_listener.accept().await {
            held_bg.lock().await.push(stream);
        }
    });

    let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Helper: trigger a fork on `ctrl_url` against the hanging worker until `child_name` is
    // persisted in PostgreSQL, leaving the request suspended (simulating a hard controller crash).
    let trigger_hung_fork = |ctrl_url: String,
                             parent_id: String,
                             req: ForkSandboxRequest,
                             idem_key: String,
                             auth_hdrs: Vec<(String, String)>| {
        tokio::spawn(async move {
            let mut hdrs = auth_hdrs;
            hdrs.push(("Idempotency-Key".to_string(), idem_key));
            let _ = http_req_json::<Value>(
                "POST",
                format!("{ctrl_url}/v1/sandboxes/{parent_id}/fork"),
                Some(serde_json::to_value(&req).unwrap()),
                hdrs,
            )
            .await;
        })
    };

    // --- Crash Case A: controller dies while child is in `Provisioning` with `rsandbox_id = NULL` ---
    client
        .execute(
            "UPDATE orch_nodes SET spec = jsonb_set(spec, '{rpc_url}', to_jsonb($1::text)) WHERE node_id = 'node-fork-1'",
            &[&hang_wk_url],
        )
        .await
        .unwrap();

    let fork_req_prov = ForkSandboxRequest {
        name: Some("child-crash-prov".to_string()),
        from_snapshot: None,
        copy_keychain: true,
        profile: None,
        sandbox_type: None,
        start: true,
        mounts: None,
        env: BTreeMap::new(),
        idle_ttl_secs: None,
        node_selector: BTreeMap::new(),
        require_linux_exec: false,
    };
    let hung_req_a = trigger_hung_fork(
        url_a.clone(),
        parent.id.clone(),
        fork_req_prov.clone(),
        "idem-fork-crash-prov".to_string(),
        auth.clone(),
    );

    let mut child_prov_id = None;
    for _ in 0..80 {
        if let Ok(Some(row)) = client
            .query_opt(
                "SELECT id, state FROM orch_sandboxes WHERE name = 'child-crash-prov'",
                &[],
            )
            .await
        {
            let st: String = row.get(1);
            if st == "provisioning" {
                child_prov_id = Some(row.get::<_, String>(0));
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let child_prov_id = child_prov_id.expect("child-crash-prov must be persisted in provisioning state");

    // Simulate hard crash of ctrl_a: stop its heartbeat, expire its lease, restore live worker URL
    h_a.abort();
    hung_req_a.abort();
    client
        .execute(
            "UPDATE orch_controllers SET expires_at = now() - interval '30 seconds' WHERE controller_id = 'ctrl-fork-a'",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE orch_sandboxes SET transition_started_at = now() - interval '30 seconds' WHERE id = $1",
            &[&child_prov_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE orch_nodes SET spec = jsonb_set(spec, '{rpc_url}', to_jsonb($1::text)) WHERE node_id = 'node-fork-1'",
            &[&wk_url],
        )
        .await
        .unwrap();

    // Retry fork on surviving peer controller B with the SAME Idempotency-Key
    let mut retry_hdrs_prov = auth.clone();
    retry_hdrs_prov.push(("Idempotency-Key".to_string(), "idem-fork-crash-prov".to_string()));
    let (st_ok_prov, child_prov): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{}/fork", parent.id),
        Some(serde_json::to_value(&fork_req_prov).unwrap()),
        retry_hdrs_prov,
    )
    .await;
    assert_eq!(st_ok_prov, 201, "idempotent fork retry after mid-Provisioning crash must succeed");
    assert_eq!(child_prov.id, child_prov_id);
    assert_eq!(child_prov.state, SandboxState::Running);
    assert_eq!(child_prov.forked_from.as_deref(), Some(parent.id.as_str()));
    assert!(child_prov.rsandbox_id.is_some());

    let (st_rp, marker_prov): (u16, Value) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{}/fs/read", child_prov.id),
        Some(
            serde_json::to_value(FsReadRequest {
                path: "/workspace/marker".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_rp, 200, "child_prov must contain parent's /workspace/marker: {marker_prov}");
    assert_eq!(marker_prov["content"].as_str(), Some("PARENT_MARKER_P1_02"));

    // --- Crash Case B: controller dies right after persisting child row in `Created` state
    //     (before Provisioning / before worker fork) ---
    let (_ctrl_c, url_c, h_c) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("ctrl-c"),
        &store_url,
        "ctrl-fork-c",
        cluster_tok,
        Some(api_tok),
        None,
        None,
        4,
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap())
            as Arc<dyn rsandbox_orch::kms::KeyProvider>,
    )
    .await;

    client
        .execute(
            "UPDATE orch_nodes SET spec = jsonb_set(spec, '{rpc_url}', to_jsonb($1::text)) WHERE node_id = 'node-fork-1'",
            &[&hang_wk_url],
        )
        .await
        .unwrap();

    let fork_req_created = ForkSandboxRequest {
        name: Some("child-crash-created".to_string()),
        from_snapshot: None,
        copy_keychain: true,
        profile: None,
        sandbox_type: None,
        start: true,
        mounts: None,
        env: BTreeMap::new(),
        idle_ttl_secs: None,
        node_selector: BTreeMap::new(),
        require_linux_exec: false,
    };
    let hung_req_c = trigger_hung_fork(
        url_c,
        parent.id.clone(),
        fork_req_created.clone(),
        "idem-fork-crash-created".to_string(),
        auth.clone(),
    );

    let mut child_created_id = None;
    for _ in 0..80 {
        if let Ok(Some(row)) = client
            .query_opt(
                "SELECT id FROM orch_sandboxes WHERE name = 'child-crash-created'",
                &[],
            )
            .await
        {
            child_created_id = Some(row.get::<_, String>(0));
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let child_created_id = child_created_id.expect("child-crash-created must be persisted");

    // Simulate crash right after `create_or_claim_sandbox_tx` (state still `Created`, `rsandbox_id = NULL`)
    h_c.abort();
    hung_req_c.abort();
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'created', assigned_node = NULL, transition_owner = NULL, transition_started_at = NULL, \
             spec = spec || '{\"state\":\"created\",\"assigned_node\":null,\"rsandbox_id\":null}'::jsonb WHERE id = $1",
            &[&child_created_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE orch_nodes SET spec = jsonb_set(spec, '{rpc_url}', to_jsonb($1::text)) WHERE node_id = 'node-fork-1'",
            &[&wk_url],
        )
        .await
        .unwrap();

    // Direct `start_sandbox` on an unmaterialized fork row MUST fail closed instead of starting an empty sandbox!
    let (st_start_unmat, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{child_created_id}/start"),
        Some(json!({})),
        auth.clone(),
    )
    .await;
    assert!(
        st_start_unmat >= 400,
        "direct start on unmaterialized fork row must be rejected (got {st_start_unmat})"
    );

    // Retry fork on surviving peer controller B with the SAME Idempotency-Key -> resumes fork with parent data!
    let mut retry_hdrs_created = auth.clone();
    retry_hdrs_created.push(("Idempotency-Key".to_string(), "idem-fork-crash-created".to_string()));
    let (st_ok_created, child_created): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{}/fork", parent.id),
        Some(serde_json::to_value(&fork_req_created).unwrap()),
        retry_hdrs_created,
    )
    .await;
    assert_eq!(st_ok_created, 201, "idempotent fork retry from Created state must succeed");
    assert_eq!(child_created.id, child_created_id);
    assert_eq!(child_created.state, SandboxState::Running);
    assert_eq!(child_created.forked_from.as_deref(), Some(parent.id.as_str()));
    assert!(child_created.rsandbox_id.is_some());

    let (st_rc, marker_created): (u16, Value) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{}/fs/read", child_created.id),
        Some(
            serde_json::to_value(FsReadRequest {
                path: "/workspace/marker".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
        ),
        auth,
    )
    .await;
    assert_eq!(st_rc, 200, "child_created must contain parent's /workspace/marker: {marker_created}");
    assert_eq!(marker_created["content"].as_str(), Some("PARENT_MARKER_P1_02"));

    h_hang.abort();
    h_b.abort();
    h_wk.abort();
}

/// R2 P1 #8: Fork with `start=false` interrupted after persisting child as `Running` (before
/// hibernate completes) MUST transition the child to `Hibernated` on idempotent retry on a
/// peer controller, and MUST NOT later hibernate a child that was manually started.
#[tokio::test]
async fn test_r2_p1_08_pg_ha_fork_start_false_crash_retry_hibernates_child() {
    let Some(pg) = TestPostgresInstance::start().await else {
        eprintln!("[pg_ha_e2e] skipping test_r2_p1_08: RSANDBOXD_TEST_POSTGRES_URL not set");
        return;
    };

    let tmp = TempDir::new().unwrap();
    let bucket_dir = tmp.path().join("bucket");
    std::fs::create_dir_all(&bucket_dir).unwrap();
    let store_url = format!("file://{}", bucket_dir.display());
    let wk_home = tmp.path().join("worker-1");
    std::fs::create_dir_all(&wk_home).unwrap();
    prepare_test_image(&[wk_home.as_path()], &store_url, "r2-08-img", tmp.path());

    let cluster_tok = "r2-08-cluster-tok";
    let api_tok = "r2-08-api-tok";

    let (ctrl_a, url_a, h_a) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("ctrl-a"),
        &store_url,
        "ctrl-r2-08-a",
        cluster_tok,
        Some(api_tok),
        None,
        None,
        4,
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap())
            as Arc<dyn rsandbox_orch::kms::KeyProvider>,
    )
    .await;
    let (_ctrl_b, url_b, h_b) = spawn_pg_controller(
        &pg.url,
        tmp.path().join("ctrl-b"),
        &store_url,
        "ctrl-r2-08-b",
        cluster_tok,
        Some(api_tok),
        None,
        None,
        4,
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap())
            as Arc<dyn rsandbox_orch::kms::KeyProvider>,
    )
    .await;

    let (wk, wk_url, h_wk) =
        spawn_cluster_worker("node-r2-08", wk_home, &store_url, cluster_tok, 8).await;
    ctrl_a
        .register_node(WorkerRegisterRequest {
            node_id: wk.cfg.node_id.clone(),
            rpc_url: wk_url.clone(),
            direct_url: Some(wk_url.clone()),
            capabilities: wk.capabilities.clone(),
            max_sandboxes: wk.cfg.max_sandboxes,
            cache_budget_bytes: wk.cfg.cache_budget_bytes,
            labels: BTreeMap::new(),
            images: wk.list_local_images(),
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

    let mut prof = make_profile("r2-08-prof", "r2-08-img", 300);
    prof.sync_strategy = SyncStrategy::WriteBack;
    ctrl_a.upsert_profile(prof).await.unwrap();

    let auth = vec![("Authorization".to_string(), format!("Bearer {api_tok}"))];

    // 1) Create parent sandbox, write `/workspace/marker`, and hibernate it.
    let (st_p, parent): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_a}/v1/sandboxes"),
        Some(
            serde_json::to_value(CreateSandboxRequest {
                profile: "r2-08-prof".to_string(),
                sandbox_type: None,
                name: Some("parent-r2-08".to_string()),
                mounts: Vec::new(),
                env: BTreeMap::new(),
                idle_ttl_secs: None,
                auto_start: true,
                node_selector: BTreeMap::new(),
                require_linux_exec: false,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_p, 201);

    let (st_w, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url_a}/v1/sandboxes/{}/fs/write", parent.id),
        Some(
            serde_json::to_value(FsWriteRequest {
                path: "/workspace/marker".to_string(),
                content: "PARENT_R2_08".to_string(),
                encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                append: false,
                create_new: true,
                auto_wake: true,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_w, 200);

    let (st_h, _): (u16, Value) = http_req_json(
        "POST",
        format!("{url_a}/v1/sandboxes/{}/shutdown", parent.id),
        Some(
            serde_json::to_value(ShutdownSandboxRequest {
                mode: ShutdownMode::Hibernate,
                grace_ms: 2_000,
                keep_remote: true,
            })
            .unwrap(),
        ),
        auth.clone(),
    )
    .await;
    assert_eq!(st_h, 200);

    // 2) Put an intercepting proxy in front of the real worker:
    //    - `/internal/v1/fork` forwards transparently to the real worker (so `complete_wake`
    //      persists the child as `Running` with `fork_pending_hibernate = true`)
    //    - `/internal/v1/shutdown` hangs indefinitely (simulating controller A crashing right
    //      between `complete_wake` and hibernate!).
    let shutdown_hit = Arc::new(tokio::sync::Notify::new());
    let shutdown_hit_srv = Arc::clone(&shutdown_hit);
    let real_wk_for_proxy = wk_url.clone();
    let proxy_router = axum::Router::new()
        .route(
            "/internal/v1/fork",
            axum::routing::post(move |headers: axum::http::HeaderMap, body: String| {
                let real_wk = real_wk_for_proxy.clone();
                async move {
                    let tok = headers
                        .get("x-cluster-token")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let (st, resp_text) = tokio::task::spawn_blocking(move || {
                        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build();
                        let req = agent
                            .post(&format!("{real_wk}/internal/v1/fork"))
                            .set("Content-Type", "application/json")
                            .set("X-Cluster-Token", &tok);
                        match req.send_string(&body) {
                            Ok(r) => (r.status(), r.into_string().unwrap()),
                            Err(ureq::Error::Status(c, r)) => (c, r.into_string().unwrap()),
                            Err(e) => (500, format!("{{\"error\":{{\"message\":\"{e}\"}}}}")),
                        }
                    })
                    .await
                    .unwrap();
                    (
                        axum::http::StatusCode::from_u16(st).unwrap(),
                        [(axum::http::header::CONTENT_TYPE, "application/json")],
                        resp_text,
                    )
                }
            }),
        )
        .route(
            "/internal/v1/shutdown",
            axum::routing::post(move || {
                let hit = Arc::clone(&shutdown_hit_srv);
                async move {
                    hit.notify_one();
                    std::future::pending::<()>().await;
                    axum::http::StatusCode::OK
                }
            }),
        );
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_url = format!("http://{}", proxy_listener.local_addr().unwrap());
    let h_proxy = tokio::spawn(async move {
        let _ = axum::serve(proxy_listener, proxy_router).await;
    });

    let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    client
        .execute(
            "UPDATE orch_nodes SET spec = jsonb_set(spec, '{rpc_url}', to_jsonb($1::text)) WHERE node_id = 'node-r2-08'",
            &[&proxy_url],
        )
        .await
        .unwrap();

    let fork_req = ForkSandboxRequest {
        name: Some("child-start-false".to_string()),
        from_snapshot: None,
        copy_keychain: true,
        profile: None,
        sandbox_type: None,
        start: false,
        mounts: None,
        env: BTreeMap::new(),
        idle_ttl_secs: None,
        node_selector: BTreeMap::new(),
        require_linux_exec: false,
    };
    let idem_key = "idem-r2-08-start-false".to_string();

    let req_a_url = format!("{url_a}/v1/sandboxes/{}/fork", parent.id);
    let req_a_body = serde_json::to_value(&fork_req).unwrap();
    let mut req_a_hdrs = auth.clone();
    req_a_hdrs.push(("Idempotency-Key".to_string(), idem_key.clone()));
    let h_req_a = tokio::spawn(async move {
        let _ = http_req_json::<Value>("POST", req_a_url, Some(req_a_body), req_a_hdrs).await;
    });

    // Wait until controller A finished fork (`complete_wake`) and hit `/internal/v1/shutdown`!
    tokio::time::timeout(Duration::from_secs(20), shutdown_hit.notified())
        .await
        .expect("controller A must complete fork and enter shutdown");

    let row = client
        .query_one(
            "SELECT id, spec->>'fork_pending_hibernate', spec->>'rsandbox_id' FROM orch_sandboxes WHERE name = 'child-start-false'",
            &[],
        )
        .await
        .unwrap();
    let child_id: String = row.get(0);
    assert_eq!(row.get::<_, Option<String>>(1).as_deref(), Some("true"));
    assert!(row.get::<_, Option<String>>(2).is_some());

    // Abort controller A and put the PG row into the exact audit #8 crash window:
    // child persisted as `running` with `fork_pending_hibernate = true`, before hibernate started!
    h_a.abort();
    h_req_a.abort();
    h_proxy.abort();
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'running', transition_owner = NULL, transition_started_at = NULL, \
             spec = (spec || '{\"state\":\"running\",\"pending_shutdown\":null,\"fork_pending_hibernate\":true}'::jsonb) \
             WHERE id = $1",
            &[&child_id],
        )
        .await
        .unwrap();
    client
        .execute(
            "UPDATE orch_nodes SET spec = jsonb_set(spec, '{rpc_url}', to_jsonb($1::text)) WHERE node_id = 'node-r2-08'",
            &[&wk_url],
        )
        .await
        .unwrap();

    // 3) Retry fork on surviving peer controller B with the SAME Idempotency-Key!
    //    MUST complete hibernation and return `Hibernated` (NOT `Running`)!
    let mut retry_hdrs = auth.clone();
    retry_hdrs.push(("Idempotency-Key".to_string(), idem_key.clone()));
    let (st_retry, child_after): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{}/fork", parent.id),
        Some(serde_json::to_value(&fork_req).unwrap()),
        retry_hdrs.clone(),
    )
    .await;
    assert_eq!(st_retry, 201, "idempotent fork(start=false) retry must succeed");
    assert_eq!(child_after.id, child_id);
    assert_eq!(
        child_after.state,
        SandboxState::Hibernated,
        "child must be Hibernated after crash recovery retry, got {:?}",
        child_after.state
    );
    assert!(!child_after.fork_pending_hibernate);

    let db_after = client
        .query_one(
            "SELECT state, spec->>'fork_pending_hibernate' FROM orch_sandboxes WHERE id = $1",
            &[&child_id],
        )
        .await
        .unwrap();
    assert_eq!(db_after.get::<_, String>(0), "hibernated");
    assert_ne!(
        db_after.get::<_, Option<String>>(1).as_deref(),
        Some("true"),
        "fork_pending_hibernate must be cleared in PostgreSQL after hibernation"
    );

    // 4) Explicitly start the child -> verify parent data is intact, AND verify replaying the
    //    old Idempotency-Key does NOT shut down the manually started child!
    let (st_start, started): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{child_id}/start"),
        Some(json!({})),
        auth.clone(),
    )
    .await;
    assert_eq!(st_start, 200);
    assert_eq!(started.state, SandboxState::Running);

    let (st_r, marker): (u16, Value) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{child_id}/fs/read"),
        Some(
            serde_json::to_value(FsReadRequest {
                path: "/workspace/marker".to_string(),
                max_bytes: 4096,
                auto_wake: true,
            })
            .unwrap(),
        ),
        auth,
    )
    .await;
    assert_eq!(st_r, 200);
    assert_eq!(marker["content"].as_str(), Some("PARENT_R2_08"));

    let (st_replay, replayed): (u16, SandboxInstance) = http_req_json(
        "POST",
        format!("{url_b}/v1/sandboxes/{}/fork", parent.id),
        Some(serde_json::to_value(&fork_req).unwrap()),
        retry_hdrs,
    )
    .await;
    assert_eq!(st_replay, 201);
    assert_eq!(
        replayed.state,
        SandboxState::Running,
        "replaying old fork(start=false) key after manual start must NOT re-hibernate the running child"
    );

    h_b.abort();
    h_wk.abort();
}

/// R6-PG-1: Verify PostgreSQL HA idempotency fixes:
/// 1) Concurrent `create_or_claim_sandbox_tx` with `auto_start=false` and identical `idempotency_key`
///    serializes via per-key advisory lock and creates exactly one sandbox row.
/// 2) `complete_wake_tx(..., target_warm_pool=true)` is idempotent on retry once `WarmPooled`.
/// 3) `complete_shutdown_tx` is idempotent on retry once transitioned to `Hibernated` / `Migrating`.
#[tokio::test]
async fn r6_pg_ha_idempotent_create_wake_and_shutdown() {
    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };
    let (mcp_tx, _) = tokio::sync::broadcast::channel(16);
    let (store, _) = PgStore::connect_and_init(
        &pg.url,
        12,
        "ctrl-r6-idem".into(),
        None,
        10,
        "tok-r6-pg",
        None,
        mcp_tx,
    )
    .await
    .unwrap();

    // Seed profile + ready worker node.
    let profile = SandboxProfile {
        name: "r6-prof".into(),
        image: "tiny".into(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Auto,
        allow_cmds: None,
        network_policy: NetworkPolicy::Isolated,
        bind_cli_net: Vec::new(),
        max_net_mb: 16,
        allow_private_net: false,
        limits: ResourceLimits::default(),
        encrypted: false,
        key_ref: None,
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 0,
        idle_ttl_secs: 600,
        min_warm_pool: 1,
        env: BTreeMap::new(),
        default_mounts: Vec::new(),
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    };
    store.upsert_profile(&profile).await.unwrap();
    store
        .register_node(WorkerRegisterRequest {
            node_id: "node-r6-1".into(),
            rpc_url: "http://127.0.0.1:9999".into(),
            direct_url: Some("http://127.0.0.1:9999".into()),
            capabilities: rsandbox_orch::model::NodeCapabilities::detect_local(),
            max_sandboxes: 16,
            cache_budget_bytes: 0,
            labels: BTreeMap::new(),
            images: vec!["tiny".into()],
            image_digests: BTreeMap::new(),
        })
        .await
        .unwrap();

    // 1) 8 concurrent `create_or_claim_sandbox_tx` with auto_start=false and same idempotency key.
    let mut futs = Vec::new();
    for i in 0..8usize {
        let st = Arc::clone(&store);
        let prof = profile.clone();
        futs.push(tokio::spawn(async move {
            let now = chrono::Utc::now();
            let cand = SandboxInstance {
                id: format!("sbx-idem-r6-{i}"),
                name: None,
                profile: prof.name.clone(),
                sandbox_type: None,
                state: SandboxState::Hibernated,
                shutdown_generation: 0,
                rsandbox_id: None,
                assigned_node: None,
                last_node: None,
                lease_epoch: 0,
                sync_revision: None,
                encrypted: prof.encrypted,
                sync_strategy: prof.sync_strategy,
                mounts: Vec::new(),
                env: BTreeMap::new(),
                node_selector: BTreeMap::new(),
                idle_ttl_secs: 600,
                created_at: now,
                updated_at: now,
                last_active_at: now,
                last_error: None,
                forked_from: None,
                forked_from_snapshot: None,
                fork_pending_hibernate: false,
                profile_updated_at: None,
                image_digest: None,
                pending_shutdown: None,
                has_vault_keychain: false,
                requires_versioned_blobs: false,
                is_warm_provisioning: false,
            };
            st.create_or_claim_sandbox_tx(
                cand,
                false,
                false,
                false,
                None,
                &prof,
                Some("r6-shared-idem-key"),
                "req-hash-r6",
                None,
            )
            .await
            .unwrap()
        }));
    }
    let mut ids = std::collections::BTreeSet::new();
    for f in futs {
        let outcome = f.await.unwrap();
        let id = match outcome {
            rsandbox_orch::pg_store::PgCreateOutcome::Inserted(s)
            | rsandbox_orch::pg_store::PgCreateOutcome::ClaimedWarm(s)
            | rsandbox_orch::pg_store::PgCreateOutcome::Existing(s) => s.id,
        };
        ids.insert(id);
    }
    assert_eq!(ids.len(), 1, "concurrent auto_start=false creates with same Idempotency-Key must converge to 1 sandbox: {ids:?}");
    let all_sbxs = store.list_sandboxes().await.unwrap();
    assert_eq!(all_sbxs.len(), 1, "expected exactly 1 sandbox row, got {}", all_sbxs.len());

    // 2) `complete_wake_tx(..., target_warm_pool=true)` retry idempotency.
    let sbx_id = ids.into_iter().next().unwrap();
    let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { let _ = conn.await; });
    let mut warm_sbx = store.get_sandbox(&sbx_id).await.unwrap();
    warm_sbx.state = SandboxState::Provisioning;
    warm_sbx.lease_epoch = 1;
    warm_sbx.is_warm_provisioning = true;
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'provisioning', lease_epoch = 1, is_warm_provisioning = TRUE, transition_owner = 'ctrl-r6-idem', transition_started_at = now(), spec = $2 WHERE id = $1",
            &[&sbx_id, &tokio_postgres::types::Json(&warm_sbx)],
        )
        .await
        .unwrap();
    let wake_ok: rsandbox_orch::error::Result<(String, Option<u64>, Option<String>, bool)> =
        Ok(("rsbx-warm-1".into(), Some(1), None, false));
    let w1 = store
        .complete_wake_tx(&sbx_id, 1, "node-r6-1", profile.updated_at, wake_ok.clone(), true)
        .await
        .unwrap();
    assert_eq!(w1.state, SandboxState::WarmPooled);
    let w2 = store
        .complete_wake_tx(&sbx_id, 1, "node-r6-1", profile.updated_at, wake_ok, true)
        .await
        .unwrap();
    assert_eq!(w2.state, SandboxState::WarmPooled, "retry of warm-pool complete_wake_tx must be idempotent");

    // 3) `complete_shutdown_tx` retry idempotency (both into_migrating=true and into_migrating=false).
    let mut shutting_sbx = store.get_sandbox(&sbx_id).await.unwrap();
    shutting_sbx.state = SandboxState::Hibernating;
    shutting_sbx.lease_epoch = 2;
    shutting_sbx.shutdown_generation = 1;
    shutting_sbx.assigned_node = Some("node-r6-1".into());
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'hibernating', lease_epoch = 2, assigned_node = 'node-r6-1', transition_owner = 'ctrl-r6-idem', transition_started_at = now(), spec = $2 WHERE id = $1",
            &[&sbx_id, &tokio_postgres::types::Json(&shutting_sbx)],
        )
        .await
        .unwrap();
    let s1 = store
        .complete_shutdown_tx(&sbx_id, ShutdownMode::Hibernate, 2, 1, Some(2), None, true)
        .await
        .unwrap();
    assert_eq!(s1.state, SandboxState::Migrating);
    let s2 = store
        .complete_shutdown_tx(&sbx_id, ShutdownMode::Hibernate, 2, 1, Some(2), None, true)
        .await
        .unwrap();
    assert_eq!(s2.state, SandboxState::Migrating, "retry of complete_shutdown_tx(into_migrating=true) must be idempotent");

    // Also test plain Hibernate -> Hibernated retry idempotency.
    shutting_sbx.state = SandboxState::Hibernating;
    shutting_sbx.lease_epoch = 3;
    shutting_sbx.shutdown_generation = 2;
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'hibernating', lease_epoch = 3, assigned_node = 'node-r6-1', transition_owner = 'ctrl-r6-idem', transition_started_at = now(), spec = $2 WHERE id = $1",
            &[&sbx_id, &tokio_postgres::types::Json(&shutting_sbx)],
        )
        .await
        .unwrap();
    let h1 = store
        .complete_shutdown_tx(&sbx_id, ShutdownMode::Hibernate, 3, 2, Some(3), None, false)
        .await
        .unwrap();
    assert_eq!(h1.state, SandboxState::Hibernated);
    let h2 = store
        .complete_shutdown_tx(&sbx_id, ShutdownMode::Hibernate, 3, 2, Some(3), None, false)
        .await
        .unwrap();
    assert_eq!(h2.state, SandboxState::Hibernated, "retry of complete_shutdown_tx(Hibernate) must be idempotent");
}

/// R7-PG-HA:
/// 1) `complete_shutdown_tx` must reject a stale `shutdown_generation` (or stale `lease_epoch`)
///    even when `transition_owner` matches the same controller_id.
/// 2) `abort_migrate_tx` must refuse to revert a `Failed` sandbox that has `pending_shutdown`
///    (e.g., Destroy) queued, preserving the pending shutdown intent.
#[tokio::test]
async fn r7_pg_ha_stale_shutdown_generation_and_abort_migrate_fencing() {
    use rsandbox_orch::error::OrchErrorCode;
    use rsandbox_orch::pg_store::PgCreateOutcome;

    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };
    let (mcp_tx, _) = tokio::sync::broadcast::channel(16);
    let (store, _) = PgStore::connect_and_init(
        &pg.url,
        8,
        "ctrl-r7-fence".into(),
        None,
        10,
        "tok-r7-pg",
        None,
        mcp_tx,
    )
    .await
    .unwrap();

    let prof = SandboxProfile {
        name: "r7-fence-prof".into(),
        image: "img-r7".into(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Auto,
        allow_cmds: None,
        network_policy: NetworkPolicy::Isolated,
        bind_cli_net: Vec::new(),
        max_net_mb: 16,
        allow_private_net: false,
        limits: ResourceLimits::default(),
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
    };
    store.upsert_profile(&prof).await.unwrap();

    let now = chrono::Utc::now();
    let cand = SandboxInstance {
        id: "sbx-r7-fence".into(),
        name: Some("r7-fence-name".into()),
        profile: prof.name.clone(),
        sandbox_type: None,
        state: SandboxState::Hibernated,
        shutdown_generation: 0,
        rsandbox_id: None,
        assigned_node: None,
        last_node: None,
        lease_epoch: 0,
        sync_revision: None,
        encrypted: prof.encrypted,
        sync_strategy: prof.sync_strategy,
        mounts: Vec::new(),
        env: BTreeMap::new(),
        node_selector: BTreeMap::new(),
        idle_ttl_secs: 0,
        created_at: now,
        updated_at: now,
        last_active_at: now,
        last_error: None,
        forked_from: None,
        forked_from_snapshot: None,
        fork_pending_hibernate: false,
        profile_updated_at: None,
        image_digest: None,
        pending_shutdown: None,
        has_vault_keychain: false,
        requires_versioned_blobs: false,
        is_warm_provisioning: false,
    };
    let sbx = match store
        .create_or_claim_sandbox_tx(
            cand,
            false,
            false,
            false,
            None,
            &prof,
            None,
            "hash-r7",
            None,
        )
        .await
        .unwrap()
    {
        PgCreateOutcome::Inserted(s) | PgCreateOutcome::ClaimedWarm(s) | PgCreateOutcome::Existing(s) => s,
    };

    let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { let _ = conn.await; });

    // 1) Stale shutdown_generation (1 vs current 2) with SAME controller_id and SAME lease_epoch=4 MUST be rejected.
    let mut active_shut = sbx.clone();
    active_shut.state = SandboxState::Hibernating;
    active_shut.lease_epoch = 4;
    active_shut.shutdown_generation = 2;
    active_shut.assigned_node = Some("node-r7-1".into());
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'hibernating', lease_epoch = 4, assigned_node = 'node-r7-1', transition_owner = 'ctrl-r7-fence', transition_started_at = now(), spec = $2 WHERE id = $1",
            &[&sbx.id, &tokio_postgres::types::Json(&active_shut)],
        )
        .await
        .unwrap();

    let stale_gen_err = store
        .complete_shutdown_tx(&sbx.id, ShutdownMode::Hibernate, 4, 1, Some(10), None, false)
        .await
        .unwrap_err();
    assert_eq!(
        stale_gen_err.code,
        OrchErrorCode::LeaseFenced,
        "stale shutdown_generation must be fenced: {stale_gen_err:?}"
    );
    // Row must remain in Hibernating at shutdown_generation=2!
    let still_hib = store.get_sandbox(&sbx.id).await.unwrap();
    assert_eq!(still_hib.state, SandboxState::Hibernating);
    assert_eq!(still_hib.shutdown_generation, 2);

    // Matching (epoch=4, shutdown_generation=2) succeeds cleanly.
    let ok_hib = store
        .complete_shutdown_tx(&sbx.id, ShutdownMode::Hibernate, 4, 2, Some(10), None, false)
        .await
        .unwrap();
    assert_eq!(ok_hib.state, SandboxState::Hibernated);

    // 2) `abort_migrate_tx` must NOT revert a `Failed` sandbox that has `pending_shutdown = Some(Destroy)`.
    let mut failed_with_pending = ok_hib.clone();
    failed_with_pending.state = SandboxState::Failed;
    failed_with_pending.lease_epoch = 5;
    failed_with_pending.pending_shutdown = Some(ShutdownSandboxRequest {
        mode: ShutdownMode::Destroy,
        grace_ms: 1_000,
        keep_remote: false,
    });
    client
        .execute(
            "UPDATE orch_sandboxes SET state = 'failed', lease_epoch = 5, transition_owner = 'ctrl-r7-fence', transition_started_at = now(), spec = $2 WHERE id = $1",
            &[&sbx.id, &tokio_postgres::types::Json(&failed_with_pending)],
        )
        .await
        .unwrap();

    store
        .abort_migrate_tx(&sbx.id, SandboxState::Hibernated)
        .await;
    let after_abort = store.get_sandbox(&sbx.id).await.unwrap();
    assert_eq!(
        after_abort.state,
        SandboxState::Failed,
        "abort_migrate_tx must NOT revert a Failed sandbox with pending_shutdown"
    );
    assert_eq!(
        after_abort.pending_shutdown.as_ref().map(|p| p.mode),
        Some(ShutdownMode::Destroy)
    );
}

/// Phase 2 PG HA regressions: OR-12 (cordoned column survives Offline reconnect), OR-15 (PG profile
/// immutability), OR-16 (PG OIDC session revocation persistence), PE-03/OR-23 (migration v5 audit indexes
/// & filtered pagination), and FM-08 (PG warm placeholder hijack rejection).
#[tokio::test]
async fn test_p2_pg_ha_cordoned_profile_oidc_audit_and_warm_regressions() {
    use rsandbox_orch::error::OrchErrorCode;
    use rsandbox_orch::model::{NodeCapabilities, NodeState, StartSandboxRequest, WorkerHeartbeatRequest};

    let Some(pg) = TestPostgresInstance::start().await else {
        return;
    };
    let (mcp_tx, _) = tokio::sync::broadcast::channel(16);
    let (store, _) = PgStore::connect_and_init(
        &pg.url,
        4,
        "ctrl-p2-pg".into(),
        None,
        6,
        "p2-pg-cluster-tok",
        None,
        mcp_tx,
    )
    .await
    .unwrap();

    // 1. PE-03 / OR-23: Verify migration v5 audit indexes exist and dynamic filtered queries work.
    let (client, conn) = tokio_postgres::connect(&pg.url, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let idx_rows = client
        .query(
            "SELECT indexname FROM pg_indexes WHERE tablename = 'orch_audit_events'",
            &[],
        )
        .await
        .unwrap();
    let idx_names: std::collections::HashSet<String> = idx_rows.into_iter().map(|r| r.get(0)).collect();
    for expected in [
        "idx_orch_audit_events_sandbox_ts",
        "idx_orch_audit_events_node_ts",
        "idx_orch_audit_events_kind_ts",
        "idx_orch_audit_events_ts_id",
    ] {
        assert!(idx_names.contains(expected), "missing PG migration v5 index '{expected}'; found {idx_names:?}");
    }

    // 2. OR-12: Draining node stays cordoned across Offline -> heartbeat and re-register until uncordon.
    let node_req = WorkerRegisterRequest {
        node_id: "pg-node-cordon".into(),
        rpc_url: "http://127.0.0.1:19876".into(),
        direct_url: None,
        capabilities: NodeCapabilities::detect_local(),
        max_sandboxes: 4,
        cache_budget_bytes: 64 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["default".into()],
        image_digests: BTreeMap::new(),
    };
    store.register_node(node_req.clone()).await.unwrap();
    let _ = store.set_node_draining_and_list_evictable("pg-node-cordon", false).await.unwrap();
    client
        .execute(
            "UPDATE orch_nodes SET last_heartbeat_at = now() - interval '120 seconds' WHERE node_id = 'pg-node-cordon'",
            &[],
        )
        .await
        .unwrap();
    store.reconcile_housekeeping_tx(30, false, None).await.unwrap();
    let off = store.get_node("pg-node-cordon").await.unwrap().unwrap();
    assert_eq!(off.state, NodeState::Offline);
    assert!(off.cordoned);
    let hb = store
        .heartbeat_node(
            WorkerHeartbeatRequest {
                node_id: "pg-node-cordon".into(),
                active_sandboxes: 0,
                cache_used_bytes: 0,
                images: vec!["default".into()],
                image_digests: BTreeMap::new(),
                cached_sandboxes: Vec::new(),
                cached_datasets: Vec::new(),
                held_leases: BTreeMap::new(),
                lease_activity: BTreeMap::new(),
                busy_sandboxes: Vec::new(),
                observed_at: Some(chrono::Utc::now()),
            },
            false,
        )
        .await
        .unwrap();
    assert_eq!(hb.node_state, NodeState::Draining);
    let uncord = store.uncordon_node("pg-node-cordon").await.unwrap();
    assert_eq!(uncord.state, NodeState::Ready);
    assert!(!uncord.cordoned);

    // 3. OR-15 & FM-08: Profile immutability + warm placeholder hijack rejection in PG.
    let mut prof = make_profile("pg-p2-prof", "default", 300);
    store.upsert_profile(&prof).await.unwrap();
    let now = chrono::Utc::now();
    let warm_inst = SandboxInstance {
        id: "sbx_pg_warm_ph".into(),
        name: None,
        profile: "pg-p2-prof".into(),
        sandbox_type: None,
        state: SandboxState::Created,
        rsandbox_id: None,
        assigned_node: None,
        last_node: None,
        lease_epoch: 0,
        sync_revision: None,
        encrypted: false,
        sync_strategy: SyncStrategy::WriteBack,
        idle_ttl_secs: 300,
        mounts: Vec::new(),
        env: BTreeMap::new(),
        node_selector: BTreeMap::new(),
        created_at: now,
        updated_at: now,
        last_active_at: now,
        last_error: None,
        pending_shutdown: None,
        shutdown_generation: 0,
        is_warm_provisioning: true,
        profile_updated_at: None,
        image_digest: None,
        forked_from: None,
        forked_from_snapshot: None,
        fork_pending_hibernate: false,
        requires_versioned_blobs: false,
        has_vault_keychain: false,
    };
    store.insert_warm_placeholder(&warm_inst).await.unwrap();
    let hijack = store
        .begin_wake_tx("sbx_pg_warm_ph", &StartSandboxRequest::default(), None, true, None, false, false, None)
        .await
        .err()
        .expect("begin_wake_tx must reject hijacking warm placeholder");
    assert_eq!(hijack.code, OrchErrorCode::Conflict);

    prof.image = "different-img".into();
    assert_eq!(store.upsert_profile(&prof).await.unwrap_err().code, OrchErrorCode::Conflict);
    store.delete_sandbox_row("sbx_pg_warm_ph").await;
    store.upsert_profile(&prof).await.unwrap();

    // 4. OR-16: PG OIDC session revocation persistence & listing.
    let exp = chrono::Utc::now().timestamp() + 3600;
    assert!(!store.is_oidc_session_revoked("sid-pg-test-1").await.unwrap());
    store.revoke_oidc_session("sid-pg-test-1", exp).await.unwrap();
    assert!(store.is_oidc_session_revoked("sid-pg-test-1").await.unwrap());
    let revoked_list = store.list_revoked_oidc_sessions().await.unwrap();
    assert!(revoked_list.iter().any(|(sid, _)| sid == "sid-pg-test-1"));

    // 5. OR-12 Upgrade regression: simulate a v4 `draining` node (and a buggy-v5 node where SQL
    //    `cordoned=TRUE` but `spec` JSONB lacks `"cordoned"`) and verify migration v5/v6 +
    //    `reconcile_housekeeping_tx` backfill `spec.cordoned = true` and keep `Draining` across
    //    `Offline` -> `heartbeat_node`.
    let legacy_req = WorkerRegisterRequest {
        node_id: "pg-node-v4-draining".into(),
        rpc_url: "http://127.0.0.1:19877".into(),
        direct_url: None,
        capabilities: NodeCapabilities::detect_local(),
        max_sandboxes: 4,
        cache_budget_bytes: 64 * 1024 * 1024,
        labels: BTreeMap::new(),
        images: vec!["default".into()],
        image_digests: BTreeMap::new(),
    };
    store.register_node(legacy_req).await.unwrap();
    let _ = store.set_node_draining_and_list_evictable("pg-node-v4-draining", false).await.unwrap();
    // Strip `"cordoned"` from JSONB `spec` and delete migrations 5 & 6 to replay full v4 -> v6 upgrade.
    client
        .execute(
            "UPDATE orch_nodes SET cordoned = FALSE, spec = spec - 'cordoned' WHERE node_id = 'pg-node-v4-draining'",
            &[],
        )
        .await
        .unwrap();
    client
        .execute("DELETE FROM orch_schema_migrations WHERE version IN (5, 6)", &[])
        .await
        .unwrap();

    let (mcp_tx2, _) = tokio::sync::broadcast::channel(16);
    let (store_upgraded, _) = PgStore::connect_and_init(
        &pg.url,
        4,
        "ctrl-p2-pg-upgrade".into(),
        None,
        6,
        "p2-pg-cluster-tok",
        None,
        mcp_tx2,
    )
    .await
    .unwrap();
    let upgraded_node = store_upgraded.get_node("pg-node-v4-draining").await.unwrap().unwrap();
    assert_eq!(upgraded_node.state, NodeState::Draining);
    assert!(
        upgraded_node.cordoned,
        "OR-12 migration v5/v6 must backfill spec.cordoned=true for legacy draining nodes"
    );

    // Also test defensive self-heal in `reconcile_housekeeping_tx` even if `spec` lacks `cordoned`
    // directly before timing out to Offline, and migration v6 self-heal on already-v5 rows.
    client
        .execute(
            "UPDATE orch_nodes SET state = 'draining', cordoned = TRUE, spec = spec - 'cordoned', last_heartbeat_at = now() - interval '120 seconds' WHERE node_id = 'pg-node-v4-draining'",
            &[],
        )
        .await
        .unwrap();
    store_upgraded.reconcile_housekeeping_tx(30, false, None).await.unwrap();
    let off_upgraded = store_upgraded.get_node("pg-node-v4-draining").await.unwrap().unwrap();
    assert_eq!(off_upgraded.state, NodeState::Offline);
    assert!(off_upgraded.cordoned, "housekeeping must preserve cordoned=true when Draining node times out");

    let hb_upgraded = store_upgraded
        .heartbeat_node(
            WorkerHeartbeatRequest {
                node_id: "pg-node-v4-draining".into(),
                active_sandboxes: 0,
                cache_used_bytes: 0,
                images: vec!["default".into()],
                image_digests: BTreeMap::new(),
                cached_sandboxes: Vec::new(),
                cached_datasets: Vec::new(),
                held_leases: BTreeMap::new(),
                lease_activity: BTreeMap::new(),
                busy_sandboxes: Vec::new(),
                observed_at: Some(chrono::Utc::now()),
            },
            false,
        )
        .await
        .unwrap();
    assert_eq!(
        hb_upgraded.node_state,
        NodeState::Draining,
        "upgraded legacy draining node must NOT silently flip to Ready after Offline -> heartbeat"
    );

    // Verify migration v6 independently repairs a row that ran the pre-fix v5 migration
    // (state='offline', cordoned=TRUE column, spec missing 'cordoned').
    client
        .execute(
            "UPDATE orch_nodes SET state = 'offline', cordoned = TRUE, spec = (spec - 'cordoned') || '{\"state\":\"offline\"}'::jsonb WHERE node_id = 'pg-node-v4-draining'",
            &[],
        )
        .await
        .unwrap();
    client
        .execute("DELETE FROM orch_schema_migrations WHERE version = 6", &[])
        .await
        .unwrap();
    let (mcp_tx3, _) = tokio::sync::broadcast::channel(16);
    let (store_v6, _) = PgStore::connect_and_init(
        &pg.url,
        4,
        "ctrl-p2-pg-v6".into(),
        None,
        6,
        "p2-pg-cluster-tok",
        None,
        mcp_tx3,
    )
    .await
    .unwrap();
    let v6_node = store_v6.get_node("pg-node-v4-draining").await.unwrap().unwrap();
    assert_eq!(v6_node.state, NodeState::Offline);
    assert!(v6_node.cordoned, "migration v6 must self-heal cordoned=TRUE rows whose spec missed cordoned");

    store_v6.shutdown().await;
    store_upgraded.shutdown().await;
    store.shutdown().await;
}
