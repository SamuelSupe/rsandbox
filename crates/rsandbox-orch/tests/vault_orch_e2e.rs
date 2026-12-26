use base64::Engine;
use rsandbox::config::{CgroupMode, NetworkPolicy, ResourceLimits, StorageDriverKind};
use rsandbox::secret::{
    ResolverConfig, SecretResolver, VaultAuthConfig, VaultClientConfig, VaultKvVersion,
    VaultTlsConfig,
};
use rsandbox_orch::api::{
    ControllerRouterOptions, build_controller_router_with_options, build_worker_router,
};
use rsandbox_orch::controller::redactor::SecretRedactor;
use rsandbox_orch::controller::{
    ControllerConfig, ControllerEngine, ControllerVaultOptions, LiveAuthTokens,
};
use rsandbox_orch::error::OrchErrorCode;
use rsandbox_orch::kms::{
    CompositeKeyProvider, KeyProvider, LocalKeyProvider, VaultKeyProvider, VaultKmsConfig,
};
use rsandbox_orch::model::{
    CreateSandboxRequest, LeaseTicketRequest, PullImageRequest, SandboxProfile, SyncStrategy,
};
use rsandbox_orch::pg_store::PgDsnProvider;
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

// -------------------- Mock HTTP Vault Server --------------------

#[derive(Default)]
struct OrchMockVaultState {
    kv2: HashMap<String, Value>,
    outage: AtomicBool,
    accepted_jwt: String,
    valid_tokens: HashMap<String, u64>,
}

struct OrchMockVault {
    addr: String,
    state: Arc<Mutex<OrchMockVaultState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for OrchMockVault {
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

fn spawn_orch_mock_vault() -> OrchMockVault {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(OrchMockVaultState {
        accepted_jwt: "orch-sa-jwt-1".into(),
        ..Default::default()
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let st_bg = Arc::clone(&state);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let st = Arc::clone(&st_bg);
            thread::spawn(move || {
                let _ = handle_vault_http(stream, &st);
            });
        }
    });
    OrchMockVault {
        addr: format!("http://127.0.0.1:{port}"),
        state,
        stop,
        handle: Some(handle),
    }
}

fn handle_vault_http(
    mut stream: std::net::TcpStream,
    state: &Arc<Mutex<OrchMockVaultState>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(&mut stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0].to_string();
    let path = parts[1].split('?').next().unwrap_or(parts[1]).to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers.get("content-length").and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut body = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut body)?;
    }
    drop(reader);

    let (status, resp_body) = {
        let mut st = state.lock().unwrap();
        if st.outage.load(Ordering::SeqCst) {
            (503u16, br#"{"errors":["vault unavailable"]}"#.to_vec())
        } else if method == "POST" && path == "/v1/auth/kubernetes/login" {
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            if v.get("jwt").and_then(Value::as_str) == Some(st.accepted_jwt.as_str()) {
                let tok = "hvs.orch-k8s-tok".to_string();
                st.valid_tokens.insert(tok.clone(), 300);
                (
                    200,
                    serde_json::to_vec(&json!({
                        "auth": { "client_token": tok, "lease_duration": 300, "renewable": true }
                    }))
                    .unwrap(),
                )
            } else {
                (403, br#"{"errors":["bad jwt"]}"#.to_vec())
            }
        } else {
            let tok_ok = headers
                .get("x-vault-token")
                .is_some_and(|t| st.valid_tokens.contains_key(t));
            if !tok_ok {
                (403, br#"{"errors":["permission denied"]}"#.to_vec())
            } else if method == "POST" && path == "/v1/auth/token/renew-self" {
                (
                    200,
                    serde_json::to_vec(&json!({
                        "auth": { "client_token": "hvs.orch-k8s-tok", "lease_duration": 300, "renewable": true }
                    }))
                    .unwrap(),
                )
            } else if method == "GET"
                && let Some(rel) = path.strip_prefix("/v1/")
                && let Some(doc) = st.kv2.get(rel)
            {
                (
                    200,
                    serde_json::to_vec(&json!({
                        "data": { "data": doc, "metadata": { "version": 1 } }
                    }))
                    .unwrap(),
                )
            } else {
                (404, br#"{"errors":[]}"#.to_vec())
            }
        }
    };

    let header = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&resp_body)?;
    stream.flush()
}

fn make_k8s_resolver(
    vault_addr: &str,
    jwt_path: &Path,
    secret_path: Option<&str>,
    cache_ttl: Duration,
    keychain_allowed_prefixes: Vec<String>,
) -> Arc<SecretResolver> {
    Arc::new(
        SecretResolver::from_config(ResolverConfig {
            vault_client_cfg: Some(VaultClientConfig {
                addr: vault_addr.to_string(),
                namespace: None,
                auth: VaultAuthConfig::Kubernetes {
                    role: "rsandbox-controller".into(),
                    mount: "kubernetes".into(),
                    jwt_path: jwt_path.to_path_buf(),
                },
                tls: VaultTlsConfig::default(),
                default_kv_version: VaultKvVersion::V2,
                explicit_kv_mount: None,
                timeout: Duration::from_secs(5),
            }),
            vault_config_error: None,
            secret_path: secret_path.map(str::to_string),
            secret_file: None,
            cache_ttl,
            keychain_allowed_prefixes,
        })
        .unwrap(),
    )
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
) -> (u16, String) {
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
        let (status, r) = match resp {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("http call failed for {url}: {e}"),
        };
        (status, r.into_string().unwrap_or_default())
    })
    .await
    .unwrap()
}

// -------------------- Test 1: CompositeKeyProvider + VaultKeyProvider + Allowlist + Stale-Grace --------------------

#[test]
fn test_vault_kms_composite_allowlist_and_stale_grace() {
    let tmp = TempDir::new().unwrap();
    let jwt_path = tmp.path().join("sa.jwt");
    fs::write(&jwt_path, "orch-sa-jwt-1").unwrap();

    let vault = spawn_orch_mock_vault();
    let kek_default = [0xAAu8; 32];
    let kek_tenant_b = [0xCCu8; 32];
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    {
        let mut st = vault.state.lock().unwrap();
        st.kv2.insert("secret/data/kms/default".into(), json!({ "kek": b64(&kek_default) }));
        st.kv2.insert("secret/data/kms/logical/tenant-a".into(), json!({ "key": "tenant-a-raw-kek-material" }));
        st.kv2.insert("secret/data/kms/tenants/b".into(), json!({ "kek": b64(&kek_tenant_b) }));
        st.kv2.insert("secret/data/forbidden/c".into(), json!({ "kek": b64(&[0xDDu8; 32]) }));
    }

    // Use a very short 1ms cache_ttl so the entry expires quickly, forcing stale_grace on outage!
    let resolver = make_k8s_resolver(&vault.addr, &jwt_path, None, Duration::from_millis(1), vec![]);
    let vault_kms = VaultKeyProvider::new(
        Arc::clone(&resolver),
        VaultKmsConfig {
            default_key_ref: Some("vault://secret/kms/default#kek?encoding=base64".into()),
            kms_prefix: Some("secret/kms/logical".into()),
            kms_field: "key".into(),
            kms_allowed_prefixes: vec!["secret/kms/tenants/".into()],
            stale_grace: Duration::from_secs(60),
        },
    )
    .unwrap();
    let local_kms = LocalKeyProvider::from_sources(None, None).unwrap().with_named_key("local-k1", vec![0x55u8; 32]);
    let kms = CompositeKeyProvider::new(local_kms, Some(vault_kms));

    // 1. Default KEK resolved from Vault
    assert_eq!(&kms.resolve_raw_key(None).unwrap().unwrap()[..], &kek_default[..]);
    // 2. Local named key still works
    assert_eq!(&kms.resolve_raw_key(Some("local-k1")).unwrap().unwrap()[..], &[0x55u8; 32]);
    // 3. Logical kms_prefix key_ref resolves secret/kms/logical/tenant-a#key
    assert_eq!(&kms.resolve_raw_key(Some("tenant-a")).unwrap().unwrap()[..], b"tenant-a-raw-kek-material");
    // 4. Explicit vault:// within kms_allowed_prefixes resolves cleanly
    assert_eq!(
        &kms.resolve_raw_key(Some("vault://secret/kms/tenants/b#kek?encoding=base64")).unwrap().unwrap()[..],
        &kek_tenant_b[..]
    );
    // 5. Unauthorized vault:// & file:// fail-closed!
    assert_eq!(kms.validate_key_ref("vault://secret/forbidden/c#kek").unwrap_err().code, OrchErrorCode::Forbidden);
    assert_eq!(kms.validate_key_ref("file:///etc/passwd").unwrap_err().code, OrchErrorCode::Forbidden);

    // 6. Stale-grace fallback during simulated Vault outage!
    std::thread::sleep(Duration::from_millis(10)); // past 1ms cache_ttl, inside 60s stale_grace
    vault.state.lock().unwrap().outage.store(true, Ordering::SeqCst);
    assert_eq!(
        &kms.resolve_raw_key(Some("vault://secret/kms/tenants/b#kek?encoding=base64")).unwrap().unwrap()[..],
        &kek_tenant_b[..],
        "VaultKeyProvider must serve cached KEK during transient Vault outage within stale_grace"
    );
}

// -------------------- Test 2: PgDsnProvider Password Injection & Redacted Parse Errors --------------------

#[test]
fn test_vault_pg_dsn_provider_and_error_redaction() {
    let tmp = TempDir::new().unwrap();
    let jwt_path = tmp.path().join("sa.jwt");
    fs::write(&jwt_path, "orch-sa-jwt-1").unwrap();

    let vault = spawn_orch_mock_vault();
    vault.state.lock().unwrap().kv2.insert(
        "secret/data/pg/creds".into(),
        json!({ "password": "pg#super/secret@password!" }),
    );
    let resolver = make_k8s_resolver(&vault.addr, &jwt_path, None, Duration::from_secs(30), vec![]);

    let provider = PgDsnProvider::from_resolver(
        Some("postgres://rsandbox@127.0.0.1:5432/rsandbox".into()),
        Some("vault://secret/pg/creds#password".into()),
        Arc::clone(&resolver),
    );
    let pg_cfg = provider.build_pg_config().unwrap();
    assert_eq!(pg_cfg.get_password(), Some(b"pg#super/secret@password!".as_slice()));

    // Invalid DSN must NOT leak embedded password in error message!
    let bad = PgDsnProvider::from_resolver(
        Some("postgres://user:SUPER_SECRET_LEAK@invalid host:badport/db".into()),
        None,
        resolver,
    );
    let err = bad.build_pg_config().unwrap_err();
    assert!(!err.message.contains("SUPER_SECRET_LEAK"), "PG DSN parse error must not leak password: {}", err.message);
}

// -------------------- Test 3: Full Controller + Worker Vault E2E --------------------

#[tokio::test]
async fn test_controller_worker_vault_live_auth_keychain_oci_and_redaction() {
    let tmp = TempDir::new().unwrap();
    let jwt_path = tmp.path().join("sa.jwt");
    fs::write(&jwt_path, "orch-sa-jwt-1").unwrap();

    let vault = spawn_orch_mock_vault();
    let kek_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 32]);
    {
        let mut st = vault.state.lock().unwrap();
        st.kv2.insert("secret/data/kms/tenants/a".into(), json!({ "kek": kek_b64 }));
        st.kv2.insert("secret/data/sandboxes/app".into(), json!({ "gh_tok": "orch-secret-v1" }));
        st.kv2.insert("secret/data/oci/creds".into(), json!({ "pass": "oci-pass-1" }));
        st.kv2.insert("secret/data/ctrl/bundle".into(), json!({ "api_token": "tok-v1", "mcp_token": "mcp-v1" }));
    }

    // Minimal local image directory imported properly via rsandbox::image::import_image
    let worker_home = tmp.path().join("worker-home");
    let rootfs_src = tmp.path().join("rootfs-src");
    fs::create_dir_all(rootfs_src.join("bin")).unwrap();
    fs::write(rootfs_src.join("bin/sh"), "#!/bin/sh\n").unwrap();
    let app_ctx = rsandbox::config::AppContext {
        home_dir: worker_home.clone(),
        sync_mode: rsandbox::config::SyncMode::Manual,
        object_store_cfg: None,
        master_kek: None,
    };
    rsandbox::image::import::import_image(&app_ctx, "default", &rootfs_src, true, None).unwrap();

    let resolver = make_k8s_resolver(
        &vault.addr,
        &jwt_path,
        Some("secret/ctrl/bundle"),
        Duration::from_secs(30),
        vec!["secret/sandboxes/".into()],
    );
    let vault_kms = VaultKeyProvider::new(
        Arc::clone(&resolver),
        VaultKmsConfig {
            default_key_ref: None,
            kms_prefix: None,
            kms_field: "key".into(),
            kms_allowed_prefixes: vec!["secret/kms/tenants/".into()],
            stale_grace: Duration::from_secs(60),
        },
    )
    .unwrap();
    let kms: Arc<dyn KeyProvider> = Arc::new(CompositeKeyProvider::new(
        LocalKeyProvider::from_sources(None, None).unwrap(),
        Some(vault_kms),
    ));

    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "wk-vault-1".into(),
            rsandbox_bin: Path::new("/bin/echo").to_path_buf(),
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

    let wk_url = spawn_router(build_worker_router(
        Arc::clone(&worker),
        "cluster-tok-1".into(),
        TicketSigner::new("cluster-tok-1"),
    ))
    .await;

    let live_auth = Arc::new(LiveAuthTokens::new(Some("tok-v1".into()), Some("mcp-v1".into())));
    let ctrl_cfg = ControllerConfig {
        state_dir: tmp.path().join("ctrl-state"),
        store_url: None,
        s3_endpoint: None,
        s3_region: "us-east-1".into(),
        s3_access_key: None,
        s3_secret_key: None,
        s3_path_style: true,
        api_token: Some("tok-v1".into()),
        mcp_token: Some("mcp-v1".into()),
        cluster_token: "cluster-tok-1".into(),
        node_timeout_secs: 30,
        standalone_direct_url: Some(wk_url.clone()),
        max_running_sandboxes: None,
        default_idle_ttl_secs: None,
        database_url: None,
        db_max_connections: 4,
        controller_id: Some("ctrl-vault-e2e".into()),
        controller_lease_ttl_secs: 6,
    };
    let ctrl = ControllerEngine::new_with_options(
        ctrl_cfg,
        kms,
        Some(Arc::clone(&worker)),
        ControllerVaultOptions {
            secret_resolver: Some(Arc::clone(&resolver)),
            oci_allowed_prefixes: vec!["secret/oci/".into()],
            live_auth: Some(Arc::clone(&live_auth)),
            ..Default::default()
        },
    )
    .unwrap();

    let ctrl_url = spawn_router(build_controller_router_with_options(
        Arc::clone(&ctrl),
        ControllerRouterOptions {
            expose_mcp: true,
            ui_enabled: false,
            ui_dir: None,
        },
    ))
    .await;

    // 1. LiveAuthTokens hot rotation (no restart!)
    let (s1, _) = http_call("GET", format!("{ctrl_url}/v1/metrics"), None, vec![("Authorization".into(), "Bearer tok-v1".into())]).await;
    assert_eq!(s1, 200);
    let (s2, _) = http_call("GET", format!("{ctrl_url}/v1/metrics"), None, vec![("Authorization".into(), "Bearer tok-v2".into())]).await;
    assert_eq!(s2, 401);

    vault.state.lock().unwrap().kv2.insert("secret/data/ctrl/bundle".into(), json!({ "api_token": "tok-v2", "mcp_token": "mcp-v2" }));
    resolver.invalidate_cache();
    let new_api = resolver.resolve_bundle_str("api_token").unwrap().map(|z| z.to_string());
    let new_mcp = resolver.resolve_bundle_str("mcp_token").unwrap().map(|z| z.to_string());
    live_auth.update(new_api, new_mcp);

    let (s3, _) = http_call("GET", format!("{ctrl_url}/v1/metrics"), None, vec![("Authorization".into(), "Bearer tok-v1".into())]).await;
    assert_eq!(s3, 401, "old token must be rejected immediately after hot rotation");
    let (s4, _) = http_call("GET", format!("{ctrl_url}/v1/metrics"), None, vec![("Authorization".into(), "Bearer tok-v2".into())]).await;
    assert_eq!(s4, 200, "rotated token must be accepted immediately without restart");

    let auth_hdr = vec![("Authorization".into(), "Bearer tok-v2".into())];

    // 2. Profile KMS key_ref allowlist validation at upsert_profile
    let make_prof = |name: &str, key_ref: Option<&str>| SandboxProfile {
        name: name.into(),
        image: "default".into(),
        writable_rootfs: false,
        storage_driver: StorageDriverKind::Vfs,
        allow_cmds: None,
        network_policy: NetworkPolicy::Isolated,
        bind_cli_net: vec![],
        max_net_mb: 16,
        allow_private_net: false,
        limits: ResourceLimits::default(),
        encrypted: true,
        key_ref: key_ref.map(str::to_string),
        sync_strategy: SyncStrategy::WriteBack,
        checkpoint_interval_secs: 30,
        idle_ttl_secs: 300,
        min_warm_pool: 0,
        env: BTreeMap::new(),
        default_mounts: vec![],
        node_selector: BTreeMap::new(),
        updated_at: chrono::Utc::now(),
    };

    assert_eq!(
        ctrl.upsert_profile(make_prof("bad-kms", Some("vault://secret/forbidden/x#kek"))).await.unwrap_err().code,
        OrchErrorCode::Forbidden
    );
    assert_eq!(
        ctrl.upsert_profile(make_prof("bad-file-kms", Some("file:///etc/passwd"))).await.unwrap_err().code,
        OrchErrorCode::Forbidden
    );
    ctrl.upsert_profile(make_prof("vault-enc", Some("vault://secret/kms/tenants/a#kek?encoding=base64")))
        .await
        .unwrap();

    // 3. Create & wake encrypted sandbox backed by Vault KEK!
    let sbx = ctrl
        .create_sandbox(
            CreateSandboxRequest {
                profile: "vault-enc".into(),
                sandbox_type: None,
                name: Some("sbx-vault-e2e".into()),
                mounts: vec![],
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
    assert!(sbx.encrypted);
    assert!(!sbx.has_vault_keychain);

    // 4. Keychain Vault CRUD via Controller HTTP API
    // Denied prefix & file://
    let (st_deny, _) = http_call(
        "PUT",
        format!("{ctrl_url}/v1/sandboxes/{}/keychain/bad/key", sbx.id),
        Some(json!({ "vault_ref": "vault://secret/forbidden/x#k" })),
        auth_hdr.clone(),
    )
    .await;
    assert_eq!(st_deny, 403);
    let (st_file, _) = http_call(
        "PUT",
        format!("{ctrl_url}/v1/sandboxes/{}/keychain/bad/file", sbx.id),
        Some(json!({ "vault_ref": "file:///etc/passwd" })),
        auth_hdr.clone(),
    )
    .await;
    assert_eq!(st_file, 403);

    // Direct Worker MUST reject vault_ref with 403 Forbidden!
    let ticket = ctrl
        .issue_lease_ticket(&sbx.id, LeaseTicketRequest { ttl_secs: 60 })
        .await
        .unwrap();
    let (st_wk_deny, _) = http_call(
        "PUT",
        format!("{wk_url}/worker/v1/sandboxes/{}/keychain/direct/key", sbx.id),
        Some(json!({ "vault_ref": "vault://secret/sandboxes/app#gh_tok" })),
        vec![("X-Lease-Ticket".into(), ticket.ticket)],
    )
    .await;
    assert_eq!(st_wk_deny, 403, "direct worker endpoint must reject vault_ref");

    // Allowed Vault ref succeeds and flips has_vault_keychain=true!
    let (st_ok, body_ok) = http_call(
        "PUT",
        format!("{ctrl_url}/v1/sandboxes/{}/keychain/gh/tok", sbx.id),
        Some(json!({ "vault_ref": "vault://secret/sandboxes/app#gh_tok" })),
        auth_hdr.clone(),
    )
    .await;
    assert_eq!(st_ok, 200, "body={body_ok}");
    assert!(ctrl.get_sandbox(&sbx.id).await.unwrap().has_vault_keychain);

    // OR-10: LeaseTicket advertises has_vault_keychain=true, and direct worker exec/keychain_delete
    // reject Vault-referenced sandboxes with 403 ("requires the Controller API").
    let vault_ticket = ctrl
        .issue_lease_ticket(&sbx.id, LeaseTicketRequest { ttl_secs: 60 })
        .await
        .unwrap();
    assert!(vault_ticket.has_vault_keychain, "LeaseTicketResponse must expose has_vault_keychain=true");
    let (st_dir_exec, body_dir_exec) = http_call(
        "POST",
        format!("{wk_url}/worker/v1/sandboxes/{}/exec", sbx.id),
        Some(json!({ "command": ["/bin/echo", "hi"] })),
        vec![("X-Lease-Ticket".into(), vault_ticket.ticket.clone())],
    )
    .await;
    assert_eq!(st_dir_exec, 403, "direct worker exec on Vault sandbox must fail 403: {body_dir_exec}");
    assert!(body_dir_exec.contains("requires the Controller API"), "unexpected direct exec err: {body_dir_exec}");
    let (st_dir_del, body_dir_del) = http_call(
        "DELETE",
        format!("{wk_url}/worker/v1/sandboxes/{}/keychain/gh/tok", sbx.id),
        None,
        vec![("X-Lease-Ticket".into(), vault_ticket.ticket)],
    )
    .await;
    assert_eq!(st_dir_del, 403, "direct worker keychain delete on Vault sandbox must fail 403: {body_dir_del}");
    assert!(body_dir_del.contains("requires the Controller API"), "unexpected direct delete err: {body_dir_del}");

    // Also add a normal literal secret to test mixed get_many
    let (st_lit, _) = http_call(
        "PUT",
        format!("{ctrl_url}/v1/sandboxes/{}/keychain/local/key", sbx.id),
        Some(json!({ "value": "local-literal-123" })),
        auth_hdr.clone(),
    )
    .await;
    assert_eq!(st_lit, 200);

    // List reports source=vault vs source=literal
    let (st_ls, body_ls) = http_call("GET", format!("{ctrl_url}/v1/sandboxes/{}/keychain", sbx.id), None, auth_hdr.clone()).await;
    assert_eq!(st_ls, 200);
    let ls_json: Value = serde_json::from_str(&body_ls).unwrap();
    let keys = ls_json["keys"].as_array().unwrap();
    assert_eq!(keys.iter().find(|k| k["key"] == "gh/tok").unwrap()["source"], "vault");
    assert_eq!(keys.iter().find(|k| k["key"] == "local/key").unwrap()["source"], "literal");

    // raw_ref=true returns URI without resolving value
    let (st_raw, body_raw) = http_call(
        "GET",
        format!("{ctrl_url}/v1/sandboxes/{}/keychain/gh/tok?raw_ref=true", sbx.id),
        None,
        auth_hdr.clone(),
    )
    .await;
    assert_eq!(st_raw, 200);
    let raw_json: Value = serde_json::from_str(&body_raw).unwrap();
    assert_eq!(raw_json["value"], "");
    assert_eq!(raw_json["vault_ref"], "vault://secret/sandboxes/app#gh_tok");

    // Normal GET resolves live value from Vault, and reflects Vault rotation!
    let (st_g1, body_g1) = http_call("GET", format!("{ctrl_url}/v1/sandboxes/{}/keychain/gh/tok", sbx.id), None, auth_hdr.clone()).await;
    assert_eq!(st_g1, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_g1).unwrap()["value"], "orch-secret-v1");

    vault.state.lock().unwrap().kv2.insert("secret/data/sandboxes/app".into(), json!({ "gh_tok": "orch-secret-v2" }));
    resolver.invalidate_cache();
    let (st_g2, body_g2) = http_call("GET", format!("{ctrl_url}/v1/sandboxes/{}/keychain/gh/tok", sbx.id), None, auth_hdr.clone()).await;
    assert_eq!(st_g2, 200);
    assert_eq!(serde_json::from_str::<Value>(&body_g2).unwrap()["value"], "orch-secret-v2");

    // Mixed keychain_get_many resolves both local & Vault secrets and feeds SecretRedactor
    let many = ctrl
        .keychain_get_many(&sbx.id, vec!["gh/tok".into(), "local/key".into()], None, true)
        .await
        .unwrap();
    assert_eq!(many.get("gh/tok").map(String::as_str), Some("orch-secret-v2"));
    assert_eq!(many.get("local/key").map(String::as_str), Some("local-literal-123"));
    let pairs: Vec<(String, String)> = many.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let redactor = SecretRedactor::compile(&pairs);
    let mut redacted = "echoed orch-secret-v2 and local-literal-123".to_string();
    redactor.redact_text(&mut redacted);
    assert!(!redacted.contains("orch-secret-v2"));
    assert!(redacted.contains("[REDACTED:keychain:gh/tok]"));

    // 5. OCI pull credentials: reject file:// and unauthorized vault:// prefix!
    let (st_oci_file, _) = http_call(
        "POST",
        format!("{ctrl_url}/v1/images/pull"),
        Some(serde_json::to_value(PullImageRequest {
            reference: "registry.local/app:v1".into(),
            name: Some("oci-bad-1".into()),
            platform: None,
            username: Some("u".into()),
            password: Some("file:///etc/passwd".into()),
            registry_token: None,
            insecure_http: true,
            max_unpacked_mb: None,
            use_blob_cache: false,
            force: false,
        }).unwrap()),
        auth_hdr.clone(),
    )
    .await;
    assert_eq!(st_oci_file, 403, "file:// in PullImageRequest must be rejected with 403");

    let (st_oci_deny, _) = http_call(
        "POST",
        format!("{ctrl_url}/v1/images/pull"),
        Some(serde_json::to_value(PullImageRequest {
            reference: "registry.local/app:v1".into(),
            name: Some("oci-bad-2".into()),
            platform: None,
            username: Some("u".into()),
            password: Some("vault://secret/forbidden/oci#pass".into()),
            registry_token: None,
            insecure_http: true,
            max_unpacked_mb: None,
            use_blob_cache: false,
            force: false,
        }).unwrap()),
        auth_hdr,
    )
    .await;
    assert_eq!(st_oci_deny, 403, "unauthorized Vault prefix in PullImageRequest must be rejected with 403");
}
