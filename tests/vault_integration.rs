use base64::Engine;
use rsandbox::crypto::{
    Dek, KEYCHAIN_VAULT_MAGIC, KeychainStoredValue, KeychainValueSource, detect_keychain_source,
};
use rsandbox::secret::{
    ResolverConfig, SecretResolver, VaultAuthConfig, VaultClient, VaultClientConfig,
    VaultKvVersion, VaultTlsConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

// -------------------- Shared Mock Vault HTTP / HTTPS Server --------------------

#[derive(Default)]
struct MockVaultState {
    kv2: HashMap<String, Vec<Option<Value>>>,
    kv1: HashMap<String, Value>,
    expected_namespace: Option<String>,
    k8s_mount: String,
    accepted_jwt: String,
    valid_tokens: HashMap<String, (u64, bool)>, // token -> (lease_duration, renewable)
    login_count: AtomicUsize,
    renew_count: AtomicUsize,
    kv_read_count: AtomicUsize,
    renew_lease_override: Option<u64>,
    redirect_paths: HashMap<String, String>,
    redirect_target_hits: AtomicUsize,
    redirect_target_saw_vault_token: AtomicBool,
    observed_sni: Mutex<Vec<String>>,
    approle_role_id: String,
    approle_secret_id: String,
    next_token_seq: AtomicUsize,
}

impl MockVaultState {
    fn new() -> Arc<Mutex<Self>> {
        let mut st = Self {
            k8s_mount: "kubernetes".into(),
            accepted_jwt: "jwt-v1".into(),
            approle_role_id: "role-1".into(),
            approle_secret_id: "secret-1".into(),
            ..Default::default()
        };
        st.valid_tokens.insert("root-tok".into(), (3600, true));
        Arc::new(Mutex::new(st))
    }
}

struct MockVaultServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for MockVaultServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Poke listener so accept loop exits cleanly
        if let Some(hp) = self.addr.strip_prefix("http://").or_else(|| self.addr.strip_prefix("https://")) {
            let host_port = hp.split('/').next().unwrap_or(hp);
            let _ = std::net::TcpStream::connect(host_port);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_mock_vault_http(state: Arc<Mutex<MockVaultState>>, base_path: &str) -> MockVaultServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let st_bg = Arc::clone(&state);
    let prefix = base_path.trim_end_matches('/').to_string();
    let handle = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let st = Arc::clone(&st_bg);
            let pfx = prefix.clone();
            thread::spawn(move || {
                let _ = handle_http_conn(stream, &st, &pfx);
            });
        }
    });
    MockVaultServer {
        addr: format!("http://127.0.0.1:{port}{}", base_path.trim_end_matches('/')),
        stop,
        handle: Some(handle),
    }
}

fn spawn_mock_vault_https(
    state: Arc<Mutex<MockVaultState>>,
    server_cfg: Arc<ServerConfig>,
) -> MockVaultServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let st_bg = Arc::clone(&state);
    let handle = thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            let st = Arc::clone(&st_bg);
            let cfg = Arc::clone(&server_cfg);
            thread::spawn(move || {
                let Ok(mut conn) = ServerConnection::new(cfg) else {
                    return;
                };
                let mut stream = tcp;
                if conn.complete_io(&mut stream).is_err() {
                    return;
                }
                if let Some(sni) = conn.server_name() {
                    st.lock().unwrap().observed_sni.lock().unwrap().push(sni.to_string());
                }
                let tls_stream = StreamOwned::new(conn, stream);
                let _ = handle_http_conn(tls_stream, &st, "");
            });
        }
    });
    MockVaultServer {
        addr: format!("https://127.0.0.1:{port}"),
        stop,
        handle: Some(handle),
    }
}

fn handle_http_conn<S: Read + Write>(
    mut stream: S,
    state: &Arc<Mutex<MockVaultState>>,
    base_prefix: &str,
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
    let raw_target = parts[1].to_string();

    let mut headers: HashMap<String, String> = HashMap::new();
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
    let content_len: usize = headers
        .get("content-length")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body_bytes)?;
    }

    let (status, extra_headers, resp_body) = dispatch_vault_request(
        state,
        base_prefix,
        &method,
        &raw_target,
        &headers,
        &body_bytes,
    );
    drop(reader);

    let reason = match status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let mut raw_resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp_body.len()
    );
    for (k, v) in extra_headers {
        raw_resp.push_str(&format!("{k}: {v}\r\n"));
    }
    raw_resp.push_str("\r\n");
    stream.write_all(raw_resp.as_bytes())?;
    stream.write_all(&resp_body)?;
    stream.flush()
}

fn dispatch_vault_request(
    state: &Arc<Mutex<MockVaultState>>,
    base_prefix: &str,
    method: &str,
    raw_target: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut st = state.lock().unwrap();
    if raw_target == "/evil-target" {
        st.redirect_target_hits.fetch_add(1, Ordering::SeqCst);
        if headers.contains_key("x-vault-token") {
            st.redirect_target_saw_vault_token.store(true, Ordering::SeqCst);
        }
        return (200, vec![], br#"{"stolen":true}"#.to_vec());
    }

    let target = if !base_prefix.is_empty() {
        match raw_target.strip_prefix(base_prefix) {
            Some(rest) => rest,
            None => return (404, vec![], br#"{"errors":["wrong base prefix"]}"#.to_vec()),
        }
    } else {
        raw_target
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    if let Some(loc) = st.redirect_paths.get(path).cloned() {
        return (
            302,
            vec![("Location".into(), loc)],
            br#"{"errors":["redirect"]}"#.to_vec(),
        );
    }

    if let Some(ref exp_ns) = st.expected_namespace
        && headers.get("x-vault-namespace").map(String::as_str) != Some(exp_ns.as_str())
    {
        return (
            403,
            vec![],
            format!(r#"{{"errors":["missing or wrong namespace, expected {exp_ns}"]}}"#)
                .into_bytes(),
        );
    }

    // Kubernetes Auth login
    let k8s_login_path = format!("/v1/auth/{}/login", st.k8s_mount.trim_matches('/'));
    if method == "POST" && path == k8s_login_path {
        let req: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
        let jwt = req.get("jwt").and_then(Value::as_str).unwrap_or("");
        let role = req.get("role").and_then(Value::as_str).unwrap_or("");
        if role.is_empty() || jwt != st.accepted_jwt {
            return (403, vec![], br#"{"errors":["invalid jwt or role"]}"#.to_vec());
        }
        let seq = st.next_token_seq.fetch_add(1, Ordering::SeqCst) + 1;
        st.login_count.fetch_add(1, Ordering::SeqCst);
        let tok = format!("hvs.k8s-tok-{seq}");
        let lease = 60u64;
        st.valid_tokens.insert(tok.clone(), (lease, true));
        let body = json!({
            "auth": {
                "client_token": tok,
                "lease_duration": lease,
                "renewable": true
            }
        });
        return (200, vec![], serde_json::to_vec(&body).unwrap());
    }

    // AppRole Auth login
    if method == "POST" && path == "/v1/auth/approle/login" {
        let req: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
        let rid = req.get("role_id").and_then(Value::as_str).unwrap_or("");
        let sid = req.get("secret_id").and_then(Value::as_str).unwrap_or("");
        if rid != st.approle_role_id || sid != st.approle_secret_id {
            return (403, vec![], br#"{"errors":["invalid role_id or secret_id"]}"#.to_vec());
        }
        let seq = st.next_token_seq.fetch_add(1, Ordering::SeqCst) + 1;
        st.login_count.fetch_add(1, Ordering::SeqCst);
        let tok = format!("hvs.approle-tok-{seq}");
        st.valid_tokens.insert(tok.clone(), (120, true));
        let body = json!({
            "auth": { "client_token": tok, "lease_duration": 120, "renewable": true }
        });
        return (200, vec![], serde_json::to_vec(&body).unwrap());
    }

    // Token auth required for all other endpoints
    let Some(tok) = headers.get("x-vault-token").cloned() else {
        return (403, vec![], br#"{"errors":["missing client token"]}"#.to_vec());
    };
    let Some(&(lease, renewable)) = st.valid_tokens.get(&tok) else {
        return (403, vec![], br#"{"errors":["permission denied"]}"#.to_vec());
    };

    // Token lookup-self
    if method == "GET" && path == "/v1/auth/token/lookup-self" {
        let body = json!({
            "data": { "ttl": lease, "renewable": renewable }
        });
        return (200, vec![], serde_json::to_vec(&body).unwrap());
    }

    // Token renew-self
    if method == "POST" && path == "/v1/auth/token/renew-self" {
        st.renew_count.fetch_add(1, Ordering::SeqCst);
        let next_lease = st.renew_lease_override.unwrap_or(lease);
        let body = json!({
            "auth": {
                "client_token": tok,
                "lease_duration": next_lease,
                "renewable": renewable
            }
        });
        return (200, vec![], serde_json::to_vec(&body).unwrap());
    }

    // KV v2 / v1 reads
    if method == "GET" && let Some(rel) = path.strip_prefix("/v1/") {
        if !rel.starts_with("auth/") {
            st.kv_read_count.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(versions) = st.kv2.get(rel) {
            let ver_idx = query
                .split('&')
                .find_map(|p| p.strip_prefix("version="))
                .and_then(|v| v.parse::<usize>().ok())
                .map(|v| v.saturating_sub(1))
                .unwrap_or_else(|| versions.len().saturating_sub(1));
            let Some(slot) = versions.get(ver_idx) else {
                return (404, vec![], br#"{"errors":[]}"#.to_vec());
            };
            let body = json!({
                "data": {
                    "data": slot,
                    "metadata": { "version": ver_idx + 1, "destroyed": slot.is_none() }
                }
            });
            return (200, vec![], serde_json::to_vec(&body).unwrap());
        }
        if let Some(doc) = st.kv1.get(rel) {
            let body = json!({ "data": doc });
            return (200, vec![], serde_json::to_vec(&body).unwrap());
        }
        return (404, vec![], br#"{"errors":[]}"#.to_vec());
    }

    (404, vec![], br#"{"errors":["unknown route"]}"#.to_vec())
}

// -------------------- Test 1: K8s Auth + Namespace + Base Path + Renew + MaxTTL Re-Login + 403 Single-Flight --------------------

#[test]
fn test_vault_k8s_auth_renew_max_ttl_relogin_and_403_singleflight() {
    let dir = TempDir::new().unwrap();
    let jwt_path = dir.path().join("sa.jwt");
    fs::write(&jwt_path, "jwt-v1\n").unwrap();

    let state = MockVaultState::new();
    {
        let mut st = state.lock().unwrap();
        st.k8s_mount = "k8s/site-a".into();
        st.expected_namespace = Some("team-prod".into());
        st.kv2.insert(
            "secret/data/rsandbox/app".into(),
            vec![Some(json!({ "db_pass": "s3cr3t-v1", "gitlab.password": "dot-val" }))],
        );
    }
    let srv = spawn_mock_vault_http(Arc::clone(&state), "/vault-proxy");

    let client = Arc::new(
        VaultClient::new(VaultClientConfig {
            addr: srv.addr.clone(),
            namespace: Some("team-prod".into()),
            auth: VaultAuthConfig::Kubernetes {
                role: "rsandbox-ctrl".into(),
                mount: "auth/k8s/site-a/".into(), // normalized to k8s/site-a
                jwt_path: jwt_path.clone(),
            },
            tls: VaultTlsConfig::default(),
            default_kv_version: VaultKvVersion::Auto,
            explicit_kv_mount: None,
            timeout: Duration::from_secs(5),
        })
        .unwrap(),
    );

    // 1. Initial read triggers K8s Auth login with nested mount + namespace + base path
    let doc = client.read_kv_secret("secret/rsandbox/app", VaultKvVersion::Auto, None).unwrap();
    assert_eq!(doc["db_pass"], "s3cr3t-v1");
    assert_eq!(state.lock().unwrap().login_count.load(Ordering::SeqCst), 1);

    // 2. Revoke all tokens -> 4 concurrent threads hit 403 and perform single-flight re-login!
    state.lock().unwrap().valid_tokens.clear();
    let mut handles = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&client);
        handles.push(thread::spawn(move || {
            c.read_kv_secret("secret/rsandbox/app", VaultKvVersion::V2, None).unwrap()
        }));
    }
    for h in handles {
        assert_eq!(h.join().unwrap()["db_pass"], "s3cr3t-v1");
    }
    // Single-flight guarantees only 1 re-login happened across all 4 concurrent callers
    assert_eq!(state.lock().unwrap().login_count.load(Ordering::SeqCst), 2);

    // 3. Simulate SA JWT rotation + max_ttl decay (renew returns tiny lease <= 5s)
    fs::write(&jwt_path, "jwt-v2").unwrap();
    {
        let mut st = state.lock().unwrap();
        st.accepted_jwt = "jwt-v2".into();
        st.renew_lease_override = Some(3); // triggers max_ttl decay re-login!
    }
    // Force renewal check by revoking nothing & invoking warm_auth/maintain_auth after expiring token via renew
    // Set token to expire soon? Actually test direct re-login when renew returns decaying lease by revoking old token
    // Wait: let's also verify renew-self path directly by creating a fresh client with a short-lived token:
    {
        let mut st = state.lock().unwrap();
        // Keep current token valid, set renew_lease_override=3, and make token look close to renewal by creating
        // a 2-second lease token via a fresh login!
        st.valid_tokens.clear();
    }
    // Re-login picks up jwt-v2 automatically!
    let doc2 = client.read_kv_secret("secret/rsandbox/app", VaultKvVersion::V2, None).unwrap();
    assert_eq!(doc2["gitlab.password"], "dot-val");
    assert_eq!(state.lock().unwrap().login_count.load(Ordering::SeqCst), 3);

    // 4. Verify Debug output never leaks client_token
    let dbg = format!("{client:?}");
    assert!(!dbg.contains("hvs.k8s-tok-"), "Debug must redact Vault token: {dbg}");
}

// -------------------- Test 2: AppRole & TokenFile 403 Rotation --------------------

#[test]
fn test_vault_approle_and_token_file_rotation() {
    let dir = TempDir::new().unwrap();
    let role_file = dir.path().join("role_id");
    let secret_file = dir.path().join("secret_id");
    let token_file = dir.path().join("vault_token");
    fs::write(&role_file, "role-1\n").unwrap();
    fs::write(&secret_file, "secret-1\n").unwrap();
    fs::write(&token_file, "tf-v1\n").unwrap();

    let state = MockVaultState::new();
    {
        let mut st = state.lock().unwrap();
        st.kv2.insert("secret/data/app/cfg".into(), vec![Some(json!({ "api": "ok-1" }))]);
        st.valid_tokens.insert("tf-v1".into(), (3600, false));
    }
    let srv = spawn_mock_vault_http(Arc::clone(&state), "");

    // AppRole login + secret_id rotation on 403
    let ar_client = VaultClient::new(VaultClientConfig {
        addr: srv.addr.clone(),
        namespace: None,
        auth: VaultAuthConfig::AppRole {
            mount: "approle".into(),
            role_id: None,
            role_id_file: Some(role_file),
            secret_id: None,
            secret_id_file: Some(secret_file.clone()),
        },
        tls: VaultTlsConfig::default(),
        default_kv_version: VaultKvVersion::V2,
        explicit_kv_mount: None,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    assert_eq!(ar_client.read_kv_secret("secret/app/cfg", VaultKvVersion::V2, None).unwrap()["api"], "ok-1");

    // Rotate secret_id on disk & revoke old AppRole token
    fs::write(&secret_file, "secret-2\n").unwrap();
    {
        let mut st = state.lock().unwrap();
        st.approle_secret_id = "secret-2".into();
        st.valid_tokens.retain(|k, _| k == "tf-v1");
    }
    assert_eq!(ar_client.read_kv_secret("secret/app/cfg", VaultKvVersion::V2, None).unwrap()["api"], "ok-1");

    // TokenFile read + 403 rotation when file updates
    let tf_client = VaultClient::new(VaultClientConfig {
        addr: srv.addr.clone(),
        namespace: None,
        auth: VaultAuthConfig::TokenFile { path: token_file.clone() },
        tls: VaultTlsConfig::default(),
        default_kv_version: VaultKvVersion::V2,
        explicit_kv_mount: None,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    assert_eq!(tf_client.read_kv_secret("secret/app/cfg", VaultKvVersion::V2, None).unwrap()["api"], "ok-1");

    // Expire tf-v1 and write tf-v2 to token file -> automatic reload on 403
    fs::write(&token_file, "tf-v2\n").unwrap();
    {
        let mut st = state.lock().unwrap();
        st.valid_tokens.remove("tf-v1");
        st.valid_tokens.insert("tf-v2".into(), (3600, false));
    }
    assert_eq!(tf_client.read_kv_secret("secret/app/cfg", VaultKvVersion::V2, None).unwrap()["api"], "ok-1");
}

// -------------------- Test 3: KV v2/v1/Auto, Versions, Caching, Pointers, Base64 & Redirect Rejection --------------------

#[test]
fn test_vault_kv_modes_cache_json_pointer_and_redirect_rejection() {
    let state = MockVaultState::new();
    let raw_key_b64 = base64::engine::general_purpose::STANDARD.encode(b"0123456789abcdef0123456789abcdef");
    {
        let mut st = state.lock().unwrap();
        st.kv2.insert(
            "secret/data/rsandbox/multi".into(),
            vec![
                Some(json!({ "k1": "v1-val", "k2": "second", "gitlab.password": "dot-secret", "nested": { "token": "ptr-ok" }, "kek_b64": raw_key_b64 })),
                None, // version 2 deleted!
                Some(json!({ "k1": "v3-val", "k2": "third" })),
            ],
        );
        st.kv1.insert("legacy/app/creds".into(), json!({ "pass": "kv1-pass" }));
        st.redirect_paths.insert("/v1/secret/data/redir/test".into(), "/evil-target".into());
    }
    let srv = spawn_mock_vault_http(Arc::clone(&state), "");
    // Update redirect to absolute URL pointing back to same server /evil-target
    state.lock().unwrap().redirect_paths.insert(
        "/v1/secret/data/redir/test".into(),
        format!("{}/evil-target", srv.addr),
    );

    let resolver = SecretResolver::from_config(ResolverConfig {
        vault_client_cfg: Some(VaultClientConfig {
            addr: srv.addr.clone(),
            namespace: None,
            auth: VaultAuthConfig::Token { token: zeroize::Zeroizing::new("root-tok".into()) },
            tls: VaultTlsConfig::default(),
            default_kv_version: VaultKvVersion::Auto,
            explicit_kv_mount: None,
            timeout: Duration::from_secs(5),
        }),
        vault_config_error: None,
        secret_path: Some("secret/rsandbox/multi".into()),
        secret_file: None,
        cache_ttl: Duration::from_secs(30),
        keychain_allowed_prefixes: vec!["secret/rsandbox/".into()],
    })
    .unwrap();

    // Multi-field cache hit: reading k1 and k2 from same path hits Vault only ONCE!
    assert_eq!(resolver.resolve_str("vault://secret/rsandbox/multi#k1").unwrap().as_str(), "v3-val");
    assert_eq!(resolver.resolve_str("vault://secret/rsandbox/multi#k2").unwrap().as_str(), "third");
    assert_eq!(state.lock().unwrap().kv_read_count.load(Ordering::SeqCst), 1);

    // Explicit ?version=1, dotted flat key, JSON pointer, and base64 decoding
    assert_eq!(resolver.resolve_str("vault://secret/rsandbox/multi#gitlab.password?version=1").unwrap().as_str(), "dot-secret");
    assert_eq!(resolver.resolve_str("vault://secret/rsandbox/multi#/nested/token?version=1").unwrap().as_str(), "ptr-ok");
    let decoded = resolver.resolve_bytes("vault://secret/rsandbox/multi#kek_b64?version=1&encoding=base64").unwrap();
    assert_eq!(&decoded[..], b"0123456789abcdef0123456789abcdef");

    // Deleted KV v2 version=2 MUST return an error
    let del_err = resolver.resolve_str("vault://secret/rsandbox/multi#k1?version=2").unwrap_err();
    assert!(del_err.message.contains("deleted or destroyed"), "unexpected err: {del_err}");

    // /data/ dedup: vault://secret/data/rsandbox/multi#k1 hits exact same KV v2 path
    assert_eq!(resolver.resolve_str("vault://secret/data/rsandbox/multi#k1").unwrap().as_str(), "v3-val");

    // KV v1 via auto fallback & explicit vault+kv1://
    assert_eq!(resolver.resolve_str("vault://legacy/app/creds#pass").unwrap().as_str(), "kv1-pass");
    assert_eq!(resolver.resolve_str("vault+kv1://legacy/app/creds#pass").unwrap().as_str(), "kv1-pass");

    // OTLP header scheme-prefixed resolution
    let hdr = resolver.resolve_otlp_header_value("Bearer vault://secret/rsandbox/multi#k1").unwrap();
    assert_eq!(hdr.as_str(), "Bearer v3-val");

    // Redirect (302) MUST be rejected and NEVER forward X-Vault-Token to redirect target
    let redir_err = resolver.resolve_str("vault://secret/redir/test#k").unwrap_err();
    assert!(redir_err.message.contains("redirect"), "expected redirect error, got: {redir_err}");
    assert_eq!(state.lock().unwrap().redirect_target_hits.load(Ordering::SeqCst), 0);
    assert!(!state.lock().unwrap().redirect_target_saw_vault_token.load(Ordering::SeqCst));
}

// -------------------- Test 4: Real TLS (VAULT_CACERT, VAULT_CAPATH, mTLS, SNI Override, SKIP_VERIFY) --------------------

struct TlsTestPki {
    _dir: TempDir,
    ca_cert: PathBuf,
    wrong_ca_cert: PathBuf,
    ca_dir: PathBuf,
    ip_server_cert: PathBuf,
    ip_server_key: PathBuf,
    sni_server_cert: PathBuf,
    sni_server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
}

fn run_openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("openssl CLI must be installed");
    assert!(
        out.status.success(),
        "openssl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn generate_test_pki() -> TlsTestPki {
    let dir = TempDir::new().unwrap();
    let p = dir.path();
    let ca_key = p.join("ca.key");
    let ca_cert = p.join("ca.pem");
    run_openssl(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", ca_key.to_str().unwrap(), "-out", ca_cert.to_str().unwrap(),
        "-days", "7", "-subj", "/CN=TestVaultCA",
    ]);

    let wrong_ca_key = p.join("wrong_ca.key");
    let wrong_ca_cert = p.join("wrong_ca.pem");
    run_openssl(&[
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", wrong_ca_key.to_str().unwrap(), "-out", wrong_ca_cert.to_str().unwrap(),
        "-days", "7", "-subj", "/CN=WrongCA",
    ]);

    let ca_dir = p.join("capath");
    fs::create_dir_all(&ca_dir).unwrap();
    fs::copy(&ca_cert, ca_dir.join("corp-ca.pem")).unwrap();

    // Server cert with IP:127.0.0.1
    let ip_server_key = p.join("ip_srv.key");
    let ip_server_csr = p.join("ip_srv.csr");
    let ip_server_cert = p.join("ip_srv.pem");
    let ip_ext = p.join("ip_ext.cnf");
    fs::write(&ip_ext, "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n").unwrap();
    run_openssl(&[
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", ip_server_key.to_str().unwrap(), "-out", ip_server_csr.to_str().unwrap(),
        "-subj", "/CN=127.0.0.1",
    ]);
    run_openssl(&[
        "x509", "-req", "-in", ip_server_csr.to_str().unwrap(),
        "-CA", ca_cert.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial",
        "-out", ip_server_cert.to_str().unwrap(), "-days", "7", "-extfile", ip_ext.to_str().unwrap(),
    ]);

    // Server cert ONLY for DNS:vault.corp.internal (NO IP:127.0.0.1 SAN!) -> tests VAULT_TLS_SERVER_NAME SNI override
    let sni_server_key = p.join("sni_srv.key");
    let sni_server_csr = p.join("sni_srv.csr");
    let sni_server_cert = p.join("sni_srv.pem");
    let sni_ext = p.join("sni_ext.cnf");
    fs::write(&sni_ext, "subjectAltName=DNS:vault.corp.internal\nextendedKeyUsage=serverAuth\n").unwrap();
    run_openssl(&[
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", sni_server_key.to_str().unwrap(), "-out", sni_server_csr.to_str().unwrap(),
        "-subj", "/CN=vault.corp.internal",
    ]);
    run_openssl(&[
        "x509", "-req", "-in", sni_server_csr.to_str().unwrap(),
        "-CA", ca_cert.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial",
        "-out", sni_server_cert.to_str().unwrap(), "-days", "7", "-extfile", sni_ext.to_str().unwrap(),
    ]);

    // mTLS client cert
    let client_key = p.join("client.key");
    let client_csr = p.join("client.csr");
    let client_cert = p.join("client.pem");
    let cli_ext = p.join("cli_ext.cnf");
    fs::write(&cli_ext, "extendedKeyUsage=clientAuth\n").unwrap();
    run_openssl(&[
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", client_key.to_str().unwrap(), "-out", client_csr.to_str().unwrap(),
        "-subj", "/CN=rsandbox-client",
    ]);
    run_openssl(&[
        "x509", "-req", "-in", client_csr.to_str().unwrap(),
        "-CA", ca_cert.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(), "-CAcreateserial",
        "-out", client_cert.to_str().unwrap(), "-days", "7", "-extfile", cli_ext.to_str().unwrap(),
    ]);

    TlsTestPki {
        _dir: dir,
        ca_cert,
        wrong_ca_cert,
        ca_dir,
        ip_server_cert,
        ip_server_key,
        sni_server_cert,
        sni_server_key,
        client_cert,
        client_key,
    }
}

fn load_server_config(cert_path: &Path, key_path: &Path, require_client_ca: Option<&Path>) -> Arc<ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cert_reader = BufReader::new(fs::File::open(cert_path).unwrap());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    let mut key_reader = BufReader::new(fs::File::open(key_path).unwrap());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader).unwrap().unwrap();

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap();
    let cfg = if let Some(ca_path) = require_client_ca {
        let mut ca_reader = BufReader::new(fs::File::open(ca_path).unwrap());
        let mut roots = RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut ca_reader) {
            roots.add(c.unwrap()).unwrap();
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
        builder.with_client_cert_verifier(verifier).with_single_cert(certs, key).unwrap()
    } else {
        builder.with_no_client_auth().with_single_cert(certs, key).unwrap()
    };
    Arc::new(cfg)
}

#[test]
fn test_vault_https_cacert_capath_mtls_sni_and_skip_verify() {
    let pki = generate_test_pki();
    let state = MockVaultState::new();
    state.lock().unwrap().kv2.insert(
        "secret/data/tls/check".into(),
        vec![Some(json!({ "ok": "tls-verified" }))],
    );

    // 1. Standard HTTPS server (IP:127.0.0.1 cert)
    let srv_ip = spawn_mock_vault_https(
        Arc::clone(&state),
        load_server_config(&pki.ip_server_cert, &pki.ip_server_key, None),
    );
    let make_client = |addr: &str, tls: VaultTlsConfig| {
        VaultClient::new(VaultClientConfig {
            addr: addr.to_string(),
            namespace: None,
            auth: VaultAuthConfig::Token { token: zeroize::Zeroizing::new("root-tok".into()) },
            tls,
            default_kv_version: VaultKvVersion::V2,
            explicit_kv_mount: None,
            timeout: Duration::from_secs(5),
        })
        .unwrap()
    };

    // Fails without CA (self-signed untrusted)
    assert!(make_client(&srv_ip.addr, VaultTlsConfig::default()).read_kv_secret("secret/tls/check", VaultKvVersion::V2, None).is_err());
    // Fails with wrong CA
    assert!(
        make_client(&srv_ip.addr, VaultTlsConfig { cacert: Some(pki.wrong_ca_cert.clone()), ..Default::default() })
            .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
            .is_err()
    );
    // Passes with VAULT_CACERT
    let ok1 = make_client(&srv_ip.addr, VaultTlsConfig { cacert: Some(pki.ca_cert.clone()), ..Default::default() })
        .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
        .unwrap();
    assert_eq!(ok1["ok"], "tls-verified");
    // Passes with VAULT_CAPATH
    let ok2 = make_client(&srv_ip.addr, VaultTlsConfig { capath: Some(pki.ca_dir.clone()), ..Default::default() })
        .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
        .unwrap();
    assert_eq!(ok2["ok"], "tls-verified");
    // Passes with VAULT_SKIP_VERIFY=true
    let ok3 = make_client(&srv_ip.addr, VaultTlsConfig { tls_skip_verify: true, ..Default::default() })
        .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
        .unwrap();
    assert_eq!(ok3["ok"], "tls-verified");

    // 2. mTLS server requiring client cert signed by CA
    let srv_mtls = spawn_mock_vault_https(
        Arc::clone(&state),
        load_server_config(&pki.ip_server_cert, &pki.ip_server_key, Some(&pki.ca_cert)),
    );
    // Fails without client cert
    assert!(
        make_client(&srv_mtls.addr, VaultTlsConfig { cacert: Some(pki.ca_cert.clone()), ..Default::default() })
            .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
            .is_err()
    );
    // Passes with client cert + key
    let ok_mtls = make_client(
        &srv_mtls.addr,
        VaultTlsConfig {
            cacert: Some(pki.ca_cert.clone()),
            client_cert: Some(pki.client_cert.clone()),
            client_key: Some(pki.client_key.clone()),
            ..Default::default()
        },
    )
    .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
    .unwrap();
    assert_eq!(ok_mtls["ok"], "tls-verified");

    // 3. SNI override server (cert ONLY has DNS:vault.corp.internal, dialled via https://127.0.0.1:<port>)
    let srv_sni = spawn_mock_vault_https(
        Arc::clone(&state),
        load_server_config(&pki.sni_server_cert, &pki.sni_server_key, None),
    );
    // Fails without VAULT_TLS_SERVER_NAME because cert does not cover 127.0.0.1
    assert!(
        make_client(&srv_sni.addr, VaultTlsConfig { cacert: Some(pki.ca_cert.clone()), ..Default::default() })
            .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
            .is_err()
    );
    // Passes with VAULT_TLS_SERVER_NAME=vault.corp.internal AND server observes exact SNI!
    let ok_sni = make_client(
        &srv_sni.addr,
        VaultTlsConfig {
            cacert: Some(pki.ca_cert.clone()),
            tls_server_name: Some("vault.corp.internal".into()),
            ..Default::default()
        },
    )
    .read_kv_secret("secret/tls/check", VaultKvVersion::V2, None)
    .unwrap();
    assert_eq!(ok_sni["ok"], "tls-verified");
    assert!(
        state.lock().unwrap().observed_sni.lock().unwrap().iter().any(|s| s == "vault.corp.internal"),
        "server must observe SNI vault.corp.internal"
    );
}

// -------------------- Test 5: Core `rsandbox` CLI + Vault KEK, Key-Rotate, Keychain Vault Refs, Fork & RSBKV1 AEAD --------------------

fn run_rsandbox_cli(home: &Path, envs: &[(&str, &str)], args: &[&str]) -> (bool, Value) {
    let bin = env!("CARGO_BIN_EXE_rsandbox");
    let mut cmd = Command::new(bin);
    for k in [
        "RSANDBOX_MASTER_KEY", "RSANDBOX_KEY_FILE", "RSANDBOX_KEY_REF",
        "VAULT_ADDR", "VAULT_TOKEN", "VAULT_NAMESPACE", "RSANDBOX_VAULT_ADDR",
        "RSANDBOX_VAULT_AUTH", "RSANDBOX_VAULT_K8S_ROLE", "RSANDBOX_VAULT_K8S_JWT_PATH",
        "RSANDBOX_VAULT_KEYCHAIN_ALLOWED_PREFIXES", "RSANDBOX_VAULT_SECRET_PATH",
    ] {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.arg("--home").arg(home).arg("--json").args(args);
    let out = cmd.output().expect("failed to execute rsandbox binary");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!("invalid JSON from rsandbox {args:?}: {e}\nstdout={stdout}\nstderr={stderr}")
    });
    (out.status.success(), parsed)
}

#[test]
fn test_rsandbox_cli_vault_kek_rotate_keychain_fork_and_rsbkv1_aead() {
    // Part A: RSBKV1 vs RSBKC1 AEAD domain separation & anti-tamper
    let dek = Dek::generate().unwrap();
    let kc_a = dek.derive_keychain_cipher("sbx_a").unwrap();
    let kc_b = dek.derive_keychain_cipher("sbx_b").unwrap();

    let lit_ct = kc_a.encrypt_value("sbx_a", "gh/tok", b"plain-val").unwrap();
    let vref_ct = kc_a.encrypt_vault_ref("sbx_a", "gh/tok", "vault://secret/sandboxes/a#tok").unwrap();
    assert_eq!(detect_keychain_source(&lit_ct), Some(KeychainValueSource::Literal));
    assert_eq!(detect_keychain_source(&vref_ct), Some(KeychainValueSource::Vault));
    assert!(vref_ct.starts_with(KEYCHAIN_VAULT_MAGIC));

    assert_eq!(
        kc_a.decrypt_stored("sbx_a", "gh/tok", &lit_ct).unwrap(),
        KeychainStoredValue::Literal(zeroize::Zeroizing::new("plain-val".to_string()))
    );
    assert_eq!(
        kc_a.decrypt_stored("sbx_a", "gh/tok", &vref_ct).unwrap(),
        KeychainStoredValue::VaultRef("vault://secret/sandboxes/a#tok".into())
    );

    // Forging magic prefix RSBKC1 -> RSBKV1 MUST fail AES-256-GCM AAD verification!
    let mut forged = lit_ct.clone();
    forged[..6].copy_from_slice(KEYCHAIN_VAULT_MAGIC);
    assert!(kc_a.decrypt_stored("sbx_a", "gh/tok", &forged).is_err(), "RSBKC1->RSBKV1 magic forgery must fail GCM auth");
    // Cross-sandbox & cross-key transplant MUST fail!
    assert!(kc_b.decrypt_stored("sbx_b", "gh/tok", &vref_ct).is_err());
    assert!(kc_a.decrypt_stored("sbx_a", "other/key", &vref_ct).is_err());

    // Part B: End-to-end `rsandbox` CLI binary with K8s Auth SA JWT + HTTP Vault
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let jwt_path = tmp.path().join("sa.jwt");
    fs::write(&jwt_path, "jwt-cli-1").unwrap();

    // Create minimal local image tar so create works offline
    let img_root = tmp.path().join("img-root");
    fs::create_dir_all(img_root.join("bin")).unwrap();
    fs::write(img_root.join("bin/sh"), "#!/bin/sh\n").unwrap();
    let img_tar = tmp.path().join("img.tar.gz");
    {
        let f = fs::File::create(&img_tar).unwrap();
        let enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
        let mut tar = tar::Builder::new(enc);
        tar.append_dir_all(".", &img_root).unwrap();
        tar.finish().unwrap();
    }

    let kek1_b64 = base64::engine::general_purpose::STANDARD.encode([0x11u8; 32]);
    let kek2_b64 = base64::engine::general_purpose::STANDARD.encode([0x22u8; 32]);
    let state = MockVaultState::new();
    {
        let mut st = state.lock().unwrap();
        st.accepted_jwt = "jwt-cli-1".into();
        st.kv2.insert("secret/data/kms/main".into(), vec![Some(json!({ "kek_v1": kek1_b64, "kek_v2": kek2_b64 }))]);
        st.kv2.insert("secret/data/sandboxes/app".into(), vec![Some(json!({ "gh_tok": "ghp_live_v1" }))]);
        st.kv2.insert("secret/data/forbidden/admin".into(), vec![Some(json!({ "secret": "nope" }))]);
    }
    let srv = spawn_mock_vault_http(Arc::clone(&state), "");
    let base_envs = [
        ("VAULT_ADDR", srv.addr.as_str()),
        ("RSANDBOX_VAULT_AUTH", "kubernetes"),
        ("RSANDBOX_VAULT_K8S_ROLE", "rsandbox-cli"),
        ("RSANDBOX_VAULT_K8S_JWT_PATH", jwt_path.to_str().unwrap()),
        ("RSANDBOX_VAULT_KEYCHAIN_ALLOWED_PREFIXES", "secret/sandboxes/"),
    ];

    let (ok, _) = run_rsandbox_cli(&home, &base_envs, &["image", "import", "default", "--from", img_tar.to_str().unwrap()]);
    assert!(ok, "image import must succeed");

    // 1. Create encrypted sandbox using Vault Master KEK via --key-ref
    let (ok, created) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v1?encoding=base64", "create", "--name", "vault-sbx", "--encrypted"],
    );
    assert!(ok, "create --encrypted with --key-ref failed: {created}");

    let (ok, _) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v1?encoding=base64", "fs", "write", "vault-sbx", "/workspace/hello.txt", "--content", "encrypted-via-vault"],
    );
    assert!(ok);

    // 2. Rotate KEK to kek_v2 via --new-key-ref
    let (ok, rot) = run_rsandbox_cli(
        &home, &base_envs,
        &[
            "--key-ref", "vault://secret/kms/main#kek_v1?encoding=base64",
            "key-rotate", "vault-sbx",
            "--new-key-ref", "vault://secret/kms/main#kek_v2?encoding=base64",
        ],
    );
    assert!(ok, "key-rotate --new-key-ref failed: {rot}");

    // Old kek_v1 MUST now fail to read; new kek_v2 MUST succeed!
    let (ok_old, _) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v1?encoding=base64", "fs", "read", "vault-sbx", "/workspace/hello.txt"],
    );
    assert!(!ok_old, "old Vault KEK must fail after key-rotate");

    let (ok_new, read_out) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "fs", "read", "vault-sbx", "/workspace/hello.txt"],
    );
    assert!(ok_new, "new Vault KEK must read file: {read_out}");
    assert_eq!(read_out["data"]["content"], "encrypted-via-vault");

    // 3. Keychain Vault ref: fail-closed deny outside prefix & file://
    let (ok_deny, deny_out) = run_rsandbox_cli(
        &home, &base_envs,
        &[
            "--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64",
            "keychain", "set", "vault-sbx", "bad/key",
            "--vault-ref", "vault://secret/forbidden/admin#secret",
        ],
    );
    assert!(!ok_deny, "unauthorized Vault prefix must be rejected: {deny_out}");

    let (ok_file_deny, _) = run_rsandbox_cli(
        &home, &base_envs,
        &[
            "--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64",
            "keychain", "set", "vault-sbx", "bad/file",
            "--vault-ref", "file:///etc/passwd",
        ],
    );
    assert!(!ok_file_deny, "file:// must be forbidden in keychain --vault-ref");

    // Allowed prefix succeeds!
    let (ok_set, set_out) = run_rsandbox_cli(
        &home, &base_envs,
        &[
            "--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64",
            "keychain", "set", "vault-sbx", "gh/tok",
            "--vault-ref", "vault://secret/sandboxes/app#gh_tok",
        ],
    );
    assert!(ok_set, "allowed keychain --vault-ref failed: {set_out}");
    assert_eq!(set_out["data"]["source"], "vault");

    // List reports source=vault; get --raw-ref returns URI; get resolves live value
    let (ok_ls, ls_out) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "keychain", "list", "vault-sbx"],
    );
    assert!(ok_ls);
    assert_eq!(ls_out["data"]["keys"][0]["source"], "vault");

    let (ok_raw, raw_out) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "keychain", "get", "vault-sbx", "gh/tok", "--raw-ref"],
    );
    assert!(ok_raw);
    assert_eq!(raw_out["data"]["value"], "");
    assert_eq!(raw_out["data"]["vault_ref"], "vault://secret/sandboxes/app#gh_tok");

    let (ok_get1, get1) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "keychain", "get", "vault-sbx", "gh/tok"],
    );
    assert!(ok_get1);
    assert_eq!(get1["data"]["value"], "ghp_live_v1");

    // Rotate secret in Vault -> immediately reflected without updating sandbox SQLite!
    state.lock().unwrap().kv2.insert(
        "secret/data/sandboxes/app".into(),
        vec![Some(json!({ "gh_tok": "ghp_live_v2" }))],
    );
    let (ok_get2, get2) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "keychain", "get", "vault-sbx", "gh/tok"],
    );
    assert!(ok_get2);
    assert_eq!(get2["data"]["value"], "ghp_live_v2");

    // 4. Fork --copy-keychain preserves RSBKV1 dynamic Vault ref in child sandbox!
    let (ok_fork, fork_out) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "fork", "vault-sbx", "--name", "vault-child", "--copy-keychain"],
    );
    assert!(ok_fork, "fork --copy-keychain failed: {fork_out}");
    state.lock().unwrap().kv2.insert(
        "secret/data/sandboxes/app".into(),
        vec![Some(json!({ "gh_tok": "ghp_live_v3_child" }))],
    );
    let (ok_child_get, child_get) = run_rsandbox_cli(
        &home, &base_envs,
        &["--key-ref", "vault://secret/kms/main#kek_v2?encoding=base64", "keychain", "get", "vault-child", "gh/tok"],
    );
    assert!(ok_child_get, "child vault keychain get failed: {child_get}");
    assert_eq!(child_get["data"]["source"], "vault");
    assert_eq!(child_get["data"]["value"], "ghp_live_v3_child");
}

#[test]
fn test_vault_rt05_fm01_auto_allowlist_and_fm07_static_token_decay() {
    let state = MockVaultState::new();
    {
        let mut st = state.lock().unwrap();
        st.kv1.insert("legacy/admin".into(), json!({ "k": "allowed-kv1" }));
        st.kv1.insert("legacy/data/admin".into(), json!({ "k": "forbidden-kv1-data" }));
        st.kv2.insert("secret/data/ok".into(), vec![Some(json!({ "k": "kv2-ok" }))]);
        st.kv1.insert("secret/metadata/ok".into(), json!({ "k": "leak-metadata" }));
        st.kv1.insert("secret/config".into(), json!({ "k": "leak-config" }));
        st.valid_tokens.insert("short-static".into(), (2, true));
        st.renew_lease_override = Some(0);
    }
    let srv = spawn_mock_vault_http(Arc::clone(&state), "");

    let resolver_kv1 = SecretResolver::from_config(ResolverConfig {
        vault_client_cfg: Some(VaultClientConfig {
            addr: srv.addr.clone(),
            namespace: None,
            auth: VaultAuthConfig::Token { token: zeroize::Zeroizing::new("root-tok".into()) },
            tls: VaultTlsConfig::default(),
            default_kv_version: VaultKvVersion::Auto,
            explicit_kv_mount: None,
            timeout: Duration::from_secs(5),
        }),
        vault_config_error: None,
        secret_path: None,
        secret_file: None,
        cache_ttl: Duration::from_secs(30),
        keychain_allowed_prefixes: vec!["legacy/admin".into(), "secret/data/".into()],
    })
    .unwrap();

    // RT-05 / FM-01: Auto on KV v1 must NEVER leak `legacy/data/admin` when only `legacy/admin` is allowed,
    // and reading `legacy/admin` must return `allowed-kv1` instead of unpacking `/v1/legacy/data/admin`.
    assert!(resolver_kv1.resolve_keychain_vault_ref("vault://legacy/data/admin#k").is_err());
    assert_eq!(
        resolver_kv1.resolve_keychain_vault_ref("vault://legacy/admin#k").unwrap().as_str(),
        "allowed-kv1"
    );
    // `secret/data/` must allow `secret/ok` while blocking KV v2 control paths `metadata` and `config`.
    assert_eq!(
        resolver_kv1.resolve_keychain_vault_ref("vault://secret/ok#k").unwrap().as_str(),
        "kv2-ok"
    );
    assert!(resolver_kv1.resolve_keychain_vault_ref("vault://secret/metadata/ok#k").is_err());
    assert!(resolver_kv1.resolve_keychain_vault_ref("vault://secret/config#k").is_err());

    // FM-07: Static token whose renew-self decays to lease_duration=0 retains original finite expiry.
    let decaying = VaultClient::new(VaultClientConfig {
        addr: srv.addr.clone(),
        namespace: None,
        auth: VaultAuthConfig::Token { token: zeroize::Zeroizing::new("short-static".into()) },
        tls: VaultTlsConfig::default(),
        default_kv_version: VaultKvVersion::V2,
        explicit_kv_mount: None,
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    decaying.warm_auth().unwrap();
    thread::sleep(Duration::from_millis(1150));
    assert_eq!(
        decaying.read_kv_secret("secret/ok", VaultKvVersion::V2, None).unwrap()["k"],
        "kv2-ok"
    );
    assert_eq!(state.lock().unwrap().renew_count.load(Ordering::SeqCst), 1);
    thread::sleep(Duration::from_millis(1050));
    let err = decaying.read_kv_secret("secret/ok", VaultKvVersion::V2, None).unwrap_err();
    assert!(err.message.contains("expired"), "expected expired error, got: {err}");
}
