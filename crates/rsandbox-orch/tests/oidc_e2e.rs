mod common;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair, RSA_PKCS1_SHA256, RSA_PSS_SHA256, RsaKeyPair,
};
use rsandbox_orch::api::{
    ControllerRouterOptions, build_controller_router_with_options, required_role_for_route,
};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine, ControllerVaultOptions};
use rsandbox_orch::kms::LocalKeyProvider;
use rsandbox_orch::model::{
    AuditListResponse, AuthMeResponse, AuthMethod, ConsoleRole, CreateSandboxRequest,
    LogoutResponse, SandboxProfile, SandboxToolSpec, SandboxType, ToolBinding,
    UiBootstrapResponse,
};
use rsandbox_orch::oidc::{
    OIDC_CSRF_HEADER, OIDC_SESSION_COOKIE_NAME, OIDC_TX_COOKIE_NAME, OidcConfig,
    OidcCookieSecure, OidcDefaultRole, OidcManager, OidcRbacConfig, OidcUserInfoMode,
};
use rsandbox_orch::worker::{WorkerConfig, WorkerEngine};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;
use url::Url;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
enum SigningAlg {
    EdDsa,
    Es256,
    Es384,
    Rs256,
    Ps256,
}

struct MockKey {
    kid: String,
    alg: SigningAlg,
    ed: Option<Arc<Ed25519KeyPair>>,
    ec: Option<Arc<EcdsaKeyPair>>,
    rsa: Option<Arc<RsaKeyPair>>,
    jwk: Value,
}

fn parse_der_len(buf: &[u8]) -> Option<(usize, &[u8])> {
    let first = *buf.first()?;
    if first < 0x80 {
        Some((first as usize, &buf[1..]))
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || buf.len() < 1 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &buf[1..1 + count] {
            len = (len << 8) | (b as usize);
        }
        Some((len, &buf[1 + count..]))
    }
}

fn parse_der_rsa_public_key(der: &[u8]) -> Option<(&[u8], &[u8])> {
    if *der.first()? != 0x30 {
        return None;
    }
    let (seq_len, rest) = parse_der_len(&der[1..])?;
    let seq = rest.get(..seq_len)?;
    if *seq.first()? != 0x02 {
        return None;
    }
    let (n_len, rest) = parse_der_len(&seq[1..])?;
    let n_raw = rest.get(..n_len)?;
    let rest = &rest[n_len..];
    if *rest.first()? != 0x02 {
        return None;
    }
    let (e_len, rest) = parse_der_len(&rest[1..])?;
    let e_raw = rest.get(..e_len)?;
    fn trim(b: &[u8]) -> &[u8] {
        &b[b.iter().position(|&v| v != 0).unwrap_or(b.len())..]
    }
    Some((trim(n_raw), trim(e_raw)))
}

impl MockKey {
    fn new_ed25519(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
        let jwk = json!({
            "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": kid,
            "x": B64URL.encode(kp.public_key().as_ref()),
        });
        Self { kid: kid.into(), alg: SigningAlg::EdDsa, ed: Some(kp), ec: None, rsa: None, jwk }
    }

    fn new_es256(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = Arc::new(EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap());
        let pub_b = kp.public_key().as_ref();
        assert_eq!(pub_b.len(), 65);
        let jwk = json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
            "x": B64URL.encode(&pub_b[1..33]),
            "y": B64URL.encode(&pub_b[33..65]),
        });
        Self { kid: kid.into(), alg: SigningAlg::Es256, ed: None, ec: Some(kp), rsa: None, jwk }
    }

    fn new_es384(kid: &str) -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let kp = Arc::new(EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap());
        let pub_b = kp.public_key().as_ref();
        assert_eq!(pub_b.len(), 97);
        let jwk = json!({
            "kty": "EC", "crv": "P-384", "use": "sig", "alg": "ES384", "kid": kid,
            "x": B64URL.encode(&pub_b[1..49]),
            "y": B64URL.encode(&pub_b[49..97]),
        });
        Self { kid: kid.into(), alg: SigningAlg::Es384, ed: None, ec: Some(kp), rsa: None, jwk }
    }

    fn new_rsa(kid: &str, alg: SigningAlg) -> Option<Self> {
        let out = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-outform", "DER"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let kp = Arc::new(RsaKeyPair::from_pkcs8(&out.stdout).ok()?);
        let (n, e) = parse_der_rsa_public_key(kp.public().as_ref())?;
        let alg_str = match alg {
            SigningAlg::Rs256 => "RS256",
            SigningAlg::Ps256 => "PS256",
            _ => unreachable!(),
        };
        let jwk = json!({
            "kty": "RSA", "use": "sig", "alg": alg_str, "kid": kid,
            "n": B64URL.encode(n),
            "e": B64URL.encode(e),
        });
        Some(Self { kid: kid.into(), alg, ed: None, ec: None, rsa: Some(kp), jwk })
    }

    fn sign_jwt(&self, claims: &Value) -> String {
        let alg_str = match self.alg {
            SigningAlg::EdDsa => "EdDSA",
            SigningAlg::Es256 => "ES256",
            SigningAlg::Es384 => "ES384",
            SigningAlg::Rs256 => "RS256",
            SigningAlg::Ps256 => "PS256",
        };
        let hdr = B64URL.encode(serde_json::to_vec(&json!({ "alg": alg_str, "typ": "JWT", "kid": self.kid })).unwrap());
        let pay = B64URL.encode(serde_json::to_vec(claims).unwrap());
        let input = format!("{hdr}.{pay}");
        let sig_bytes: Vec<u8> = match self.alg {
            SigningAlg::EdDsa => self.ed.as_ref().unwrap().sign(input.as_bytes()).as_ref().to_vec(),
            SigningAlg::Es256 | SigningAlg::Es384 => {
                let rng = SystemRandom::new();
                self.ec.as_ref().unwrap().sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec()
            }
            SigningAlg::Rs256 | SigningAlg::Ps256 => {
                let rng = SystemRandom::new();
                let kp = self.rsa.as_ref().unwrap();
                let mut sig = vec![0u8; kp.public().modulus_len()];
                let pad: &dyn ring::signature::RsaEncoding = if matches!(self.alg, SigningAlg::Rs256) {
                    &RSA_PKCS1_SHA256
                } else {
                    &RSA_PSS_SHA256
                };
                kp.sign(pad, &rng, input.as_bytes(), &mut sig).unwrap();
                sig
            }
        };
        format!("{input}.{}", B64URL.encode(sig_bytes))
    }
}

#[derive(Clone)]
struct PendingAuthCode {
    nonce: String,
    code_challenge: String,
    redirect_uri: String,
    id_claims: Value,
    userinfo_claims: Option<Value>,
    override_raw_id_token: Option<String>,
}

struct MockIdpInner {
    issuer: String,
    expected_client_secret: Option<String>,
    active_key: MockKey,
    published_jwks: Vec<Value>,
    next_id_claims: Value,
    next_userinfo_claims: Option<Value>,
    next_raw_id_token: Option<String>,
    codes: HashMap<String, PendingAuthCode>,
    code_seq: u64,
    access_tokens: HashMap<String, Value>,
    jwks_fetches: u64,
}

#[derive(Clone)]
struct MockIdp {
    inner: Arc<Mutex<MockIdpInner>>,
}

impl MockIdp {
    async fn start(key: MockKey, expected_client_secret: Option<&str>) -> (Self, String) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let jwk = key.jwk.clone();
        let idp = Self {
            inner: Arc::new(Mutex::new(MockIdpInner {
                issuer: issuer.clone(),
                expected_client_secret: expected_client_secret.map(str::to_string),
                active_key: key,
                published_jwks: vec![jwk],
                next_id_claims: json!({}),
                next_userinfo_claims: None,
                next_raw_id_token: None,
                codes: HashMap::new(),
                code_seq: 0,
                access_tokens: HashMap::new(),
                jwks_fetches: 0,
            })),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(idp_discovery))
            .route("/jwks", get(idp_jwks))
            .route("/authorize", get(idp_authorize))
            .route("/token", post(idp_token))
            .route("/userinfo", get(idp_userinfo))
            .route("/logout", get(|| async { (StatusCode::OK, "logged out") }))
            .with_state(idp.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (idp, issuer)
    }

    fn set_next_user(&self, id_claims: Value, userinfo_claims: Option<Value>) {
        let mut g = self.inner.lock().unwrap();
        g.next_id_claims = id_claims;
        g.next_userinfo_claims = userinfo_claims;
        g.next_raw_id_token = None;
    }

    fn set_next_raw_id_token(&self, raw: String) {
        let mut g = self.inner.lock().unwrap();
        g.next_raw_id_token = Some(raw);
    }

    fn rotate_key(&self, new_key: MockKey) {
        let mut g = self.inner.lock().unwrap();
        g.published_jwks = vec![new_key.jwk.clone()];
        g.active_key = new_key;
    }

    fn jwks_fetch_count(&self) -> u64 {
        self.inner.lock().unwrap().jwks_fetches
    }
}

async fn idp_discovery(State(idp): State<MockIdp>) -> impl IntoResponse {
    let iss = idp.inner.lock().unwrap().issuer.clone();
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/authorize"),
        "token_endpoint": format!("{iss}/token"),
        "jwks_uri": format!("{iss}/jwks"),
        "userinfo_endpoint": format!("{iss}/userinfo"),
        "end_session_endpoint": format!("{iss}/logout"),
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"]
    }))
}

async fn idp_jwks(State(idp): State<MockIdp>) -> impl IntoResponse {
    let mut g = idp.inner.lock().unwrap();
    g.jwks_fetches += 1;
    Json(json!({ "keys": g.published_jwks }))
}

#[derive(Deserialize)]
struct AuthzParams {
    client_id: String,
    redirect_uri: String,
    state: String,
    nonce: String,
    code_challenge: String,
    code_challenge_method: String,
}

async fn idp_authorize(State(idp): State<MockIdp>, Query(q): Query<AuthzParams>) -> impl IntoResponse {
    assert_eq!(q.code_challenge_method, "S256");
    let mut g = idp.inner.lock().unwrap();
    g.code_seq += 1;
    let code = format!("mock_code_{}", g.code_seq);
    let mut claims = g.next_id_claims.clone();
    if let Some(obj) = claims.as_object_mut() {
        obj.entry("iss").or_insert_with(|| json!(g.issuer));
        obj.entry("aud").or_insert_with(|| json!(q.client_id));
        obj.entry("exp").or_insert_with(|| json!(Utc::now().timestamp() + 300));
        obj.entry("iat").or_insert_with(|| json!(Utc::now().timestamp()));
        obj.entry("nonce").or_insert_with(|| json!(q.nonce));
    }
    let pending = PendingAuthCode {
        nonce: q.nonce,
        code_challenge: q.code_challenge,
        redirect_uri: q.redirect_uri.clone(),
        id_claims: claims,
        userinfo_claims: g.next_userinfo_claims.clone(),
        override_raw_id_token: g.next_raw_id_token.clone(),
    };
    g.codes.insert(code.clone(), pending);
    let mut redir = Url::parse(&q.redirect_uri).unwrap();
    redir.query_pairs_mut().append_pair("code", &code).append_pair("state", &q.state);
    (StatusCode::FOUND, [(axum::http::header::LOCATION, redir.to_string())])
}

async fn idp_token(State(idp): State<MockIdp>, headers: HeaderMap, body: String) -> impl IntoResponse {
    let params: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let Some(code) = params.get("code") else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_request" }))).into_response();
    };
    let mut g = idp.inner.lock().unwrap();
    if let Some(ref exp_sec) = g.expected_client_secret {
        let auth_hdr = headers.get(axum::http::header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
        let ok_basic = auth_hdr.strip_prefix("Basic ").is_some_and(|b64| {
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|pair| pair.split_once(':').map(|(_, s)| s.to_string()))
                .is_some_and(|s| s == *exp_sec)
        });
        let ok_post = params.get("client_secret").is_some_and(|s| s == exp_sec);
        if !ok_basic && !ok_post {
            return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_client" }))).into_response();
        }
    }
    let Some(pending) = g.codes.remove(code) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    };
    if params.get("redirect_uri").map(String::as_str) != Some(pending.redirect_uri.as_str()) {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    }
    let verifier = params.get("code_verifier").map(String::as_str).unwrap_or("");
    let computed_challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
    if computed_challenge != pending.code_challenge {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "pkce_mismatch" }))).into_response();
    }
    let _ = &pending.nonce;
    let id_token = pending
        .override_raw_id_token
        .unwrap_or_else(|| g.active_key.sign_jwt(&pending.id_claims));
    let access_token = format!("at_{code}");
    if let Some(ui) = pending.userinfo_claims {
        g.access_tokens.insert(access_token.clone(), ui);
    }
    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    }))
    .into_response()
}

async fn idp_userinfo(State(idp): State<MockIdp>, headers: HeaderMap) -> impl IntoResponse {
    let tok = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let g = idp.inner.lock().unwrap();
    match g.access_tokens.get(tok) {
        Some(claims) => Json(claims.clone()).into_response(),
        None => (StatusCode::UNAUTHORIZED, Json(json!({ "error": "invalid_token" }))).into_response(),
    }
}

struct HttpResp {
    status: u16,
    location: Option<String>,
    set_cookies: Vec<String>,
    body: String,
}

async fn http_req(
    method: &'static str,
    url: String,
    body: Option<Value>,
    headers: Vec<(String, String)>,
) -> HttpResp {
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(15))
            .build();
        let mut req = agent.request(method, &url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        let res = match body {
            Some(v) => req.set("Content-Type", "application/json").send_string(&v.to_string()),
            None => req.call(),
        };
        let (status, resp) = match res {
            Ok(r) => (r.status(), r),
            Err(ureq::Error::Status(code, r)) => (code, r),
            Err(e) => panic!("HTTP {method} {url} failed: {e}"),
        };
        let location = resp.header("location").map(str::to_string);
        let set_cookies = resp.all("set-cookie").into_iter().map(str::to_string).collect();
        let body = resp.into_string().unwrap_or_default();
        HttpResp { status, location, set_cookies, body }
    })
    .await
    .unwrap()
}

fn cookie_pair_from_set_cookie(sc: &str) -> String {
    sc.split(';').next().unwrap_or("").trim().to_string()
}

fn find_cookie(set_cookies: &[String], name: &str) -> Option<String> {
    set_cookies.iter().find_map(|sc| {
        let pair = cookie_pair_from_set_cookie(sc);
        pair.starts_with(&format!("{name}=")).then_some(pair)
    })
}

fn make_ctrl_cfg(state_dir: PathBuf, api_token: Option<&str>, cluster_token: &str) -> ControllerConfig {
    ControllerConfig {
        state_dir,
        store_url: None,
        s3_endpoint: None,
        s3_region: "us-east-1".into(),
        s3_access_key: None,
        s3_secret_key: None,
        s3_path_style: true,
        api_token: api_token.map(str::to_string),
        mcp_token: None,
        cluster_token: cluster_token.into(),
        node_timeout_secs: 30,
        standalone_direct_url: None,
        max_running_sandboxes: None,
        default_idle_ttl_secs: None,
        database_url: None,
        db_max_connections: 8,
        controller_id: Some("ctrl-oidc-test".into()),
        controller_lease_ttl_secs: 6,
    }
}

fn make_oidc_cfg(issuer: &str, client_secret: Option<&str>, disable_token_login: bool) -> OidcConfig {
    OidcConfig {
        issuer_url: issuer.into(),
        client_id: "rsandbox-console".into(),
        client_secret: client_secret.map(|s| Zeroizing::new(s.into())),
        redirect_url: None,
        scopes: vec!["openid".into(), "profile".into(), "email".into(), "groups".into()],
        display_name: "Corp SSO".into(),
        disable_token_login,
        session_ttl_secs: 3600,
        cookie_secure: OidcCookieSecure::Auto,
        ca_cert: None,
        allow_insecure_http: true,
        fetch_userinfo: OidcUserInfoMode::Auto,
        end_session_logout: true,
        rbac: OidcRbacConfig {
            groups_claim: "realm_access.roles".into(),
            admin_groups: vec!["rsandbox-admin".into()],
            viewer_groups: vec!["rsandbox-viewer".into()],
            admin_emails: vec!["boss@corp.example".into()],
            viewer_emails: vec![],
            admin_subjects: vec![],
            viewer_subjects: vec![],
            allowed_email_domains: vec!["corp.example".into()],
            require_email_verified: false,
            default_role: OidcDefaultRole::Deny,
        },
    }
}

async fn spawn_ctrl(ctrl: Arc<ControllerEngine>) -> String {
    let app = build_controller_router_with_options(
        ctrl,
        ControllerRouterOptions { expose_mcp: true, ui_enabled: true, ui_dir: None },
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

async fn spawn_oidc_ctrl(
    tmp: &TempDir,
    dir_name: &str,
    oidc_cfg: OidcConfig,
    api_token: Option<&str>,
    secret: &str,
    listen_is_loopback: bool,
    worker: Option<Arc<WorkerEngine>>,
) -> String {
    let oidc = Arc::new(OidcManager::new(oidc_cfg, secret.as_bytes(), listen_is_loopback).unwrap());
    let ctrl = ControllerEngine::new_with_options(
        make_ctrl_cfg(tmp.path().join(dir_name), api_token, secret),
        Arc::new(LocalKeyProvider::from_sources(None, None).unwrap()),
        worker,
        ControllerVaultOptions { oidc: Some(oidc), ..Default::default() },
    )
    .unwrap();
    spawn_ctrl(ctrl).await
}

/// Runs a complete browser OIDC login dance across `login_base` -> IdP -> `callback_base`.
async fn perform_oidc_login(
    login_base: &str,
    callback_base: &str,
    return_to: Option<&str>,
) -> HttpResp {
    let login_url = match return_to {
        Some(rt) => format!("{login_base}/v1/auth/oidc/login?return_to={}", url::form_urlencoded::byte_serialize(rt.as_bytes()).collect::<String>()),
        None => format!("{login_base}/v1/auth/oidc/login"),
    };
    let r1 = http_req("GET", login_url, None, vec![]).await;
    assert_eq!(r1.status, 302, "login init should 302 redirect to IdP: {}", r1.body);
    let tx_cookie = find_cookie(&r1.set_cookies, OIDC_TX_COOKIE_NAME).expect("tx cookie set");
    let auth_url = r1.location.expect("IdP authorization URL");

    let r2 = http_req("GET", auth_url, None, vec![]).await;
    assert_eq!(r2.status, 302, "IdP authorize should 302 back to callback");
    let raw_cb = r2.location.expect("callback redirect");
    // Optionally route callback to a different HA replica while keeping query intact.
    let cb_parsed = Url::parse(&raw_cb).unwrap();
    let cb_url = format!("{callback_base}{}?{}", cb_parsed.path(), cb_parsed.query().unwrap_or(""));
    http_req("GET", cb_url, None, vec![("Cookie".into(), tx_cookie)]).await
}

#[tokio::test]
async fn oidc_end_to_end_rbac_ha_mcp_audit_and_logout() {
    let tmp = TempDir::new().unwrap();
    let (idp, issuer) = MockIdp::start(MockKey::new_ed25519("k1"), Some("top-secret-client")).await;
    let shared_cluster_secret = "shared-ha-cluster-secret-0123456789";

    // Create a local worker so sandbox start + read-only FS/SQLite + MCP + Viewer auto_wake block work end-to-end.
    let worker_home = tmp.path().join("worker-home");
    let worker = Arc::new(
        WorkerEngine::new(WorkerConfig {
            node_id: "worker-oidc".into(),
            rsandbox_bin: PathBuf::from("/bin/true"),
            home_dir: worker_home,
            store: None,
            max_sandboxes: 8,
            cache_budget_bytes: 64 * 1024 * 1024,
            allowed_host_mount_roots: vec![],
            labels: Default::default(),
            lease_ttl_secs: 0,
            cgroup_root: None,
            cgroup_mode: rsandbox::config::CgroupMode::Off,
        })
        .unwrap(),
    );

    let base1 = spawn_oidc_ctrl(
        &tmp, "ctrl1", make_oidc_cfg(&issuer, Some("top-secret-client"), false),
        Some("admin-api-tok"), shared_cluster_secret, true, Some(Arc::clone(&worker)),
    ).await;

    // Second independent controller replica sharing ONLY the cluster secret (Active-Active stateless HA test).
    let base2 = spawn_oidc_ctrl(
        &tmp, "ctrl2", make_oidc_cfg(&issuer, Some("top-secret-client"), false),
        Some("admin-api-tok"), shared_cluster_secret, true, None,
    ).await;

    // 1. Bootstrap reports OIDC enabled + token login fallback enabled.
    let r_boot = http_req("GET", format!("{base1}/v1/ui/bootstrap"), None, vec![]).await;
    assert_eq!(r_boot.status, 200);
    let boot: UiBootstrapResponse = serde_json::from_str(&r_boot.body).unwrap();
    assert!(boot.auth_required);
    assert!(boot.token_login_enabled);
    assert_eq!(boot.oidc.as_ref().map(|o| o.display_name.as_str()), Some("Corp SSO"));

    // Unauthenticated /v1/auth/me returns 200 { authenticated: false }, while /v1/metrics returns 401.
    let r_me_anon = http_req("GET", format!("{base1}/v1/auth/me"), None, vec![]).await;
    assert_eq!(r_me_anon.status, 200);
    let me_anon: AuthMeResponse = serde_json::from_str(&r_me_anon.body).unwrap();
    assert!(!me_anon.authenticated);
    assert_eq!(http_req("GET", format!("{base1}/v1/metrics"), None, vec![]).await.status, 401);

    // 2. Active-Active stateless HA login: start on Replica 1, complete callback on Replica 2, use session on Replica 1!
    idp.set_next_user(
        json!({
            "sub": "sub-alice",
            "email": "alice@corp.example",
            "email_verified": true,
            "name": "Alice Admin",
            "realm_access": { "roles": ["rsandbox-admin"] }
        }),
        None,
    );
    let cb_admin = perform_oidc_login(&base1, &base2, Some("/ui/sandboxes?state=active")).await;
    assert_eq!(cb_admin.status, 302);
    assert_eq!(cb_admin.location.as_deref(), Some("/ui/sandboxes?state=active"));
    let admin_cookie = find_cookie(&cb_admin.set_cookies, OIDC_SESSION_COOKIE_NAME).expect("session cookie");
    assert!(cb_admin.set_cookies.iter().any(|c| c.contains("rsandboxd_oidc_tx=;") && c.contains("Max-Age=0")));

    // Verify Replica 1 decrypts the session minted by Replica 2.
    let r_me_admin = http_req("GET", format!("{base1}/v1/auth/me"), None, vec![("Cookie".into(), admin_cookie.clone())]).await;
    assert_eq!(r_me_admin.status, 200);
    let me_admin: AuthMeResponse = serde_json::from_str(&r_me_admin.body).unwrap();
    assert!(me_admin.authenticated);
    let u = me_admin.user.unwrap();
    assert_eq!(u.role, ConsoleRole::Admin);
    assert_eq!(u.auth_method, AuthMethod::Oidc);
    assert_eq!(u.email.as_deref(), Some("alice@corp.example"));

    // 3. CSRF defense: cookie-authenticated POST without X-Rsandbox-Csrf header is 403; Sec-Fetch-Site: cross-site is 403; foreign Origin is 403.
    let prof_body = serde_json::to_value(SandboxProfile {
        name: "default".into(),
        image: "default".into(),
        writable_rootfs: false,
        storage_driver: rsandbox::config::StorageDriverKind::Auto,
        allow_cmds: None,
        network_policy: rsandbox::config::NetworkPolicy::Isolated,
        bind_cli_net: vec![],
        max_net_mb: 64,
        allow_private_net: false,
        limits: Default::default(),
        encrypted: false,
        key_ref: None,
        sync_strategy: rsandbox_orch::model::SyncStrategy::WriteBack,
        checkpoint_interval_secs: 30,
        idle_ttl_secs: 300,
        min_warm_pool: 0,
        env: Default::default(),
        default_mounts: vec![],
        node_selector: Default::default(),
        updated_at: Utc::now(),
    })
    .unwrap();
    assert_eq!(
        http_req("POST", format!("{base1}/v1/profiles"), Some(prof_body.clone()), vec![("Cookie".into(), admin_cookie.clone())]).await.status,
        403
    );
    assert_eq!(
        http_req(
            "POST",
            format!("{base1}/v1/profiles"),
            Some(prof_body.clone()),
            vec![("Cookie".into(), admin_cookie.clone()), (OIDC_CSRF_HEADER.into(), "1".into()), ("Sec-Fetch-Site".into(), "cross-site".into())],
        )
        .await
        .status,
        403
    );
    assert_eq!(
        http_req(
            "POST",
            format!("{base1}/v1/profiles"),
            Some(prof_body.clone()),
            vec![("Cookie".into(), admin_cookie.clone()), (OIDC_CSRF_HEADER.into(), "1".into()), ("Origin".into(), "https://evil.example".into())],
        )
        .await
        .status,
        403
    );

    // Invalid Bearer token MUST NOT fall back to valid OIDC cookie!
    assert_eq!(
        http_req(
            "GET",
            format!("{base1}/v1/metrics"),
            None,
            vec![("Cookie".into(), admin_cookie.clone()), ("Authorization".into(), "Bearer wrong-token".into())],
        )
        .await
        .status,
        401
    );

    // Valid CSRF + Admin OIDC cookie succeeds on mutations & MCP!
    let admin_hdrs = vec![("Cookie".into(), admin_cookie.clone()), (OIDC_CSRF_HEADER.into(), "1".into())];
    assert_eq!(http_req("POST", format!("{base1}/v1/profiles"), Some(prof_body), admin_hdrs.clone()).await.status, 200);

    // Create a SandboxType so MCP tools/list works with Admin OIDC cookie.
    let st_body = serde_json::to_value(SandboxType {
        name: "demo".into(),
        description: "demo".into(),
        profile: "default".into(),
        session_mode: Default::default(),
        default_mounts: vec![],
        tools: vec![SandboxToolSpec {
            name: "ls".into(),
            description: "list".into(),
            input_schema: json!({ "type": "object", "properties": {} }),
            binding: ToolBinding::FsList {
                base_dir: "/workspace".into(),
                path_template: "/workspace".into(),
                allow_subpaths: true,
            },
        }],
        updated_at: Utc::now(),
    })
    .unwrap();
    assert_eq!(http_req("POST", format!("{base1}/v1/types"), Some(st_body), admin_hdrs.clone()).await.status, 200);

    let r_mcp_admin = http_req(
        "POST",
        format!("{base1}/mcp"),
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
        admin_hdrs.clone(),
    )
    .await;
    assert_eq!(r_mcp_admin.status, 200);
    assert!(r_mcp_admin.body.contains("demo__ls"));

    // Create a sandbox (Created state, not running) to test Viewer auto_wake denial too.
    let sbx_create = http_req(
        "POST",
        format!("{base1}/v1/sandboxes"),
        Some(serde_json::to_value(CreateSandboxRequest {
            profile: "default".into(),
            sandbox_type: None,
            name: Some("sbx-oidc-1".into()),
            mounts: vec![],
            env: Default::default(),
            idle_ttl_secs: None,
            auto_start: false,
            node_selector: Default::default(),
            require_linux_exec: false,
        }).unwrap()),
        admin_hdrs.clone(),
    )
    .await;
    assert_eq!(sbx_create.status, 201);
    let sbx_id = serde_json::from_str::<Value>(&sbx_create.body).unwrap()["id"].as_str().unwrap().to_string();

    // 4. Viewer login via UserInfo enrichment (ID token omits groups; UserInfo provides rsandbox-viewer).
    idp.set_next_user(
        json!({ "sub": "sub-bob", "email": "bob@corp.example", "email_verified": true }),
        Some(json!({
            "sub": "sub-bob",
            "name": "Bob Viewer",
            "realm_access": { "roles": ["rsandbox-viewer"] }
        })),
    );
    let cb_viewer = perform_oidc_login(&base1, &base1, Some("//evil.com/phish")).await;
    assert_eq!(cb_viewer.status, 302);
    // Open redirect sanitized to /ui/
    assert_eq!(cb_viewer.location.as_deref(), Some("/ui/"));
    let viewer_cookie = find_cookie(&cb_viewer.set_cookies, OIDC_SESSION_COOKIE_NAME).expect("viewer cookie");
    let viewer_hdrs = vec![("Cookie".into(), viewer_cookie.clone()), (OIDC_CSRF_HEADER.into(), "1".into())];

    let me_v: AuthMeResponse = serde_json::from_str(&http_req("GET", format!("{base1}/v1/auth/me"), None, viewer_hdrs.clone()).await.body).unwrap();
    assert_eq!(me_v.user.as_ref().unwrap().role, ConsoleRole::Viewer);
    assert_eq!(me_v.user.as_ref().unwrap().name.as_deref(), Some("Bob Viewer"));

    // Viewer allowed on read-only endpoints.
    assert_eq!(http_req("GET", format!("{base1}/v1/sandboxes"), None, viewer_hdrs.clone()).await.status, 200);
    assert_eq!(http_req("GET", format!("{base1}/v1/sandboxes/{sbx_id}"), None, viewer_hdrs.clone()).await.status, 200);
    assert_eq!(http_req("GET", format!("{base1}/v1/profiles"), None, viewer_hdrs.clone()).await.status, 200);
    assert_eq!(http_req("GET", format!("{base1}/v1/nodes"), None, viewer_hdrs.clone()).await.status, 200);
    assert_eq!(http_req("GET", format!("{base1}/v1/audit"), None, viewer_hdrs.clone()).await.status, 200);

    // Viewer strictly FORBIDDEN (403) on mutations, keychain GET/PUT, PTY, lease ticket, exec, MCP, and auto_wake!
    assert_eq!(http_req("DELETE", format!("{base1}/v1/sandboxes/{sbx_id}"), None, viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("POST", format!("{base1}/v1/sandboxes/{sbx_id}/start"), Some(json!({})), viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("POST", format!("{base1}/v1/sandboxes/{sbx_id}/exec"), Some(json!({"command":["/bin/sh"]})), viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("POST", format!("{base1}/v1/sandboxes/{sbx_id}/pty/ticket"), Some(json!({})), viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("POST", format!("{base1}/v1/sandboxes/{sbx_id}/lease-ticket"), Some(json!({})), viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("GET", format!("{base1}/v1/sandboxes/{sbx_id}/keychain"), None, viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("GET", format!("{base1}/v1/sandboxes/{sbx_id}/keychain/secret"), None, viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("POST", format!("{base1}/v1/sandboxes/{sbx_id}/db/exec"), Some(json!({"sql":"CREATE TABLE t(x INT)"})), viewer_hdrs.clone()).await.status, 403);
    assert_eq!(http_req("POST", format!("{base1}/v1/nodes/worker-oidc/drain"), None, viewer_hdrs.clone()).await.status, 403);
    assert_eq!(
        http_req(
            "POST",
            format!("{base1}/mcp"),
            Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })),
            viewer_hdrs.clone(),
        )
        .await
        .status,
        403
    );
    // Viewer calling read-only fs/list on a non-running (Created) sandbox with auto_wake=true MUST be rejected with 403 (cannot wake!).
    let r_wake_deny = http_req(
        "POST",
        format!("{base1}/v1/sandboxes/{sbx_id}/fs/list"),
        Some(json!({ "path": "/workspace", "auto_wake": true })),
        viewer_hdrs.clone(),
    )
    .await;
    assert_eq!(r_wake_deny.status, 403, "viewer auto_wake must be 403, got {}: {}", r_wake_deny.status, r_wake_deny.body);

    // 5. Unmapped user with default_role=deny is rejected with auth_error=role_denied.
    idp.set_next_user(
        json!({ "sub": "sub-outsider", "email": "outsider@corp.example", "email_verified": true, "realm_access": { "roles": ["unrelated"] } }),
        None,
    );
    let cb_denied = perform_oidc_login(&base1, &base1, None).await;
    assert_eq!(cb_denied.status, 302);
    assert_eq!(cb_denied.location.as_deref(), Some("/ui/?auth_error=role_denied"));
    assert!(find_cookie(&cb_denied.set_cookies, OIDC_SESSION_COOKIE_NAME).is_none());

    // 6. Logout clears cookie and returns IdP end_session_endpoint redirect URL.
    let r_logout = http_req("POST", format!("{base1}/v1/auth/logout"), None, admin_hdrs.clone()).await;
    assert_eq!(r_logout.status, 200);
    let lo: LogoutResponse = serde_json::from_str(&r_logout.body).unwrap();
    assert!(lo.ok);
    assert!(lo.logout_redirect_url.as_deref().is_some_and(|u| u.starts_with(&format!("{issuer}/logout?"))));
    assert!(r_logout.set_cookies.iter().any(|c| c.contains("rsandboxd_session=;") && c.contains("Max-Age=0")));

    // 7. Audit log captured actor on sandbox.create, auth.denied, auth.oidc.login, auth.oidc.denied, auth.oidc.logout, and supports ?actor= filter!
    tokio::time::sleep(Duration::from_millis(120)).await;
    let r_aud_alice = http_req(
        "GET",
        format!("{base1}/v1/audit?actor=oidc%3Aalice%40corp.example"),
        None,
        vec![("Authorization".into(), "Bearer admin-api-tok".into())],
    )
    .await;
    assert_eq!(r_aud_alice.status, 200);
    let aud_alice: AuditListResponse = serde_json::from_str(&r_aud_alice.body).unwrap();
    assert!(aud_alice.events.iter().any(|e| e.kind == "sandbox.create" && e.actor.as_deref() == Some("oidc:alice@corp.example")));
    assert!(aud_alice.events.iter().any(|e| e.kind == "auth.oidc.logout" && e.actor.as_deref() == Some("oidc:alice@corp.example")));

    let r_aud_bob = http_req(
        "GET",
        format!("{base1}/v1/audit?actor=oidc%3Abob%40corp.example"),
        None,
        vec![("Authorization".into(), "Bearer admin-api-tok".into())],
    )
    .await;
    assert_eq!(r_aud_bob.status, 200);
    let aud_bob: AuditListResponse = serde_json::from_str(&r_aud_bob.body).unwrap();
    assert!(aud_bob.events.iter().any(|e| e.kind == "auth.oidc.login" && e.actor.as_deref() == Some("oidc:bob@corp.example")));
    assert!(aud_bob.events.iter().any(|e| e.kind == "auth.denied" && e.actor.as_deref() == Some("oidc:bob@corp.example")));

    let r_aud_denied = http_req(
        "GET",
        format!("{base1}/v1/audit?kind=auth.oidc.denied"),
        None,
        vec![("Authorization".into(), "Bearer admin-api-tok".into())],
    )
    .await;
    let aud_denied: AuditListResponse = serde_json::from_str(&r_aud_denied.body).unwrap();
    assert!(aud_denied.events.iter().any(|e| e.actor.as_deref() == Some("oidc:outsider@corp.example")));
}

#[tokio::test]
async fn oidc_jws_algorithms_rotation_standalone_mode_and_negative_security() {
    let tmp = TempDir::new().unwrap();
    let (idp, issuer) = MockIdp::start(MockKey::new_es256("ec256-v1"), None).await;
    let secret = "standalone-oidc-secret-0123456789";

    // Standalone OIDC (NO --api-token!) + public PKCE client (no client_secret) + disable_token_login=true.
    let base = spawn_oidc_ctrl(&tmp, "ctrl-standalone", make_oidc_cfg(&issuer, None, true), None, secret, true, None).await;

    // Bootstrap reports auth_required=true, token_login_enabled=false.
    let boot: UiBootstrapResponse = serde_json::from_str(&http_req("GET", format!("{base}/v1/ui/bootstrap"), None, vec![]).await.body).unwrap();
    assert!(boot.auth_required);
    assert!(!boot.token_login_enabled);
    // Unauthenticated & arbitrary Bearer token both rejected with 401.
    assert_eq!(http_req("GET", format!("{base}/v1/metrics"), None, vec![]).await.status, 401);
    assert_eq!(
        http_req("GET", format!("{base}/v1/metrics"), None, vec![("Authorization".into(), "Bearer anything".into())]).await.status,
        401
    );

    // ES256 login succeeds.
    idp.set_next_user(
        json!({ "sub": "u-es256", "email": "boss@corp.example", "email_verified": true }),
        None,
    );
    let cb1 = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb1.status, 302);
    assert_eq!(cb1.location.as_deref(), Some("/ui/"));
    let sess = find_cookie(&cb1.set_cookies, OIDC_SESSION_COOKIE_NAME).unwrap();
    assert_eq!(http_req("GET", format!("{base}/v1/metrics"), None, vec![("Cookie".into(), sess)]).await.status, 200);

    // Negative security tests:
    // 1. State mismatch
    let r_init = http_req("GET", format!("{base}/v1/auth/oidc/login"), None, vec![]).await;
    let tx_cookie = find_cookie(&r_init.set_cookies, OIDC_TX_COOKIE_NAME).unwrap();
    let r_bad_state = http_req(
        "GET",
        format!("{base}/v1/auth/oidc/callback?code=abc&state=tampered"),
        None,
        vec![("Cookie".into(), tx_cookie.clone())],
    )
    .await;
    assert_eq!(r_bad_state.location.as_deref(), Some("/ui/?auth_error=state_invalid"));

    // 2. Domain separation: replaying rsandboxd_oidc_tx value as rsandboxd_session is 401!
    let tx_val = tx_cookie.split_once('=').unwrap().1;
    assert_eq!(
        http_req("GET", format!("{base}/v1/metrics"), None, vec![("Cookie".into(), format!("{OIDC_SESSION_COOKIE_NAME}={tx_val}"))]).await.status,
        401
    );

    // 3. alg: none rejected
    let none_tok = format!(
        "{}.{}.",
        B64URL.encode(br#"{"alg":"none"}"#),
        B64URL.encode(serde_json::to_vec(&json!({"iss": issuer, "sub": "x", "aud": "rsandbox-console", "exp": Utc::now().timestamp() + 300})).unwrap())
    );
    idp.set_next_raw_id_token(none_tok);
    let cb_none = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb_none.location.as_deref(), Some("/ui/?auth_error=id_token_invalid"));

    // 4. Wrong audience rejected
    idp.set_next_user(
        json!({ "sub": "u-bad-aud", "aud": "other-client", "email": "boss@corp.example" }),
        None,
    );
    let cb_aud = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb_aud.location.as_deref(), Some("/ui/?auth_error=id_token_invalid"));

    // 5. Multi-audience without azp rejected
    idp.set_next_user(
        json!({ "sub": "u-multi-aud", "aud": ["rsandbox-console", "extra-aud"], "email": "boss@corp.example" }),
        None,
    );
    let cb_azp = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb_azp.location.as_deref(), Some("/ui/?auth_error=id_token_invalid"));

    // 6. Wrong nonce rejected
    idp.set_next_user(
        json!({ "sub": "u-bad-nonce", "nonce": "wrong-nonce", "email": "boss@corp.example" }),
        None,
    );
    let cb_nonce = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb_nonce.location.as_deref(), Some("/ui/?auth_error=id_token_invalid"));

    // 7. UserInfo sub mismatch rejected
    idp.set_next_user(
        json!({ "sub": "u-real" }),
        Some(json!({ "sub": "u-impersonated", "email": "boss@corp.example" })),
    );
    let cb_sub = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb_sub.location.as_deref(), Some("/ui/?auth_error=id_token_invalid"));

    // 8. Mid-flight JWKS key rotation: rotate ES256 key to a brand-new Ed25519 key on the SAME IdP & controller!
    let fetches_before = idp.jwks_fetch_count();
    idp.rotate_key(MockKey::new_ed25519("rotated-k2"));
    idp.set_next_user(
        json!({ "sub": "u-rotated", "email": "boss@corp.example", "email_verified": true }),
        None,
    );
    let cb_rot = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb_rot.location.as_deref(), Some("/ui/"));
    assert!(find_cookie(&cb_rot.set_cookies, OIDC_SESSION_COOKIE_NAME).is_some());
    assert!(idp.jwks_fetch_count() > fetches_before, "JWKS should auto-refresh on unknown kid");

    // 9. ES384 verification on fresh manager (verifies P-384 JWK & signature).
    let (idp384, issuer384) = MockIdp::start(MockKey::new_es384("ec384-v1"), None).await;
    let base384 = spawn_oidc_ctrl(&tmp, "ctrl-es384", make_oidc_cfg(&issuer384, None, true), None, secret, true, None).await;
    idp384.set_next_user(json!({ "sub": "u-384", "email": "boss@corp.example", "email_verified": true }), None);
    let cb384 = perform_oidc_login(&base384, &base384, None).await;
    assert_eq!(cb384.location.as_deref(), Some("/ui/"));
    assert!(find_cookie(&cb384.set_cookies, OIDC_SESSION_COOKIE_NAME).is_some());
    assert!(idp384.jwks_fetch_count() >= 1);

    // 10. RS256 and PS256 verification via dynamically generated RSA-2048 JWKs.
    for (kid, alg) in [("rsa-rs256", SigningAlg::Rs256), ("rsa-ps256", SigningAlg::Ps256)] {
        if let Some(rsa_key) = MockKey::new_rsa(kid, alg) {
            let (idp_rsa, iss_rsa) = MockIdp::start(rsa_key, None).await;
            let base_rsa = spawn_oidc_ctrl(&tmp, &format!("ctrl-{kid}"), make_oidc_cfg(&iss_rsa, None, true), None, secret, true, None).await;
            idp_rsa.set_next_user(json!({ "sub": format!("u-{kid}"), "email": "boss@corp.example", "email_verified": true }), None);
            let cb_rsa = perform_oidc_login(&base_rsa, &base_rsa, None).await;
            assert_eq!(cb_rsa.location.as_deref(), Some("/ui/"), "RSA {kid} login failed");
            assert!(find_cookie(&cb_rsa.set_cookies, OIDC_SESSION_COOKIE_NAME).is_some());
        }
    }
}

#[test]
fn oidc_startup_validation_and_rbac_fail_closed_route_matrix() {
    // Startup validation: OIDC enabled without any role mapping and default_role=deny fails fast!
    let mut cfg = make_oidc_cfg("https://idp.example.com", None, false);
    cfg.redirect_url = Some("https://console.example.com/v1/auth/oidc/callback".into());
    cfg.rbac = OidcRbacConfig::default();
    assert!(OidcManager::new(cfg.clone(), b"0123456789abcdef", false).is_err());

    // Non-loopback without explicit --oidc-redirect-url fails fast!
    let mut cfg2 = make_oidc_cfg("https://idp.example.com", None, false);
    cfg2.redirect_url = None;
    assert!(OidcManager::new(cfg2, b"0123456789abcdef", false).is_err());

    // Non-loopback HTTP issuer without allow_insecure_http fails fast!
    let mut cfg3 = make_oidc_cfg("http://idp.example.com", None, false);
    cfg3.allow_insecure_http = false;
    cfg3.redirect_url = Some("https://console.example.com/v1/auth/oidc/callback".into());
    assert!(OidcManager::new(cfg3, b"0123456789abcdef", false).is_err());

    // RBAC route policy fail-closed check
    use axum::http::Method;
    assert_eq!(required_role_for_route(&Method::GET, "/v1/sandboxes"), ConsoleRole::Viewer);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/fs/read"), ConsoleRole::Viewer);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/db/query"), ConsoleRole::Viewer);
    assert_eq!(required_role_for_route(&Method::GET, "/v1/sandboxes/{id}/keychain"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::GET, "/v1/sandboxes/{id}/keychain/{*key}"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/exec"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/pty/ticket"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/lease-ticket"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/fs/write"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/sandboxes/{id}/db/exec"), ConsoleRole::Admin);
    assert_eq!(required_role_for_route(&Method::POST, "/v1/future-unregistered-endpoint"), ConsoleRole::Admin);
}

#[tokio::test]
async fn oidc_hardened_origin_auth_headers_cooldown_concurrency_and_cli_validation() {
    let tmp = TempDir::new().unwrap();
    let (idp, issuer) = MockIdp::start(MockKey::new_ed25519("k-prod-1"), None).await;
    let secret = "prod-hardening-secret-0123456789";

    // Explicit HTTPS production redirect URL (cookie_secure=Never only so plaintext HTTP test client sends it,
    // while expected_redirect_origin enforces https://console.example.com).
    let mut cfg = make_oidc_cfg(&issuer, None, false);
    cfg.redirect_url = Some("https://console.example.com/v1/auth/oidc/callback".into());
    cfg.cookie_secure = OidcCookieSecure::Never;
    let base = spawn_oidc_ctrl(&tmp, "ctrl-hardened", cfg, Some("admin-tok-h"), secret, false, None).await;

    // 1. Obtain valid admin cookie through full OIDC login.
    idp.set_next_user(
        json!({ "sub": "u-prod-admin", "email": "boss@corp.example", "email_verified": true }),
        None,
    );
    let cb = perform_oidc_login(&base, &base, None).await;
    assert_eq!(cb.status, 302);
    let admin_cookie = find_cookie(&cb.set_cookies, OIDC_SESSION_COOKIE_NAME).expect("admin cookie");

    // 2. Origin hardening when expected_redirect_origin = https://console.example.com:
    //    - Loopback Origin: http://localhost:3000 MUST be rejected (403) on API, MCP, and /v1/auth/me!
    //    - HTTP scheme downgrade Origin: http://console.example.com MUST be rejected (403)!
    //    - Exact Origin: https://console.example.com succeeds (200)!
    let prof_json = json!({ "name": "origin-check" });
    for bad_origin in ["http://localhost:3000", "http://127.0.0.1:8080", "http://console.example.com", "https://evil.example"] {
        assert_eq!(
            http_req(
                "POST",
                format!("{base}/v1/profiles"),
                Some(prof_json.clone()),
                vec![
                    ("Cookie".into(), admin_cookie.clone()),
                    (OIDC_CSRF_HEADER.into(), "1".into()),
                    ("Origin".into(), bad_origin.into()),
                ],
            )
            .await
            .status,
            403,
            "API POST must reject bad origin {bad_origin}"
        );
        assert_eq!(
            http_req(
                "POST",
                format!("{base}/mcp"),
                Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })),
                vec![
                    ("Cookie".into(), admin_cookie.clone()),
                    (OIDC_CSRF_HEADER.into(), "1".into()),
                    ("Origin".into(), bad_origin.into()),
                ],
            )
            .await
            .status,
            403,
            "MCP POST must reject bad origin {bad_origin}"
        );
        assert_eq!(
            http_req(
                "GET",
                format!("{base}/v1/auth/me"),
                None,
                vec![("Cookie".into(), admin_cookie.clone()), ("Origin".into(), bad_origin.into())],
            )
            .await
            .status,
            403,
            "/v1/auth/me must reject cross-origin cookie request from {bad_origin}"
        );
    }

    // Sec-Fetch-Site: same-site on mutating cookie request MUST be rejected (blocks sibling subdomain CSRF).
    assert_eq!(
        http_req(
            "POST",
            format!("{base}/v1/profiles"),
            Some(prof_json.clone()),
            vec![
                ("Cookie".into(), admin_cookie.clone()),
                (OIDC_CSRF_HEADER.into(), "1".into()),
                ("Sec-Fetch-Site".into(), "same-site".into()),
            ],
        )
        .await
        .status,
        403
    );
    // GET /v1/auth/me rejects Sec-Fetch-Site: cross-site on OIDC cookie.
    assert_eq!(
        http_req(
            "GET",
            format!("{base}/v1/auth/me"),
            None,
            vec![("Cookie".into(), admin_cookie.clone()), ("Sec-Fetch-Site".into(), "cross-site".into())],
        )
        .await
        .status,
        403
    );

    // Exact https://console.example.com + Sec-Fetch-Site: same-origin succeeds!
    assert_eq!(
        http_req(
            "POST",
            format!("{base}/v1/profiles"),
            Some(prof_json),
            vec![
                ("Cookie".into(), admin_cookie.clone()),
                (OIDC_CSRF_HEADER.into(), "1".into()),
                ("Origin".into(), "https://console.example.com".into()),
                ("Sec-Fetch-Site".into(), "same-origin".into()),
            ],
        )
        .await
        .status,
        200
    );

    // 3. Ambiguous / malformed Authorization headers MUST NOT silently fall back to OIDC cookie!
    for bad_auth in ["Bearer", "Bearer   ", "Basic dXNlcjpwYXNz"] {
        assert_eq!(
            http_req(
                "GET",
                format!("{base}/v1/metrics"),
                None,
                vec![("Cookie".into(), admin_cookie.clone()), ("Authorization".into(), bad_auth.into())],
            )
            .await
            .status,
            401,
            "malformed Authorization '{bad_auth}' must fail 401 instead of falling back to OIDC cookie"
        );
    }
    // Duplicate Authorization headers on the wire MUST be rejected 401 even when valid OIDC cookie is present.
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let host_port = base.strip_prefix("http://").unwrap();
        let mut s = tokio::net::TcpStream::connect(host_port).await.unwrap();
        let raw_req = format!(
            "GET /v1/metrics HTTP/1.1\r\nHost: {host_port}\r\nCookie: {admin_cookie}\r\n\
             Authorization: Bearer admin-tok-h\r\nAuthorization: Bearer admin-tok-h\r\nConnection: close\r\n\r\n"
        );
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 401"), "duplicate Authorization headers must return 401, got: {resp}");
    }

    // 4. JWKS forced-refresh cooldown prevents IdP amplification DoS on repeated unknown-kid tokens.
    let before_fetches = idp.jwks_fetch_count();
    let bogus_jwt = format!(
        "{}.{}.{}",
        B64URL.encode(br#"{"alg":"EdDSA","kid":"nonexistent-kid"}"#),
        B64URL.encode(br#"{"iss":"x","sub":"y","aud":"z","exp":9999999999}"#),
        B64URL.encode([0u8; 64])
    );
    for _ in 0..6 {
        idp.set_next_raw_id_token(bogus_jwt.clone());
        let cb_bogus = perform_oidc_login(&base, &base, None).await;
        assert_eq!(cb_bogus.location.as_deref(), Some("/ui/?auth_error=id_token_invalid"));
    }
    assert!(
        idp.jwks_fetch_count() <= before_fetches + 1,
        "JWKS cooldown must cap forced refreshes to <= 1 within 30s window (before={before_fetches}, after={})",
        idp.jwks_fetch_count()
    );

    // 5. Concurrent cookie verification fan-out (32 parallel requests) succeeds without lock contention errors.
    let mut joins = Vec::new();
    for _ in 0..32 {
        let b = base.clone();
        let c = admin_cookie.clone();
        joins.push(tokio::spawn(async move {
            http_req("GET", format!("{b}/v1/metrics"), None, vec![("Cookie".into(), c)]).await.status
        }));
    }
    for j in joins {
        assert_eq!(j.await.unwrap(), 200);
    }

    // 5b. OR-16: Server-side session revocation on logout blocks replay of logged-out cookie!
    let logout_resp = http_req(
        "POST",
        format!("{base}/v1/auth/logout"),
        Some(json!({})),
        vec![
            ("Cookie".into(), admin_cookie.clone()),
            (OIDC_CSRF_HEADER.into(), "1".into()),
            ("Origin".into(), "https://console.example.com".into()),
        ],
    )
    .await;
    assert_eq!(logout_resp.status, 200);
    let replay_metrics = http_req(
        "GET",
        format!("{base}/v1/metrics"),
        None,
        vec![("Cookie".into(), admin_cookie.clone())],
    )
    .await;
    assert_eq!(replay_metrics.status, 401, "replaying logged-out OIDC cookie must fail 401");
    let replay_me = http_req(
        "GET",
        format!("{base}/v1/auth/me"),
        None,
        vec![("Cookie".into(), admin_cookie.clone())],
    )
    .await;
    assert_eq!(replay_me.status, 200);
    let me_json: Value = serde_json::from_str(&replay_me.body).unwrap();
    assert_eq!(me_json["authenticated"], false, "revoked OIDC cookie must report authenticated=false on /v1/auth/me");

    // 6. Real `rsandboxd standalone` CLI rejects orphan OIDC RBAC flags and whitespace-only session secret.
    let out_orphan = std::process::Command::new(common::bin_path("rsandboxd"))
        .args(["standalone", "--oidc-admin-groups", "ops"])
        .output()
        .expect("run rsandboxd standalone");
    assert!(!out_orphan.status.success(), "orphan --oidc-admin-groups without --oidc-issuer-url must fail");
    let orphan_err = String::from_utf8_lossy(&out_orphan.stderr);
    assert!(orphan_err.contains("--oidc-issuer-url"), "unexpected stderr: {orphan_err}");

    let out_ws = std::process::Command::new(common::bin_path("rsandboxd"))
        .args([
            "standalone",
            "--listen",
            "127.0.0.1:0",
            "--oidc-issuer-url",
            "http://127.0.0.1:9999",
            "--oidc-client-id",
            "test-cid",
            "--oidc-session-secret",
            "   ",
            "--oidc-default-role",
            "viewer",
        ])
        .output()
        .expect("run rsandboxd standalone");
    assert!(!out_ws.status.success(), "whitespace-only --oidc-session-secret must fail");
    let ws_err = String::from_utf8_lossy(&out_ws.stderr);
    assert!(ws_err.contains("--oidc-session-secret"), "unexpected stderr: {ws_err}");
}
