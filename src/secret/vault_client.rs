use crate::error::{Result, SandboxError};
use crate::secret::{
    VaultKvVersion, normalize_vault_auth_mount, read_secret_file_utf8, rw_read, rw_write,
    split_kv_mount_and_subpath, validate_safe_vault_segments_borrowed, validate_vault_secret_path,
    zeroize_json_value,
};
use crate::util::lock_unpoisoned;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const DEFAULT_K8S_AUTH_MOUNT: &str = "kubernetes";
pub const DEFAULT_K8S_JWT_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
pub const DEFAULT_APPROLE_MOUNT: &str = "approle";
pub const DEFAULT_VAULT_TIMEOUT_SECS: u64 = 10;
const MAX_VAULT_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_VAULT_ERR_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Default)]
pub struct VaultTlsConfig {
    pub cacert: Option<PathBuf>, pub capath: Option<PathBuf>,
    pub client_cert: Option<PathBuf>, pub client_key: Option<PathBuf>,
    pub tls_server_name: Option<String>, pub tls_skip_verify: bool,
}

#[derive(Clone)]
pub enum VaultAuthConfig {
    Token { token: Zeroizing<String> },
    TokenFile { path: PathBuf },
    Kubernetes { mount: String, role: String, jwt_path: PathBuf },
    AppRole { mount: String, role_id: Option<String>, role_id_file: Option<PathBuf>, secret_id: Option<Zeroizing<String>>, secret_id_file: Option<PathBuf> },
}

impl std::fmt::Debug for VaultAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Token { .. } => f.write_str("Token([REDACTED])"),
            Self::TokenFile { path } => write!(f, "TokenFile({})", path.display()),
            Self::Kubernetes { mount, role, jwt_path } => write!(f, "Kubernetes(mount={mount}, role={role}, jwt={})", jwt_path.display()),
            Self::AppRole { mount, role_id, role_id_file, secret_id, secret_id_file } =>
                write!(f, "AppRole(mount={mount}, rid={}, rid_file={}, sid={}, sid_file={})", role_id.is_some(), role_id_file.is_some(), secret_id.is_some(), secret_id_file.is_some()),
        }
    }
}
impl VaultAuthConfig {
    pub fn method_label(&self) -> &'static str {
        match self { Self::Token { .. } => "token", Self::TokenFile { .. } => "token_file", Self::Kubernetes { .. } => "kubernetes", Self::AppRole { .. } => "approle" }
    }
    pub fn supports_relogin(&self) -> bool { !matches!(self, Self::Token { .. }) }
}
#[derive(Debug, Clone)]
pub struct VaultClientConfig {
    pub addr: String, pub namespace: Option<String>, pub auth: VaultAuthConfig, pub tls: VaultTlsConfig,
    pub default_kv_version: VaultKvVersion, pub explicit_kv_mount: Option<String>, pub timeout: Duration,
}
#[derive(Clone)]
struct TokenState {
    token: Arc<Zeroizing<String>>, generation: u64, initial_lease: Option<Duration>, last_lease: Option<Duration>,
    expires_at: Option<Instant>, renew_after: Option<Instant>, renewable: bool,
}
pub struct VaultClient {
    base_url: String, namespace: Option<String>, auth: VaultAuthConfig, default_kv_version: VaultKvVersion,
    explicit_kv_mount: Option<String>, agent: ureq::Agent, token_state: RwLock<Option<TokenState>>, auth_lock: Mutex<()>,
}
impl std::fmt::Debug for VaultClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultClient").field("base_url", &self.base_url).field("namespace", &self.namespace).field("auth", &self.auth).finish()
    }
}

#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);
impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> std::result::Result<ServerCertVerified, rustls::Error> { Ok(ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> { rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms) }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> { rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { self.0.signature_verification_algorithms.supported_schemes() }
}

struct SniOverrideTlsConnector { inner: Arc<rustls::ClientConfig>, server_name: String }
impl ureq::TlsConnector for SniOverrideTlsConnector {
    fn connect(&self, _: &str, io: Box<dyn ureq::ReadWrite>) -> std::result::Result<Box<dyn ureq::ReadWrite>, ureq::Error> { self.inner.connect(&self.server_name, io) }
}

fn load_pem_certs(path: &Path, label: &str) -> Result<Vec<CertificateDer<'static>>> {
    let f = fs::File::open(path).map_err(|e| SandboxError::vault(format!("open {label} '{}': {e}", path.display())))?;
    let cs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(f)).collect::<std::result::Result<_, _>>()
        .map_err(|e| SandboxError::vault(format!("PEM cert {label} '{}': {e}", path.display())))?;
    if cs.is_empty() { return Err(SandboxError::vault(format!("no PEM certs in {label} '{}'", path.display()))); }
    Ok(cs)
}

fn build_rustls_cfg(tls: &VaultTlsConfig) -> Result<Arc<rustls::ClientConfig>> {
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ClientConfig::builder_with_provider(Arc::clone(&prov)).with_safe_default_protocol_versions()
        .map_err(|e| SandboxError::vault(format!("Vault TLS init: {e}")))?;
    let auth_b = if tls.tls_skip_verify {
        tracing::warn!("Vault TLS verification DISABLED (VAULT_SKIP_VERIFY=true)");
        b.dangerous().with_custom_certificate_verifier(Arc::new(SkipServerVerification(prov)))
    } else {
        let (mut roots, mut custom, mut added) = (RootCertStore::empty(), false, 0usize);
        if let Some(ref ca) = tls.cacert {
            custom = true;
            for c in load_pem_certs(ca, "VAULT_CACERT")? { roots.add(c).map_err(|e| SandboxError::vault(format!("CA cert: {e}")))?; added += 1; }
        }
        if let Some(ref dir) = tls.capath {
            custom = true;
            for ent in fs::read_dir(dir).map_err(|e| SandboxError::vault(format!("read VAULT_CAPATH '{}': {e}", dir.display())))? {
                let p = ent.map_err(|e| SandboxError::vault(format!("VAULT_CAPATH: {e}")))?.path();
                if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| !n.starts_with('.'))
                    && fs::metadata(&p).is_ok_and(|m| m.file_type().is_file())
                    && let Ok(cs) = load_pem_certs(&p, "VAULT_CAPATH")
                { for c in cs { if roots.add(c).is_ok() { added += 1; } } }
            }
        }
        if custom { if added == 0 { return Err(SandboxError::vault("no valid CA certs in VAULT_CACERT / VAULT_CAPATH")); } }
        else { for c in rustls_native_certs::load_native_certs().certs { let _ = roots.add(c); } }
        b.with_root_certificates(roots)
    };
    let cfg = match (&tls.client_cert, &tls.client_key) {
        (Some(c), Some(k)) => {
            let f = fs::File::open(k).map_err(|e| SandboxError::vault(format!("open VAULT_CLIENT_KEY '{}': {e}", k.display())))?;
            let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut BufReader::new(f))
                .map_err(|e| SandboxError::vault(format!("PEM key VAULT_CLIENT_KEY: {e}")))?
                .ok_or_else(|| SandboxError::vault("no PEM key in VAULT_CLIENT_KEY"))?;
            auth_b.with_client_auth_cert(load_pem_certs(c, "VAULT_CLIENT_CERT")?, key)
                .map_err(|e| SandboxError::vault(format!("Vault mTLS cert: {e}")))?
        }
        _ => auth_b.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

/// V-BUG-1 fix: strictly rejects userinfo (`@`), backslashes (`\`), empty/malformed hosts, port 0, and `..`/`//` base paths.
pub fn validate_and_normalize_vault_addr(raw: &str) -> Result<String> {
    let t = raw.trim();
    if t.is_empty() || t.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'@')) {
        return Err(SandboxError::invalid_arg(format!("invalid Vault address '{t}'")));
    }
    let (scheme, rest) = t.split_once("://").ok_or_else(|| SandboxError::invalid_arg(format!("invalid Vault address '{t}'")))?;
    let sc = scheme.to_ascii_lowercase();
    if sc != "http" && sc != "https" { return Err(SandboxError::invalid_arg(format!("invalid Vault scheme '{sc}'"))); }
    let (auth, base_path) = rest.split_once('/').map_or((rest, None), |(a, p)| (a, Some(p)));
    let (host, port_opt, is_v6) = if let Some(after) = auth.strip_prefix('[') {
        let (v6, tail) = after.split_once(']').ok_or_else(|| SandboxError::invalid_arg(format!("invalid IPv6 '{t}'")))?;
        if v6.parse::<std::net::Ipv6Addr>().is_err() { return Err(SandboxError::invalid_arg(format!("invalid IPv6 '{t}'"))); }
        (v6, if tail.is_empty() { None } else { Some(tail.strip_prefix(':').ok_or_else(|| SandboxError::invalid_arg(format!("invalid port '{t}'")))?) }, true)
    } else {
        auth.rsplit_once(':').map_or((auth, None, false), |(h, p)| (h, Some(p), false))
    };
    if host.is_empty() || (!is_v6 && host.contains([':', '[', ']', '%'])) { return Err(SandboxError::invalid_arg(format!("invalid host in '{t}'"))); }
    if let Some(ps) = port_opt && ps.parse::<u16>().map_or(true, |p| p == 0) {
        return Err(SandboxError::invalid_arg(format!("invalid port in '{t}'")));
    }
    let clean_path = match base_path.map(|p| p.trim_end_matches('/')).filter(|p| !p.is_empty()) {
        Some(p) => format!("/{}", validate_safe_vault_segments_borrowed(p, "Vault address path")?),
        None => String::new(),
    };
    Ok(format!("{sc}://{auth}{clean_path}"))
}

const MAX_VAULT_LEASE_SECS: u64 = 10 * 365 * 86_400;

pub fn compute_renew_after(now: Instant, lease: Duration) -> Instant {
    let clamped = lease.min(Duration::from_secs(MAX_VAULT_LEASE_SECS));
    if clamped <= Duration::from_secs(2) {
        return now.checked_add((clamped / 2).max(Duration::from_millis(1))).unwrap_or(now);
    }
    let pct = 60 + (SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos()) % 16) as u64;
    let margin = if clamped >= Duration::from_secs(60) { Duration::from_secs(15) } else { Duration::from_secs(1) };
    let delay = Duration::from_millis((clamped.as_millis() as u64).saturating_mul(pct) / 100);
    let step = delay.min(clamped.saturating_sub(margin).max(Duration::from_secs(1)));
    now.checked_add(step).unwrap_or(now)
}

pub fn is_lease_decayed_near_max_ttl(initial: Option<Duration>, renewed: Duration) -> bool {
    if renewed.is_zero() { return true; }
    let Some(init) = initial else { return false; };
    (init >= Duration::from_secs(120) && renewed < Duration::from_secs(30)) || (init >= Duration::from_secs(12) && renewed < init / 4)
}

fn summarize_vault_error(status: u16, resp: ureq::Response) -> String {
    let mut buf = Vec::new();
    let _ = resp.into_reader().take(MAX_VAULT_ERR_BYTES as u64).read_to_end(&mut buf);
    if let Ok(val) = serde_json::from_slice::<Value>(&buf)
        && let Some(errs) = val.get("errors").and_then(Value::as_array)
    {
        let joined: Vec<&str> = errs.iter().filter_map(Value::as_str).collect();
        if !joined.is_empty() { return format!("HTTP {status}: {}", joined.join("; ")); }
    }
    format!("HTTP {status}")
}

struct ZeroizingJsonGuard(Value);
impl Drop for ZeroizingJsonGuard {
    fn drop(&mut self) { zeroize_json_value(&mut self.0); }
}

/// V-BUG-4 fix: preserves `fallback_token` when `renew-self` omits `auth.client_token`.
fn parse_auth_envelope(body: &[u8], method: &str, generation: u64, fallback_token: Option<&Arc<Zeroizing<String>>>) -> Result<TokenState> {
    let parsed = ZeroizingJsonGuard(
        serde_json::from_slice(body).map_err(|e| SandboxError::vault(format!("invalid JSON from Vault {method}: {e}")))?,
    );
    let auth = parsed.0.get("auth").and_then(Value::as_object).ok_or_else(|| SandboxError::vault(format!("Vault {method} missing 'auth'")))?;
    let token = match auth.get("client_token").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) => Arc::new(Zeroizing::new(t.to_string())),
        None => fallback_token.cloned().ok_or_else(|| SandboxError::vault(format!("Vault {method} missing 'auth.client_token'")))?,
    };
    let lease_secs = auth.get("lease_duration").and_then(Value::as_u64).unwrap_or(0).min(MAX_VAULT_LEASE_SECS);
    let renewable = auth.get("renewable").and_then(Value::as_bool).unwrap_or(false);
    let now = Instant::now();
    let (lease, exp, renew) = if lease_secs > 0 {
        let d = Duration::from_secs(lease_secs);
        (Some(d), now.checked_add(d), Some(compute_renew_after(now, d)))
    } else { (None, None, None) };
    Ok(TokenState { token, generation, initial_lease: lease, last_lease: lease, expires_at: exp, renew_after: renew, renewable })
}

impl VaultClient {
    pub fn new(cfg: VaultClientConfig) -> Result<Self> {
        let base_url = validate_and_normalize_vault_addr(&cfg.addr)?;
        let namespace = cfg.namespace.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        if namespace.as_deref().is_some_and(|n| n.bytes().any(|b| b.is_ascii_control())) { return Err(SandboxError::invalid_arg("VAULT_NAMESPACE has control chars")); }
        let explicit_kv_mount = cfg.explicit_kv_mount.as_deref().map(|s| s.trim().trim_matches('/')).filter(|s| !s.is_empty()).map(str::to_string);
        let auth = match cfg.auth {
            VaultAuthConfig::Kubernetes { mount, role, jwt_path } => {
                let r = role.trim().to_string();
                if r.is_empty() { return Err(SandboxError::invalid_arg("Vault K8s auth requires --vault-k8s-role")); }
                VaultAuthConfig::Kubernetes { mount: normalize_vault_auth_mount(&mount, "Vault K8s mount")?, role: r, jwt_path }
            }
            VaultAuthConfig::AppRole { mount, role_id, role_id_file, secret_id, secret_id_file } => {
                if role_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none() && role_id_file.is_none() { return Err(SandboxError::invalid_arg("Vault AppRole requires role_id")); }
                if secret_id.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty()).is_none() && secret_id_file.is_none() { return Err(SandboxError::invalid_arg("Vault AppRole requires secret_id")); }
                VaultAuthConfig::AppRole { mount: normalize_vault_auth_mount(&mount, "Vault AppRole mount")?, role_id, role_id_file, secret_id, secret_id_file }
            }
            other => other,
        };
        if cfg.tls.client_cert.is_some() != cfg.tls.client_key.is_some() { return Err(SandboxError::invalid_arg("VAULT_CLIENT_CERT and VAULT_CLIENT_KEY must both be set")); }
        let mut ab = ureq::AgentBuilder::new().timeout(cfg.timeout).timeout_connect(cfg.timeout).timeout_read(cfg.timeout).timeout_write(cfg.timeout)
            .redirects(0).try_proxy_from_env(true).max_idle_connections(16).max_idle_connections_per_host(8);
        if base_url.starts_with("https://") {
            let tls_cfg = build_rustls_cfg(&cfg.tls)?;
            if let Some(ref sni) = cfg.tls.tls_server_name {
                let s = sni.trim();
                if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b == 0x7f) || ServerName::try_from(s.to_string()).is_err() {
                    return Err(SandboxError::invalid_arg(format!("invalid VAULT_TLS_SERVER_NAME '{sni}'")));
                }
                ab = ab.tls_connector(Arc::new(SniOverrideTlsConnector { inner: tls_cfg, server_name: s.to_string() }));
            } else { ab = ab.tls_config(tls_cfg); }
        }
        Ok(Self { base_url, namespace, auth, default_kv_version: cfg.default_kv_version, explicit_kv_mount, agent: ab.build(), token_state: RwLock::new(None), auth_lock: Mutex::new(()) })
    }

    pub fn base_url(&self) -> &str { &self.base_url }
    pub fn auth_method_label(&self) -> &'static str { self.auth.method_label() }
    pub fn explicit_kv_mount(&self) -> Option<&str> { self.explicit_kv_mount.as_deref() }
    pub fn default_kv_version(&self) -> VaultKvVersion { self.default_kv_version }

    fn send_http(&self, method: &str, url: &str, token: Option<&str>, body: Option<&str>, op: &'static str) -> std::result::Result<Zeroizing<Vec<u8>>, (u16, String)> {
        let started = Instant::now();
        let mut req = self.agent.request(method, url);
        if let Some(ref ns) = self.namespace { req = req.set("X-Vault-Namespace", ns); }
        if let Some(tok) = token { req = req.set("X-Vault-Token", tok); }
        let res = match body { Some(b) => req.set("Content-Type", "application/json").send_string(b), None => req.call() };
        metrics::histogram!("rsandbox_vault_request_duration_seconds", "op" => op).record(started.elapsed().as_secs_f64());
        match res {
            Ok(resp) => {
                let st = resp.status();
                if (300..400).contains(&st) {
                    metrics::counter!("rsandbox_vault_requests_total", "op" => op, "outcome" => "redirect_denied").increment(1);
                    return Err((st, format!("Vault {op} received HTTP {st} redirect; redirects are disabled")));
                }
                let mut buf = Zeroizing::new(Vec::new());
                if let Err(e) = resp.into_reader().take((MAX_VAULT_RESPONSE_BYTES as u64) + 1).read_to_end(&mut buf) {
                    return Err((502, format!("failed reading Vault {op}: {e}")));
                }
                if buf.len() > MAX_VAULT_RESPONSE_BYTES { return Err((502, format!("Vault {op} exceeded {MAX_VAULT_RESPONSE_BYTES} bytes"))); }
                metrics::counter!("rsandbox_vault_requests_total", "op" => op, "outcome" => "ok").increment(1);
                Ok(buf)
            }
            Err(ureq::Error::Status(st, resp)) => { metrics::counter!("rsandbox_vault_requests_total", "op" => op, "outcome" => "http_error").increment(1); Err((st, summarize_vault_error(st, resp))) }
            Err(e) => { metrics::counter!("rsandbox_vault_requests_total", "op" => op, "outcome" => "transport_error").increment(1); Err((0, format!("Vault transport error: {e}"))) }
        }
    }

    fn post_login(&self, mount: &str, payload: &Zeroizing<String>, method: &'static str, next_gen: u64) -> Result<TokenState> {
        let body = self.send_http("POST", &format!("{}/v1/auth/{mount}/login", self.base_url), None, Some(payload), method)
            .inspect(|_| metrics::counter!("rsandbox_vault_auth_total", "method" => method, "outcome" => "ok").increment(1))
            .map_err(|(_, m)| { metrics::counter!("rsandbox_vault_auth_total", "method" => method, "outcome" => "error").increment(1); SandboxError::vault(format!("Vault {method} auth failed ({m})")) })?;
        parse_auth_envelope(&body, method, next_gen, None)
    }

    fn lookup_token_self(&self, token: Arc<Zeroizing<String>>, generation: u64) -> TokenState {
        let now = Instant::now();
        let (mut initial_lease, mut last_lease, mut expires_at, mut renew_after, mut renewable) = (None, None, None, None, false);
        match self.send_http("GET", &format!("{}/v1/auth/token/lookup-self", self.base_url), Some(&token), None, "token_lookup_self") {
            Ok(b) => if let Ok(v) = serde_json::from_slice::<Value>(&b).map(ZeroizingJsonGuard)
                && let Some(d) = v.0.get("data").and_then(Value::as_object)
                && let Some(ttl) = d.get("ttl").and_then(Value::as_u64).filter(|&t| t > 0)
            {
                let dur = Duration::from_secs(ttl.min(MAX_VAULT_LEASE_SECS));
                renewable = d.get("renewable").and_then(Value::as_bool).unwrap_or(false);
                (initial_lease, last_lease, expires_at) = (Some(dur), Some(dur), now.checked_add(dur));
                renew_after = (renewable || self.auth.supports_relogin()).then(|| compute_renew_after(now, dur));
            },
            Err((st, _)) => renew_after = (st != 403).then(|| now.checked_add(Duration::from_secs(30)).unwrap_or(now)),
        }
        TokenState { token, generation, initial_lease, last_lease, expires_at, renew_after, renewable }
    }

    fn perform_login_unlocked(&self, next_gen: u64) -> Result<TokenState> {
        match &self.auth {
            VaultAuthConfig::Token { token } => Ok(self.lookup_token_self(Arc::new(token.clone()), next_gen)),
            VaultAuthConfig::TokenFile { path } => {
                let tok = read_secret_file_utf8(path, "Vault token file")?;
                if tok.trim().is_empty() { return Err(SandboxError::vault(format!("Vault token file '{}' is empty", path.display()))); }
                Ok(self.lookup_token_self(Arc::new(Zeroizing::new(tok.trim().to_string())), next_gen))
            }
            VaultAuthConfig::Kubernetes { mount, role, jwt_path } => {
                let jwt = read_secret_file_utf8(jwt_path, "Kubernetes ServiceAccount JWT")?;
                if jwt.trim().is_empty() { return Err(SandboxError::vault(format!("K8s SA JWT '{}' is empty", jwt_path.display()))); }
                let payload_val = ZeroizingJsonGuard(json!({ "role": role, "jwt": jwt.trim() }));
                let payload = Zeroizing::new(payload_val.0.to_string());
                drop(payload_val);
                drop(jwt);
                self.post_login(mount, &payload, "kubernetes", next_gen)
            }
            VaultAuthConfig::AppRole { mount, role_id, role_id_file, secret_id, secret_id_file } => {
                let rid = match role_id_file { Some(p) => read_secret_file_utf8(p, "AppRole role_id")?, None => Zeroizing::new(role_id.clone().unwrap_or_default()) };
                let sid = match secret_id_file { Some(p) => read_secret_file_utf8(p, "AppRole secret_id")?, None => secret_id.clone().unwrap_or_else(|| Zeroizing::new(String::new())) };
                let payload_val = ZeroizingJsonGuard(json!({ "role_id": rid.trim(), "secret_id": sid.trim() }));
                let payload = Zeroizing::new(payload_val.0.to_string());
                drop(payload_val);
                drop(sid);
                self.post_login(mount, &payload, "approle", next_gen)
            }
        }
    }

    fn ensure_valid_token(&self) -> Result<(Arc<Zeroizing<String>>, u64)> {
        let now = Instant::now();
        if let Some(ref st) = *rw_read(&self.token_state)
            && !st.expires_at.is_some_and(|e| now >= e)
            && !(st.renewable && st.renew_after.is_some_and(|r| now >= r))
        {
            return Ok((Arc::clone(&st.token), st.generation));
        }
        self.refresh_or_login_locked(None, false)
    }
    pub fn maintain_auth(&self) -> Result<()> {
        let now = Instant::now();
        let needs = rw_read(&self.token_state).as_ref()
            .is_none_or(|st| st.expires_at.is_some_and(|e| now >= e) || st.renew_after.is_some_and(|r| now >= r));
        if needs { let _ = self.refresh_or_login_locked(None, false)?; }
        Ok(())
    }
    pub fn warm_auth(&self) -> Result<()> { self.ensure_valid_token().map(|_| ()) }
    fn refresh_or_login_locked(&self, expected_gen: Option<u64>, force_relogin: bool) -> Result<(Arc<Zeroizing<String>>, u64)> {
        let _guard = lock_unpoisoned(&self.auth_lock);
        let now = Instant::now();
        let cur_opt = rw_read(&self.token_state).clone();
        if let Some(ref cur) = cur_opt {
            if expected_gen.is_some_and(|g| cur.generation != g) { return Ok((Arc::clone(&cur.token), cur.generation)); }
            let (expired, due) = (cur.expires_at.is_some_and(|e| now >= e), cur.renew_after.is_some_and(|r| now >= r));
            if !force_relogin && !expired && !due { return Ok((Arc::clone(&cur.token), cur.generation)); }
            if expired && !self.auth.supports_relogin() { return Err(SandboxError::vault("static Vault token has expired")); }
            if !force_relogin && !expired && cur.renewable {
                let renew_res = self.send_http("POST", &format!("{}/v1/auth/token/renew-self", self.base_url), Some(&cur.token), Some("{}"), "token_renew")
                    .map_err(|(_, m)| SandboxError::vault(format!("Vault token renew-self failed ({m})")))
                    .and_then(|b| parse_auth_envelope(&b, "token_renew", cur.generation, Some(&cur.token)));
                match renew_res {
                    Ok(mut next) => {
                        next.initial_lease = cur.initial_lease.or(next.initial_lease);
                        if cur.expires_at.is_some() && next.expires_at.is_none() && !self.auth.supports_relogin() {
                            // FM-07: static token with finite TTL MUST NOT turn immortal (`expires_at=None`)
                            // when `renew-self` returns `lease_duration == 0` (max_ttl exhausted).
                            tracing::warn!(
                                auth_method = self.auth.method_label(),
                                "Vault renew-self returned lease_duration=0 for finite static token; retaining original expires_at"
                            );
                            next.expires_at = cur.expires_at;
                            next.renewable = false;
                            next.renew_after = None;
                            let out = (Arc::clone(&next.token), next.generation);
                            *rw_write(&self.token_state) = Some(next);
                            return Ok(out);
                        }
                        if !(self.auth.supports_relogin() && is_lease_decayed_near_max_ttl(cur.initial_lease, next.last_lease.unwrap_or_default())) {
                            let out = (Arc::clone(&next.token), next.generation);
                            *rw_write(&self.token_state) = Some(next);
                            return Ok(out);
                        }
                    }
                    Err(e) if !self.auth.supports_relogin() => return Err(e),
                    Err(e) => tracing::warn!(auth_method = self.auth.method_label(), error = %e, "Vault renew-self failed; re-authenticating"),
                }
            } else if !force_relogin && !expired && !self.auth.supports_relogin() && cur.expires_at.is_some() {
                return Ok((Arc::clone(&cur.token), cur.generation));
            }
        }
        let fresh = self.perform_login_unlocked(cur_opt.as_ref().map_or(1, |s| s.generation.saturating_add(1)))?;
        let out = (Arc::clone(&fresh.token), fresh.generation);
        *rw_write(&self.token_state) = Some(fresh);
        Ok(out)
    }

    fn get_with_reauth(&self, url: &str, op: &'static str) -> std::result::Result<Zeroizing<Vec<u8>>, (u16, String)> {
        let (tok, tok_gen) = self.ensure_valid_token().map_err(|e| (0, e.message))?;
        match self.send_http("GET", url, Some(&tok), None, op) {
            Ok(b) => Ok(b),
            Err((403, e1)) if self.auth.supports_relogin() => {
                let (fresh, _) = self.refresh_or_login_locked(Some(tok_gen), true).map_err(|e| (403, format!("{e1}; re-auth: {}", e.message)))?;
                self.send_http("GET", url, Some(&fresh), None, op)
            }
            Err(e) => Err(e),
        }
    }

    fn build_kv_v2_api_path(&self, clean: &str) -> Result<String> {
        let (mount, sub) = split_kv_mount_and_subpath(clean, self.explicit_kv_mount.as_deref())?;
        Ok(if sub.starts_with("data/") { format!("{mount}/{sub}") } else { format!("{mount}/data/{sub}") })
    }

    fn format_kv_v2_url(&self, api_path: &str, ver: Option<u64>) -> String {
        ver.map_or_else(|| format!("{}/v1/{api_path}", self.base_url), |v| format!("{}/v1/{api_path}?version={v}", self.base_url))
    }

    fn extract_kv_owned(body: &[u8], path: &str, v2: bool) -> Result<Option<Value>> {
        let mut parsed = ZeroizingJsonGuard(
            serde_json::from_slice(body).map_err(|e| SandboxError::vault(format!("invalid KV JSON '{path}': {e}")))?,
        );
        if v2 {
            let outer = parsed.0.get_mut("data").and_then(Value::as_object_mut).ok_or_else(|| SandboxError::vault(format!("Vault KV v2 '{path}' missing 'data'")))?;
            let is_kv2_shape = outer.get("data").is_some_and(|v| v.is_object() || v.is_null())
                && (outer.get("metadata").is_some_and(Value::is_object) || outer.len() == 1);
            if !is_kv2_shape { return Ok(None); }
            match outer.remove("data") {
                Some(v @ Value::Object(_)) => Ok(Some(v)),
                Some(Value::Null) | None => Err(SandboxError::vault(format!("Vault KV v2 '{path}' version is deleted or destroyed"))),
                _ => Err(SandboxError::vault(format!("Vault KV v2 '{path}' non-object data"))),
            }
        } else {
            match parsed.0.as_object_mut().and_then(|o| o.remove("data")) {
                Some(v @ Value::Object(_)) => Ok(Some(v)),
                _ => Err(SandboxError::vault(format!("Vault KV v1 '{path}' missing 'data'"))),
            }
        }
    }

    pub fn read_kv_secret(&self, raw_path: &str, kv_override: VaultKvVersion, version: Option<u64>) -> Result<Value> {
        self.read_kv_secret_checked(raw_path, kv_override, version, None, None)
    }

    pub fn read_kv_secret_checked(
        &self,
        raw_path: &str,
        kv_override: VaultKvVersion,
        version: Option<u64>,
        allow_v2_path: Option<&dyn Fn(&str) -> bool>,
        allow_v1_path: Option<&dyn Fn(&str) -> bool>,
    ) -> Result<Value> {
        let clean = validate_vault_secret_path(raw_path)?;
        let eff = match kv_override { VaultKvVersion::Auto => self.default_kv_version, x => x };
        if eff == VaultKvVersion::V1 && version.is_some() { return Err(SandboxError::invalid_arg(format!("Vault KV v1 '{clean}' forbids '?version='"))); }
        let read_v1 = || -> Result<Value> {
            if allow_v1_path.is_some_and(|check| !check(&clean)) {
                return Err(SandboxError::cmd_denied(format!("Vault KV v1 HTTP path '{clean}' denied by allowlist")));
            }
            let b = self.get_with_reauth(&format!("{}/v1/{clean}", self.base_url), "kv_v1_read").map_err(|(_, m)| SandboxError::vault(format!("Vault KV v1 '{clean}': {m}")))?;
            Self::extract_kv_owned(&b, &clean, false).map(Option::unwrap)
        };
        match eff {
            VaultKvVersion::V1 => read_v1(),
            VaultKvVersion::V2 => {
                let api_path = self.build_kv_v2_api_path(&clean)?;
                if allow_v2_path.is_some_and(|check| !check(&api_path)) {
                    return Err(SandboxError::cmd_denied(format!("Vault KV v2 HTTP path '{api_path}' denied by allowlist")));
                }
                let b = self.get_with_reauth(&self.format_kv_v2_url(&api_path, version), "kv_v2_read").map_err(|(_, m)| SandboxError::vault(format!("Vault KV v2 '{clean}': {m}")))?;
                Self::extract_kv_owned(&b, &clean, true)?.ok_or_else(|| SandboxError::vault(format!("'{clean}' is not KV v2")))
            }
            VaultKvVersion::Auto => {
                let api_path = self.build_kv_v2_api_path(&clean)?;
                let v2_allowed = allow_v2_path.is_none_or(|check| check(&api_path));
                let v1_allowed = allow_v1_path.is_none_or(|check| check(&clean));
                if !v2_allowed {
                    return if version.is_none() && v1_allowed {
                        read_v1()
                    } else {
                        Err(SandboxError::cmd_denied(format!("Vault HTTP path '{api_path}' denied by allowlist")))
                    };
                }
                match self.get_with_reauth(&self.format_kv_v2_url(&api_path, version), "kv_v2_read") {
                    Ok(b) => match Self::extract_kv_owned(&b, &clean, true)? {
                        Some(obj) => Ok(obj),
                        None if version.is_none() => {
                            if !v1_allowed {
                                return Err(SandboxError::cmd_denied(format!("Vault KV v1 fallback for '{clean}' denied by allowlist")));
                            }
                            if api_path == clean {
                                Self::extract_kv_owned(&b, &clean, false).map(Option::unwrap)
                            } else {
                                // Never unpack a KV v1 payload returned from an injected `/data/` URL:
                                // re-issue the verified KV v1 read on `clean` instead.
                                read_v1()
                            }
                        }
                        None => Err(SandboxError::vault(format!("'{clean}' is not KV v2"))),
                    },
                    Err((404, _)) if version.is_none() => {
                        if v1_allowed {
                            read_v1()
                        } else {
                            Err(SandboxError::cmd_denied(format!("Vault KV v1 fallback for '{clean}' denied by allowlist")))
                        }
                    }
                    Err((_, m)) => Err(SandboxError::vault(format!("Vault KV read '{clean}': {m}"))),
                }
            }
        }
    }
}
