//! OpenID Connect (OIDC) Backend-for-Frontend (BFF) authentication, PKCE (S256),
//! pure-`ring` JWS/JWKS verification, stateless AES-256-GCM HttpOnly cookies,
//! CSRF defense, and RBAC (`admin` / `viewer`) claim mapping.

use crate::endpoint_pool::read_ureq_body_bounded;
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::model::{AuthMethod, AuthUserInfo, ConsoleRole, OidcBootstrapInfo};
use axum::http::{HeaderMap, Method, header};
use base64::{Engine, engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64URL}};
use chrono::Utc;
use clap::ValueEnum;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RsaPublicKeyComponents, UnparsedPublicKey,
};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

pub const OIDC_TX_COOKIE_NAME: &str = "rsandboxd_oidc_tx";
pub const OIDC_SESSION_COOKIE_NAME: &str = "rsandboxd_session";
pub const OIDC_CSRF_HEADER: &str = "x-rsandbox-csrf";
pub const OIDC_LOGIN_PATH: &str = "/v1/auth/oidc/login";
pub const OIDC_CALLBACK_PATH: &str = "/v1/auth/oidc/callback";

pub const DEFAULT_OIDC_SESSION_TTL_SECS: u64 = 28_800; // 8 hours
pub const MIN_OIDC_SESSION_TTL_SECS: u64 = 60;
pub const MAX_OIDC_SESSION_TTL_SECS: u64 = 7 * 86_400; // 7 days

const OIDC_TX_TTL_SECS: u64 = 600;
const OIDC_HTTP_TIMEOUT_SECS: u64 = 15;
const OIDC_MAX_RESPONSE_BYTES: u64 = 1024 * 1024;
const OIDC_MAX_JWT_BYTES: usize = 64 * 1024;
const OIDC_MAX_COOKIE_BYTES: usize = 4096;
const OIDC_MAX_JWKS_KEYS: usize = 128;
const OIDC_MAX_REVOKED_SIDS: usize = 16_384;
const OIDC_CLOCK_SKEW_SECS: i64 = 60;
const OIDC_DISCOVERY_TTL: Duration = Duration::from_secs(900);
const OIDC_JWKS_TTL: Duration = Duration::from_secs(900);
const OIDC_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

const HKDF_SALT: &[u8] = b"rsandbox-orch-oidc-v1";
const HKDF_INFO_TX: &[u8] = b"oidc-tx-cookie-v1";
const HKDF_INFO_SESSION: &[u8] = b"oidc-session-cookie-v1";
const AAD_TX: &[u8] = b"rsandbox-oidc-tx-v1";
const AAD_SESSION: &[u8] = b"rsandbox-oidc-session-v1";
const SESSION_COOKIE_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const AEAD_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum OidcCookieSecure {
    #[default]
    Auto,
    #[value(name = "true", alias = "always")]
    Always,
    #[value(name = "false", alias = "never")]
    Never,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum OidcUserInfoMode { #[default] Auto, Always, Never }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum OidcDefaultRole { #[default] Deny, Viewer, Admin }

#[derive(Debug, Clone)]
pub struct OidcRbacConfig {
    pub groups_claim: String,
    pub admin_groups: Vec<String>,
    pub viewer_groups: Vec<String>,
    pub admin_emails: Vec<String>,
    pub viewer_emails: Vec<String>,
    pub admin_subjects: Vec<String>,
    pub viewer_subjects: Vec<String>,
    pub allowed_email_domains: Vec<String>,
    pub require_email_verified: bool,
    pub default_role: OidcDefaultRole,
}

impl Default for OidcRbacConfig {
    fn default() -> Self {
        Self {
            groups_claim: "groups".into(),
            admin_groups: Vec::new(), viewer_groups: Vec::new(),
            admin_emails: Vec::new(), viewer_emails: Vec::new(),
            admin_subjects: Vec::new(), viewer_subjects: Vec::new(),
            allowed_email_domains: Vec::new(), require_email_verified: false,
            default_role: OidcDefaultRole::Deny,
        }
    }
}

#[derive(Debug, Clone)]
struct RoleRuleSet { groups: BTreeSet<String>, emails: BTreeSet<String>, subjects: BTreeSet<String> }

impl RoleRuleSet {
    fn from_slices(groups: &[String], emails: &[String], subjects: &[String]) -> Self {
        let norm = |xs: &[String], lower: bool| -> BTreeSet<String> {
            xs.iter().filter_map(|s| {
                let t = s.trim();
                (!t.is_empty()).then(|| if lower { t.to_ascii_lowercase() } else { t.to_string() })
            }).collect()
        };
        Self { groups: norm(groups, false), emails: norm(emails, true), subjects: norm(subjects, false) }
    }
    fn is_empty(&self) -> bool { self.groups.is_empty() && self.emails.is_empty() && self.subjects.is_empty() }
    fn matches(&self, u: &NormalizedUserClaims, email_lower: Option<&str>) -> bool {
        self.subjects.contains(&u.sub)
            || email_lower.is_some_and(|e| self.emails.contains(e))
            || u.groups.iter().any(|g| self.groups.contains(g))
    }
}

#[derive(Debug, Clone)]
struct CompiledRbac {
    groups_claim: String,
    admin: RoleRuleSet,
    viewer: RoleRuleSet,
    allowed_email_domains: BTreeSet<String>,
    require_email_verified: bool,
    default_role: OidcDefaultRole,
}

impl CompiledRbac {
    fn compile(cfg: &OidcRbacConfig) -> Self {
        let gc = cfg.groups_claim.trim();
        Self {
            groups_claim: if gc.is_empty() { "groups".into() } else { gc.into() },
            admin: RoleRuleSet::from_slices(&cfg.admin_groups, &cfg.admin_emails, &cfg.admin_subjects),
            viewer: RoleRuleSet::from_slices(&cfg.viewer_groups, &cfg.viewer_emails, &cfg.viewer_subjects),
            allowed_email_domains: cfg.allowed_email_domains.iter().filter_map(|d| {
                let t = d.trim().trim_start_matches('@').to_ascii_lowercase();
                (!t.is_empty()).then_some(t)
            }).collect(),
            require_email_verified: cfg.require_email_verified,
            default_role: cfg.default_role,
        }
    }
    fn has_explicit_rules(&self) -> bool { !self.admin.is_empty() || !self.viewer.is_empty() }
    fn needs_groups(&self) -> bool { !self.admin.groups.is_empty() || !self.viewer.groups.is_empty() }
}

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub redirect_url: Option<String>,
    pub scopes: Vec<String>,
    pub display_name: String,
    pub disable_token_login: bool,
    pub session_ttl_secs: u64,
    pub cookie_secure: OidcCookieSecure,
    pub ca_cert: Option<PathBuf>,
    pub allow_insecure_http: bool,
    pub fetch_userinfo: OidcUserInfoMode,
    pub end_session_logout: bool,
    pub rbac: OidcRbacConfig,
}

impl std::fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcConfig")
            .field("issuer_url", &self.issuer_url).field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some()).field("redirect_url", &self.redirect_url)
            .field("scopes", &self.scopes).field("display_name", &self.display_name)
            .field("disable_token_login", &self.disable_token_login).field("session_ttl_secs", &self.session_ttl_secs)
            .field("cookie_secure", &self.cookie_secure).field("allow_insecure_http", &self.allow_insecure_http)
            .field("fetch_userinfo", &self.fetch_userinfo).field("end_session_logout", &self.end_session_logout)
            .field("rbac", &self.rbac).finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OidcCallbackErrorCode {
    OidcDisabled, ProviderError, StateInvalid, TokenExchangeFailed, IdTokenInvalid, RoleDenied,
}

impl OidcCallbackErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OidcDisabled => "oidc_disabled", Self::ProviderError => "provider_error",
            Self::StateInvalid => "state_invalid", Self::TokenExchangeFailed => "token_exchange_failed",
            Self::IdTokenInvalid => "id_token_invalid", Self::RoleDenied => "role_denied",
        }
    }
}

#[derive(Debug, Clone)]
pub struct OidcCallbackFailure {
    pub code: OidcCallbackErrorCode,
    pub actor: Option<String>,
    pub detail: String,
    pub clear_tx_cookie: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxCookiePayload {
    v: u8, state: String, nonce: String, code_verifier: String, redirect_uri: String, return_to: String, exp: i64,
}

impl Drop for TxCookiePayload {
    fn drop(&mut self) { self.code_verifier.zeroize(); self.state.zeroize(); self.nonce.zeroize(); }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionCookiePayload {
    pub v: u8, pub sid: String, pub sub: String, pub iss: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    pub role: ConsoleRole, pub iat: i64, pub exp: i64,
}

impl SessionCookiePayload {
    pub fn actor_id(&self) -> String { format_oidc_actor(self.email.as_deref(), &self.sub) }
    pub fn to_user_info(&self) -> AuthUserInfo {
        AuthUserInfo {
            subject: self.sub.clone(), email: self.email.clone(), name: self.name.clone(),
            role: self.role, auth_method: AuthMethod::Oidc,
        }
    }
}

type TtlCacheEntry<T> = Option<(T, Instant, Option<Instant>, u64)>;

/// Thread-safe double-checked TTL cache with optional forced-refresh cooldown and monotonic generation.
struct TtlCache<T> {
    ttl: Duration,
    cooldown: Option<Duration>,
    entry: RwLock<TtlCacheEntry<T>>,
    refresh_lock: Mutex<()>,
}

impl<T: Clone> TtlCache<T> {
    fn new(ttl: Duration, cooldown: Option<Duration>) -> Self {
        Self { ttl, cooldown, entry: RwLock::new(None), refresh_lock: Mutex::new(()) }
    }

    fn cached_stale(&self) -> Option<T> {
        self.entry.read().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(v, _, _, _)| v.clone())
    }

    /// Returns `(value, freshly_fetched, generation)` so callers detect concurrent refreshes during cooldown.
    fn get_or_refresh(&self, force: bool, fetch: impl FnOnce() -> Result<T>) -> Result<(T, bool, u64)> {
        if !force
            && let Some((v, fetched_at, _, generation)) = self.entry.read().unwrap_or_else(|e| e.into_inner()).as_ref()
            && fetched_at.elapsed() < self.ttl
        {
            return Ok((v.clone(), false, *generation));
        }
        let _guard = self.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (prev_forced, prev_gen) = if let Some((v, fetched_at, last_forced, generation)) =
            self.entry.read().unwrap_or_else(|e| e.into_inner()).as_ref()
        {
            if !force && fetched_at.elapsed() < self.ttl {
                return Ok((v.clone(), false, *generation));
            }
            if force && let Some(cd) = self.cooldown && last_forced.is_some_and(|t| t.elapsed() < cd) {
                return Ok((v.clone(), false, *generation));
            }
            (*last_forced, *generation)
        } else {
            (None, 0)
        };
        let fresh = fetch()?;
        let now = Instant::now();
        let next_gen = prev_gen.saturating_add(1);
        *self.entry.write().unwrap_or_else(|e| e.into_inner()) =
            Some((fresh.clone(), now, if force { Some(now) } else { prev_forced }, next_gen));
        Ok((fresh, true, next_gen))
    }
}

#[derive(Debug, Clone, Deserialize)]
struct DiscoveryDocument {
    issuer: String, authorization_endpoint: String, token_endpoint: String, jwks_uri: String,
    #[serde(default)] userinfo_endpoint: Option<String>,
    #[serde(default)] end_session_endpoint: Option<String>,
    #[serde(default)] token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct JwksDocument { keys: Vec<JwkKey> }

#[derive(Debug, Deserialize)]
struct JwkKey {
    kty: String,
    #[serde(default)] kid: Option<String>,
    #[serde(rename = "use", default)] key_use: Option<String>,
    #[serde(default)] key_ops: Option<Vec<String>>,
    #[serde(default)] alg: Option<String>,
    #[serde(default)] crv: Option<String>,
    #[serde(default)] n: Option<String>,
    #[serde(default)] e: Option<String>,
    #[serde(default)] x: Option<String>,
    #[serde(default)] y: Option<String>,
}

enum ParsedJwkMaterial { Rsa { n: Vec<u8>, e: Vec<u8> }, EcP256([u8; 65]), EcP384([u8; 97]), Ed25519([u8; 32]) }
struct ParsedJwk { kid: Option<String>, alg: Option<String>, material: ParsedJwkMaterial }

impl ParsedJwk {
    fn from_raw(k: &JwkKey) -> Option<Self> {
        if k.key_use.as_deref().is_some_and(|u| u != "sig")
            || k.key_ops.as_ref().is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return None;
        }
        let material = match k.kty.as_str() {
            "RSA" => {
                let (n_raw, e_raw) = (B64URL.decode(k.n.as_deref()?).ok()?, B64URL.decode(k.e.as_deref()?).ok()?);
                let (n, e) = (trim_leading_zeros(&n_raw), trim_leading_zeros(&e_raw));
                if n.is_empty() || e.is_empty() { return None; }
                ParsedJwkMaterial::Rsa { n: n.to_vec(), e: e.to_vec() }
            }
            "EC" => {
                let (x, y) = (B64URL.decode(k.x.as_deref()?).ok()?, B64URL.decode(k.y.as_deref()?).ok()?);
                match k.crv.as_deref()? {
                    "P-256" => ParsedJwkMaterial::EcP256(encode_ec_point::<65, 32>(&x, &y)?),
                    "P-384" => ParsedJwkMaterial::EcP384(encode_ec_point::<97, 48>(&x, &y)?),
                    _ => return None,
                }
            }
            "OKP" if k.crv.as_deref() == Some("Ed25519") => {
                ParsedJwkMaterial::Ed25519(B64URL.decode(k.x.as_deref()?).ok()?.try_into().ok()?)
            }
            _ => return None,
        };
        Some(Self { kid: k.kid.clone(), alg: k.alg.clone(), material })
    }

    fn matches_header(&self, h: &JoseHeader) -> bool {
        self.alg.as_deref().is_none_or(|a| a == h.alg)
            && h.kid.as_deref().is_none_or(|kid| self.kid.as_deref() == Some(kid))
            && matches!(
                (h.alg.as_str(), &self.material),
                ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", ParsedJwkMaterial::Rsa { .. })
                    | ("ES256", ParsedJwkMaterial::EcP256(_))
                    | ("ES384", ParsedJwkMaterial::EcP384(_))
                    | ("EdDSA", ParsedJwkMaterial::Ed25519(_))
            )
    }

    fn verify(&self, alg: &str, msg: &[u8], sig: &[u8]) -> bool {
        match (alg, &self.material) {
            ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", ParsedJwkMaterial::Rsa { n, e }) => {
                let p: &ring::signature::RsaParameters = match alg {
                    "RS256" => &RSA_PKCS1_2048_8192_SHA256, "RS384" => &RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &RSA_PKCS1_2048_8192_SHA512, "PS256" => &RSA_PSS_2048_8192_SHA256,
                    "PS384" => &RSA_PSS_2048_8192_SHA384, "PS512" => &RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n: n.as_slice(), e: e.as_slice() }.verify(p, msg, sig).is_ok()
            }
            ("ES256", ParsedJwkMaterial::EcP256(pt)) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pt).verify(msg, sig).is_ok(),
            ("ES384", ParsedJwkMaterial::EcP384(pt)) => UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, pt).verify(msg, sig).is_ok(),
            ("EdDSA", ParsedJwkMaterial::Ed25519(pk)) => UnparsedPublicKey::new(&ED25519, pk).verify(msg, sig).is_ok(),
            _ => false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct JoseHeader { alg: String, #[serde(default)] kid: Option<String>, #[serde(default)] crit: Option<Vec<String>> }

#[derive(Deserialize)]
struct TokenEndpointResponse { #[serde(default)] id_token: Option<String>, #[serde(default)] access_token: Option<String> }

#[derive(Debug, Clone, Default)]
pub struct NormalizedUserClaims {
    pub sub: String, pub email: Option<String>, pub email_verified: Option<bool>,
    pub name: Option<String>, pub groups: Vec<String>,
}

struct HkdfLen(usize);
impl hkdf::KeyType for HkdfLen { fn len(&self) -> usize { self.0 } }

fn hkdf_derive_key(ikm: &[u8], info: &[u8]) -> Result<LessSafeKey> {
    let mut raw = Zeroizing::new([0u8; 32]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, HKDF_SALT).extract(ikm)
        .expand(&[info], HkdfLen(32)).map_err(|_| OrchError::internal("OIDC cookie HKDF expand failed"))?
        .fill(&mut *raw).map_err(|_| OrchError::internal("OIDC cookie HKDF fill failed"))?;
    UnboundKey::new(&AES_256_GCM, raw.as_slice()).map(LessSafeKey::new)
        .map_err(|_| OrchError::internal("OIDC AEAD key init failed"))
}

struct CookieCipher { rng: SystemRandom, tx_key: LessSafeKey, session_key: LessSafeKey }

impl CookieCipher {
    fn from_secret(secret: &[u8]) -> Result<Self> {
        if secret.len() < 16 {
            return Err(OrchError::bad_request("OIDC cookie signing/encryption secret must be at least 16 bytes"));
        }
        Ok(Self {
            rng: SystemRandom::new(),
            tx_key: hkdf_derive_key(secret, HKDF_INFO_TX)?,
            session_key: hkdf_derive_key(secret, HKDF_INFO_SESSION)?,
        })
    }

    fn seal<T: Serialize>(&self, key: &LessSafeKey, aad: &[u8], payload: &T) -> Result<String> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| OrchError::internal("CSPRNG failed generating cookie nonce"))?;
        let mut buf = Zeroizing::new(Vec::with_capacity(256));
        buf.extend_from_slice(&nonce);
        serde_json::to_writer(&mut *buf, payload)?;
        let tag = key
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf[NONCE_LEN..])
            .map_err(|_| OrchError::internal("OIDC cookie AEAD seal failed"))?;
        buf.extend_from_slice(tag.as_ref());
        let encoded = B64URL.encode(buf.as_slice());
        if encoded.len() > OIDC_MAX_COOKIE_BYTES {
            return Err(OrchError::internal("OIDC cookie exceeds 4096-byte browser limit"));
        }
        Ok(encoded)
    }

    fn open<T: DeserializeOwned>(&self, key: &LessSafeKey, aad: &[u8], raw: &str, label: &str) -> Result<T> {
        if raw.is_empty() || raw.len() > OIDC_MAX_COOKIE_BYTES {
            return Err(OrchError::unauthorized(format!("malformed {label}")));
        }
        let mut decoded = Zeroizing::new(
            B64URL.decode(raw).map_err(|_| OrchError::unauthorized(format!("invalid {label} encoding")))?,
        );
        if decoded.len() <= NONCE_LEN + AEAD_TAG_LEN {
            return Err(OrchError::unauthorized(format!("truncated {label}")));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&decoded[..NONCE_LEN]);
        let plain = key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut decoded[NONCE_LEN..])
            .map_err(|_| OrchError::unauthorized(format!("invalid or tampered {label}")))?;
        serde_json::from_slice(plain).map_err(|_| OrchError::unauthorized(format!("corrupted {label} payload")))
    }

    fn random_b64url(&self, byte_len: usize) -> Result<String> {
        let mut buf = Zeroizing::new(vec![0u8; byte_len]);
        self.rng.fill(&mut buf).map_err(|_| OrchError::internal("CSPRNG failed generating OIDC random bytes"))?;
        Ok(B64URL.encode(buf.as_slice()))
    }
}

pub struct OidcManager {
    cfg: OidcConfig,
    scopes_joined: String,
    rbac: CompiledRbac,
    expected_redirect_origin: Option<String>,
    client_secret: RwLock<Option<Zeroizing<String>>>,
    cipher: CookieCipher,
    agent: ureq::Agent,
    discovery: TtlCache<Arc<DiscoveryDocument>>,
    jwks: TtlCache<Arc<[ParsedJwk]>>,
    revoked_sids: Mutex<HashMap<String, i64>>,
}

impl std::fmt::Debug for OidcManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcManager")
            .field("issuer_url", &self.cfg.issuer_url).field("client_id", &self.cfg.client_id)
            .field("redirect_url", &self.cfg.redirect_url).field("disable_token_login", &self.cfg.disable_token_login)
            .finish()
    }
}

impl OidcManager {
    pub fn new(mut cfg: OidcConfig, cookie_secret: &[u8], listen_is_loopback: bool) -> Result<Self> {
        cfg.issuer_url = normalize_oidc_url(&cfg.issuer_url, "OIDC issuer URL", cfg.allow_insecure_http)?;
        cfg.client_id = cfg.client_id.trim().to_string();
        if cfg.client_id.is_empty() || cfg.client_id.chars().any(char::is_control) {
            return Err(OrchError::bad_request("--oidc-client-id cannot be empty or contain control characters"));
        }
        cfg.client_secret = normalize_optional_secret(cfg.client_secret.take());
        let dn = clean_text(&cfg.display_name, 48);
        cfg.display_name = if dn.is_empty() { "OIDC".into() } else { dn };
        if !(MIN_OIDC_SESSION_TTL_SECS..=MAX_OIDC_SESSION_TTL_SECS).contains(&cfg.session_ttl_secs) {
            return Err(OrchError::bad_request(format!(
                "--oidc-session-ttl-secs ({}) must be between {MIN_OIDC_SESSION_TTL_SECS} and {MAX_OIDC_SESSION_TTL_SECS}",
                cfg.session_ttl_secs
            )));
        }

        let (mut scopes, mut seen) = (Vec::new(), BTreeSet::new());
        for raw in cfg.scopes.drain(..) {
            for part in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                let s = part.trim();
                if !s.is_empty() && seen.insert(s.to_string()) { scopes.push(s.to_string()); }
            }
        }
        if !seen.contains("openid") { scopes.insert(0, "openid".into()); }
        let scopes_joined = scopes.join(" ");
        cfg.scopes = scopes;

        let expected_redirect_origin = if let Some(ref raw_redir) = cfg.redirect_url {
            let clean = normalize_oidc_url(raw_redir, "OIDC redirect URL", cfg.allow_insecure_http)?;
            let parsed = Url::parse(&clean)
                .map_err(|e| OrchError::bad_request(format!("invalid --oidc-redirect-url '{raw_redir}': {e}")))?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(OrchError::bad_request("--oidc-redirect-url must not contain query or fragment"));
            }
            let origin = format_url_origin(&parsed);
            cfg.redirect_url = Some(clean);
            Some(origin)
        } else if !listen_is_loopback {
            return Err(OrchError::bad_request("--oidc-redirect-url is required on non-loopback listeners"));
        } else {
            None
        };

        let rbac = CompiledRbac::compile(&cfg.rbac);
        if !rbac.has_explicit_rules() && rbac.default_role == OidcDefaultRole::Deny {
            return Err(OrchError::bad_request(
                "OIDC is enabled without any role mapping; configure --oidc-admin-groups / --oidc-viewer-groups / --oidc-admin-emails / --oidc-admin-subjects, or explicitly set --oidc-default-role=viewer|admin",
            ));
        }

        let cipher = CookieCipher::from_secret(cookie_secret)?;
        let agent = build_oidc_http_agent(cfg.ca_cert.as_deref())?;
        let client_secret = RwLock::new(cfg.client_secret.clone());
        Ok(Self {
            cfg, scopes_joined, rbac, expected_redirect_origin, client_secret, cipher, agent,
            discovery: TtlCache::new(OIDC_DISCOVERY_TTL, None),
            jwks: TtlCache::new(OIDC_JWKS_TTL, Some(OIDC_JWKS_REFRESH_COOLDOWN)),
            revoked_sids: Mutex::new(HashMap::new()),
        })
    }

    pub fn update_client_secret(&self, secret: Option<Zeroizing<String>>) {
        let Some(norm) = normalize_optional_secret(secret) else {
            return;
        };
        *self.client_secret.write().unwrap_or_else(|e| e.into_inner()) = Some(norm);
    }

    /// Records a revoked session ID (`sid`) until its cookie expiry so logged-out cookies cannot be replayed.
    pub fn revoke_session(&self, sid: &str, exp_unix: i64) {
        if sid.is_empty() { return; }
        let now = Utc::now().timestamp();
        if exp_unix < now { return; }
        let mut map = self.revoked_sids.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp >= now);
        if map.len() >= OIDC_MAX_REVOKED_SIDS
            && let Some(oldest) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(sid.to_string(), exp_unix);
    }

    pub fn load_revoked_sids(&self, entries: impl IntoIterator<Item = (String, i64)>) {
        let now = Utc::now().timestamp();
        let mut map = self.revoked_sids.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, exp| *exp >= now);
        for (sid, exp) in entries {
            if !sid.is_empty() && exp >= now {
                if map.len() >= OIDC_MAX_REVOKED_SIDS
                    && let Some(oldest) = map.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
                map.insert(sid, exp);
            }
        }
    }

    pub fn is_session_revoked(&self, sid: &str) -> bool {
        let now = Utc::now().timestamp();
        let mut map = self.revoked_sids.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(sid).copied() {
            Some(exp) if exp >= now => true,
            Some(_) => { map.remove(sid); false }
            None => false,
        }
    }
    pub fn disable_token_login(&self) -> bool { self.cfg.disable_token_login }
    pub fn expected_redirect_origin(&self) -> Option<&str> { self.expected_redirect_origin.as_deref() }
    pub fn bootstrap_info(&self) -> OidcBootstrapInfo {
        OidcBootstrapInfo { enabled: true, display_name: self.cfg.display_name.clone(), login_path: OIDC_LOGIN_PATH.into() }
    }
    pub fn warm_discovery(&self) -> Result<()> {
        let doc = self.get_discovery(true)?;
        // Populate JWKS without triggering the forced-refresh cooldown so an immediate key rotation still refreshes.
        let _ = self.get_jwks(&doc.jwks_uri, false)?;
        Ok(())
    }

    pub fn begin_login(&self, headers: &HeaderMap, return_to: Option<&str>) -> Result<(String, String)> {
        let doc = self.get_discovery(false)?;
        let redirect_uri = self.resolve_redirect_uri(headers)?;
        let (state, nonce, code_verifier) = (self.cipher.random_b64url(32)?, self.cipher.random_b64url(32)?, self.cipher.random_b64url(32)?);
        let code_challenge = B64URL.encode(Sha256::digest(code_verifier.as_bytes()));
        let tx = TxCookiePayload {
            v: SESSION_COOKIE_VERSION, state: state.clone(), nonce: nonce.clone(), code_verifier,
            redirect_uri: redirect_uri.clone(), return_to: sanitize_return_to(return_to),
            exp: Utc::now().timestamp() + OIDC_TX_TTL_SECS as i64,
        };
        let sealed = self.cipher.seal(&self.cipher.tx_key, AAD_TX, &tx)?;
        let set_tx_cookie = format_set_cookie(OIDC_TX_COOKIE_NAME, &sealed, "/v1/auth/oidc", OIDC_TX_TTL_SECS, self.is_cookie_secure(headers));
        let mut auth_url = Url::parse(&doc.authorization_endpoint)
            .map_err(|e| OrchError::internal(format!("invalid OIDC authorization_endpoint: {e}")))?;
        auth_url.query_pairs_mut()
            .append_pair("response_type", "code").append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &redirect_uri).append_pair("scope", &self.scopes_joined)
            .append_pair("state", &state).append_pair("nonce", &nonce)
            .append_pair("code_challenge", &code_challenge).append_pair("code_challenge_method", "S256");
        Ok((auth_url.into(), set_tx_cookie))
    }

    pub fn clear_tx_cookie(&self, headers: &HeaderMap) -> String {
        format_set_cookie(OIDC_TX_COOKIE_NAME, "", "/v1/auth/oidc", 0, self.is_cookie_secure(headers))
    }

    pub fn complete_callback(
        &self, headers: &HeaderMap, code: Option<&str>, state: Option<&str>, provider_error: Option<&str>,
    ) -> std::result::Result<(SessionCookiePayload, String, String, String), OidcCallbackFailure> {
        let secure = self.is_cookie_secure(headers);
        let clear_tx_cookie = format_set_cookie(OIDC_TX_COOKIE_NAME, "", "/v1/auth/oidc", 0, secure);
        let fail = |code: OidcCallbackErrorCode, actor: Option<String>, detail: &str| OidcCallbackFailure {
            code, actor, detail: detail.to_string(), clear_tx_cookie: clear_tx_cookie.clone(),
        };

        if let Some(err) = provider_error.filter(|s| !s.trim().is_empty()) {
            return Err(fail(OidcCallbackErrorCode::ProviderError, None, &format!("IdP returned error={}", clean_text(err, 120))));
        }
        let code = code.map(str::trim).filter(|s| !s.is_empty() && s.len() <= 4096)
            .ok_or_else(|| fail(OidcCallbackErrorCode::StateInvalid, None, "missing or invalid OIDC authorization code"))?;
        let state = state.map(str::trim).filter(|s| !s.is_empty() && s.len() <= 512)
            .ok_or_else(|| fail(OidcCallbackErrorCode::StateInvalid, None, "missing or invalid OIDC state parameter"))?;
        let raw_tx = extract_cookie(headers, OIDC_TX_COOKIE_NAME)
            .ok_or_else(|| fail(OidcCallbackErrorCode::StateInvalid, None, "missing OIDC login transaction cookie"))?;
        let tx: TxCookiePayload = self.cipher.open(&self.cipher.tx_key, AAD_TX, raw_tx, "OIDC transaction cookie")
            .map_err(|e| fail(OidcCallbackErrorCode::StateInvalid, None, &e.message))?;
        if tx.v != SESSION_COOKIE_VERSION || Utc::now().timestamp() > tx.exp {
            return Err(fail(OidcCallbackErrorCode::StateInvalid, None, "OIDC login transaction expired"));
        }
        if !rsandbox::crypto::constant_time_eq(state.as_bytes(), tx.state.as_bytes()) {
            return Err(fail(OidcCallbackErrorCode::StateInvalid, None, "OIDC state mismatch"));
        }

        let doc = self.get_discovery(false).map_err(|e| fail(OidcCallbackErrorCode::TokenExchangeFailed, None, &e.message))?;
        let tok_resp = self.exchange_code(&doc, code, &tx.redirect_uri, &tx.code_verifier)
            .map_err(|e| fail(OidcCallbackErrorCode::TokenExchangeFailed, None, &e.message))?;
        let id_token = Zeroizing::new(tok_resp.id_token.ok_or_else(|| {
            fail(OidcCallbackErrorCode::IdTokenInvalid, None, "OIDC token endpoint response missing id_token")
        })?);
        let access_token = tok_resp.access_token.map(Zeroizing::new);

        let id_claims = self.verify_id_token(&doc, &id_token, &tx.nonce)
            .map_err(|e| fail(OidcCallbackErrorCode::IdTokenInvalid, None, &e.message))?;
        let mut user = extract_normalized_claims(&id_claims, &self.rbac.groups_claim)
            .map_err(|e| fail(OidcCallbackErrorCode::IdTokenInvalid, None, &e.message))?;

        let should_fetch_userinfo = match self.cfg.fetch_userinfo {
            OidcUserInfoMode::Always => true,
            OidcUserInfoMode::Never => false,
            OidcUserInfoMode::Auto => user.email.is_none() || user.name.is_none() || (self.rbac.needs_groups() && user.groups.is_empty()),
        };
        if should_fetch_userinfo {
            match (doc.userinfo_endpoint.as_deref(), access_token.as_deref()) {
                (Some(ui_url), Some(at)) => match self.http_get_json::<Value>(ui_url, Some(at), "OIDC UserInfo") {
                    Ok(ui_json) => {
                        if json_trimmed_str(&ui_json, "sub").unwrap_or("") != user.sub {
                            return Err(fail(
                                OidcCallbackErrorCode::IdTokenInvalid,
                                Some(format_oidc_actor(None, &user.sub)),
                                "OIDC UserInfo sub mismatch with ID Token sub",
                            ));
                        }
                        merge_userinfo_claims(&mut user, &ui_json, &self.rbac.groups_claim);
                    }
                    Err(e) if self.cfg.fetch_userinfo == OidcUserInfoMode::Always => {
                        return Err(fail(
                            OidcCallbackErrorCode::TokenExchangeFailed,
                            Some(format_oidc_actor(user.email.as_deref(), &user.sub)),
                            &format!("OIDC UserInfo fetch failed (fetch_userinfo=always): {}", e.message),
                        ));
                    }
                    Err(e) => tracing::warn!(error = %e, "OIDC UserInfo fetch failed; proceeding with ID Token claims"),
                },
                _ if self.cfg.fetch_userinfo == OidcUserInfoMode::Always => {
                    return Err(fail(
                        OidcCallbackErrorCode::TokenExchangeFailed,
                        Some(format_oidc_actor(user.email.as_deref(), &user.sub)),
                        "OIDC UserInfo required (fetch_userinfo=always) but userinfo_endpoint or access_token is missing",
                    ));
                }
                _ => {}
            }
        }

        let actor_hint = format_oidc_actor(user.email.as_deref(), &user.sub);
        let role = self.resolve_role(&user).map_err(|e| fail(OidcCallbackErrorCode::RoleDenied, Some(actor_hint.clone()), &e.message))?;
        let sid = rsandbox::crypto::random_token_hex(16)
            .map_err(|e| fail(OidcCallbackErrorCode::TokenExchangeFailed, Some(actor_hint), &e.message))?;
        let iat = Utc::now().timestamp();
        let session = SessionCookiePayload {
            v: SESSION_COOKIE_VERSION, sid, sub: clean_text(&user.sub, 256), iss: self.cfg.issuer_url.clone(),
            email: user.email.map(|e| clean_text(&e, 256)), name: user.name.map(|n| clean_text(&n, 128)),
            role, iat, exp: iat + self.cfg.session_ttl_secs as i64,
        };
        let sealed = self.cipher.seal(&self.cipher.session_key, AAD_SESSION, &session)
            .map_err(|e| fail(OidcCallbackErrorCode::TokenExchangeFailed, Some(session.actor_id()), &e.message))?;
        let set_session_cookie = format_set_cookie(OIDC_SESSION_COOKIE_NAME, &sealed, "/", self.cfg.session_ttl_secs, secure);
        Ok((session, sanitize_return_to(Some(&tx.return_to)), set_session_cookie, clear_tx_cookie))
    }

    pub fn verify_session_cookie(&self, headers: &HeaderMap) -> Result<Option<SessionCookiePayload>> {
        let Some(raw) = extract_cookie(headers, OIDC_SESSION_COOKIE_NAME) else { return Ok(None); };
        let session: SessionCookiePayload = self.cipher.open(&self.cipher.session_key, AAD_SESSION, raw, "console session cookie")?;
        if session.v != SESSION_COOKIE_VERSION { return Err(OrchError::unauthorized("unsupported console session version")); }
        if session.iss != self.cfg.issuer_url { return Err(OrchError::unauthorized("console session issuer mismatch")); }
        if Utc::now().timestamp() > session.exp { return Err(OrchError::unauthorized("console session expired")); }
        if session.sub.trim().is_empty() { return Err(OrchError::unauthorized("console session missing subject")); }
        if self.is_session_revoked(&session.sid) { return Err(OrchError::unauthorized("console session has been revoked")); }
        Ok(Some(session))
    }

    /// Uses cached discovery immediately without blocking on network I/O when warm.
    pub fn build_logout(&self, headers: &HeaderMap) -> (String, Option<String>) {
        let clear = format_set_cookie(OIDC_SESSION_COOKIE_NAME, "", "/", 0, self.is_cookie_secure(headers));
        if !self.cfg.end_session_logout { return (clear, None); }
        let doc = self.discovery.cached_stale().or_else(|| self.get_discovery(false).ok());
        let logout_url = doc.and_then(|d| d.end_session_endpoint.clone()).and_then(|ep| {
            let mut u = Url::parse(&ep).ok()?;
            u.query_pairs_mut().append_pair("client_id", &self.cfg.client_id);
            if let Ok(post_logout) = self.resolve_post_logout_uri(headers) {
                u.query_pairs_mut().append_pair("post_logout_redirect_uri", &post_logout);
            }
            Some(u.into())
        });
        (clear, logout_url)
    }

    pub fn validate_cookie_csrf(&self, method: &Method, headers: &HeaderMap) -> Result<()> {
        let is_safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
        if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok()).map(str::trim) {
            let disallowed = if is_safe { sfs.eq_ignore_ascii_case("cross-site") }
                else { !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") };
            if disallowed {
                return Err(OrchError::forbidden(format!("cookie-authenticated request rejected for Sec-Fetch-Site '{sfs}'")));
            }
        }
        validate_same_origin_headers(headers, self.expected_redirect_origin.as_deref(), false)?;
        if !is_safe && headers.get(OIDC_CSRF_HEADER).and_then(|v| v.to_str().ok()).map(str::trim) != Some("1") {
            return Err(OrchError::forbidden("missing required X-Rsandbox-Csrf header for cookie-authenticated request"));
        }
        Ok(())
    }

    pub fn resolve_role(&self, user: &NormalizedUserClaims) -> Result<ConsoleRole> {
        let email_usable = user.email.as_deref().and_then(|e| {
            let norm = e.trim().to_ascii_lowercase();
            (!norm.is_empty() && user.email_verified != Some(false)
                && (!self.rbac.require_email_verified || user.email_verified == Some(true))).then_some(norm)
        });
        if !self.rbac.allowed_email_domains.is_empty() {
            let ok = email_usable.as_deref()
                .and_then(|e| e.rsplit_once('@').map(|(_, d)| d))
                .is_some_and(|d| self.rbac.allowed_email_domains.contains(d));
            if !ok { return Err(OrchError::forbidden("OIDC user email domain is not in --oidc-allowed-email-domains")); }
        }
        if self.rbac.admin.matches(user, email_usable.as_deref()) { return Ok(ConsoleRole::Admin); }
        if self.rbac.viewer.matches(user, email_usable.as_deref()) { return Ok(ConsoleRole::Viewer); }
        match self.rbac.default_role {
            OidcDefaultRole::Admin => Ok(ConsoleRole::Admin),
            OidcDefaultRole::Viewer => Ok(ConsoleRole::Viewer),
            OidcDefaultRole::Deny => Err(OrchError::forbidden("OIDC user is not authorized by any admin or viewer role rule")),
        }
    }

    fn is_cookie_secure(&self, headers: &HeaderMap) -> bool {
        match self.cfg.cookie_secure {
            OidcCookieSecure::Always => true,
            OidcCookieSecure::Never => false,
            OidcCookieSecure::Auto => match self.cfg.redirect_url.as_deref() {
                Some(u) => u.starts_with("https://"),
                None => headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok())
                    .and_then(|s| s.split(',').next()).map(str::trim)
                    .is_some_and(|p| p.eq_ignore_ascii_case("https")),
            },
        }
    }

    fn resolve_redirect_uri(&self, headers: &HeaderMap) -> Result<String> {
        if let Some(ref explicit) = self.cfg.redirect_url { return Ok(explicit.clone()); }
        let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim)
            .filter(|h| is_loopback_authority(h))
            .ok_or_else(|| OrchError::bad_request("cannot auto-derive OIDC redirect URI without a loopback Host header; configure --oidc-redirect-url"))?;
        Ok(format!("{}://{host}{OIDC_CALLBACK_PATH}", if self.is_cookie_secure(headers) { "https" } else { "http" }))
    }

    fn resolve_post_logout_uri(&self, headers: &HeaderMap) -> Result<String> {
        if let Some(ref origin) = self.expected_redirect_origin { return Ok(format!("{origin}/ui/")); }
        let parsed = Url::parse(&self.resolve_redirect_uri(headers)?).map_err(|_| OrchError::bad_request("invalid redirect URI"))?;
        Ok(format!("{}/ui/", format_url_origin(&parsed)))
    }

    fn get_discovery(&self, force: bool) -> Result<Arc<DiscoveryDocument>> {
        self.discovery.get_or_refresh(force, || {
            let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer_url);
            let mut doc: DiscoveryDocument = self.http_get_json(&url, None, "OIDC discovery")?;
            let doc_issuer = doc.issuer.trim().trim_end_matches('/').to_string();
            if doc_issuer != self.cfg.issuer_url {
                return Err(OrchError::new(
                    OrchErrorCode::UpstreamError,
                    format!("OIDC discovery issuer '{}' does not match configured issuer '{}'", doc.issuer, self.cfg.issuer_url),
                ));
            }
            doc.issuer = doc_issuer;
            let allow_http = self.cfg.allow_insecure_http;
            doc.authorization_endpoint = normalize_oidc_url(&doc.authorization_endpoint, "OIDC authorization_endpoint", allow_http)?;
            doc.token_endpoint = normalize_oidc_url(&doc.token_endpoint, "OIDC token_endpoint", allow_http)?;
            doc.jwks_uri = normalize_oidc_url(&doc.jwks_uri, "OIDC jwks_uri", allow_http)?;
            if let Some(ref ui) = doc.userinfo_endpoint {
                doc.userinfo_endpoint = Some(normalize_oidc_url(ui, "OIDC userinfo_endpoint", allow_http)?);
            }
            if let Some(ref end) = doc.end_session_endpoint {
                doc.end_session_endpoint = Some(normalize_oidc_url(end, "OIDC end_session_endpoint", allow_http)?);
            }
            Ok(Arc::new(doc))
        }).map(|(doc, _, _)| doc)
    }

    fn get_jwks(&self, jwks_uri: &str, force: bool) -> Result<(Arc<[ParsedJwk]>, bool, u64)> {
        self.jwks.get_or_refresh(force, || {
            let doc: JwksDocument = self.http_get_json(jwks_uri, None, "OIDC JWKS")?;
            Ok(doc.keys.iter().filter_map(ParsedJwk::from_raw).take(OIDC_MAX_JWKS_KEYS).collect::<Vec<_>>().into())
        })
    }

    fn exchange_code(&self, doc: &DiscoveryDocument, code: &str, redirect_uri: &str, code_verifier: &str) -> Result<TokenEndpointResponse> {
        let secret_opt = self.client_secret.read().unwrap_or_else(|e| e.into_inner()).clone();
        let m = &doc.token_endpoint_auth_methods_supported;
        let use_post = secret_opt.is_some() && !m.is_empty() && !m.iter().any(|x| x == "client_secret_basic") && m.iter().any(|x| x == "client_secret_post");
        let mut form = vec![("grant_type", "authorization_code"), ("code", code), ("redirect_uri", redirect_uri), ("code_verifier", code_verifier)];
        if secret_opt.is_none() || use_post { form.push(("client_id", &self.cfg.client_id)); }
        if use_post && let Some(ref sec) = secret_opt { form.push(("client_secret", sec.as_str())); }
        let body = Zeroizing::new(serde_urlencoded::to_string(&form).map_err(|e| OrchError::internal(format!("failed encoding OIDC token request: {e}")))?);
        let mut req = self.agent.post(&doc.token_endpoint).set("Accept", "application/json").set("Content-Type", "application/x-www-form-urlencoded");
        if !use_post && let Some(ref sec) = secret_opt {
            // RFC 6749 §2.3.1: URL-encode client_id and client_secret before Basic Base64.
            let enc_id: String = url::form_urlencoded::byte_serialize(self.cfg.client_id.as_bytes()).collect();
            let enc_sec = Zeroizing::new(url::form_urlencoded::byte_serialize(sec.as_bytes()).collect::<String>());
            let raw_pair = Zeroizing::new(format!("{enc_id}:{}", enc_sec.as_str()));
            let basic = Zeroizing::new(B64_STD.encode(raw_pair.as_bytes()));
            req = req.set("Authorization", &format!("Basic {}", basic.as_str()));
        }
        send_oidc_json(req.send_string(body.as_str()), &doc.token_endpoint, "OIDC token endpoint")
    }

    fn http_get_json<T: DeserializeOwned>(&self, url: &str, bearer: Option<&str>, label: &str) -> Result<T> {
        let mut req = self.agent.get(url).set("Accept", "application/json");
        if let Some(tok) = bearer { req = req.set("Authorization", &format!("Bearer {tok}")); }
        send_oidc_json(req.call(), url, label)
    }

    fn verify_id_token(&self, doc: &DiscoveryDocument, jwt: &str, expected_nonce: &str) -> Result<Value> {
        let parsed = parse_jws_compact(jwt)?;
        let (keys, _, gen1) = self.get_jwks(&doc.jwks_uri, false)?;
        if let Err(first_err) = verify_jws_with_keys(&parsed.header, parsed.signing_input, &parsed.signature, &keys) {
            let (refreshed, did_refresh, gen2) = self.get_jwks(&doc.jwks_uri, true)?;
            // Retry against `refreshed` whenever either we performed the refresh OR a concurrent caller
            // already rotated the JWKS cache (`gen2 != gen1`) while we waited on `refresh_lock`.
            if !did_refresh && gen2 == gen1 { return Err(first_err); }
            verify_jws_with_keys(&parsed.header, parsed.signing_input, &parsed.signature, &refreshed)?;
        }
        let claims: Value = serde_json::from_slice(&parsed.payload)
            .map_err(|_| OrchError::unauthorized("invalid OIDC ID Token payload JSON"))?;
        validate_id_token_claims(&claims, &self.cfg.issuer_url, &self.cfg.client_id, expected_nonce, Utc::now().timestamp())?;
        Ok(claims)
    }
}

// ---------------- Pure Helpers (HTTP, JWS, Claims, Cookies, URLs, Origin/CSRF) ----------------

fn send_oidc_json<T: DeserializeOwned>(res: std::result::Result<ureq::Response, ureq::Error>, url: &str, label: &str) -> Result<T> {
    let resp = match res {
        Ok(r) => r,
        Err(ureq::Error::Status(status, _)) => return Err(OrchError::new(OrchErrorCode::UpstreamError, format!("{label} returned HTTP {status}"))),
        Err(ureq::Error::Transport(e)) => return Err(OrchError::new(OrchErrorCode::UpstreamError, format!("{label} transport error: {e}"))),
    };
    let bytes = Zeroizing::new(read_ureq_body_bounded(resp, OIDC_MAX_RESPONSE_BYTES, url)?);
    serde_json::from_slice(&bytes).map_err(|e| OrchError::new(OrchErrorCode::UpstreamError, format!("invalid {label} JSON: {e}")))
}

struct ParsedJws<'a> { header: JoseHeader, signing_input: &'a [u8], payload: Vec<u8>, signature: Vec<u8> }

fn parse_jws_compact(jwt: &str) -> Result<ParsedJws<'_>> {
    if jwt.is_empty() || jwt.len() > OIDC_MAX_JWT_BYTES || jwt.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(OrchError::unauthorized("malformed OIDC ID Token"));
    }
    let mut parts = jwt.split('.');
    let (Some(hdr_b64), Some(pay_b64), Some(sig_b64), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(OrchError::unauthorized("OIDC ID Token must have exactly 3 JWS segments"));
    };
    let hdr_bytes = B64URL.decode(hdr_b64).map_err(|_| OrchError::unauthorized("invalid OIDC ID Token header encoding"))?;
    let header: JoseHeader = serde_json::from_slice(&hdr_bytes).map_err(|_| OrchError::unauthorized("invalid OIDC ID Token JOSE header"))?;
    if header.alg.eq_ignore_ascii_case("none") || header.alg.starts_with("HS") {
        return Err(OrchError::unauthorized(format!("disallowed OIDC ID Token algorithm '{}'", header.alg)));
    }
    if !matches!(header.alg.as_str(), "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" | "ES256" | "ES384" | "EdDSA") {
        return Err(OrchError::unauthorized(format!("unsupported OIDC ID Token algorithm '{}'", header.alg)));
    }
    if header.crit.as_ref().is_some_and(|c| !c.is_empty()) {
        return Err(OrchError::unauthorized("unsupported critical JOSE header parameter"));
    }
    Ok(ParsedJws {
        header,
        signing_input: &jwt.as_bytes()[..hdr_b64.len() + 1 + pay_b64.len()],
        payload: B64URL.decode(pay_b64).map_err(|_| OrchError::unauthorized("invalid OIDC ID Token payload encoding"))?,
        signature: B64URL.decode(sig_b64).map_err(|_| OrchError::unauthorized("invalid OIDC ID Token signature encoding"))?,
    })
}

fn verify_jws_with_keys(header: &JoseHeader, signing_input: &[u8], sig: &[u8], keys: &[ParsedJwk]) -> Result<()> {
    let mut matched = false;
    for jwk in keys.iter().filter(|k| k.matches_header(header)) {
        matched = true;
        if jwk.verify(&header.alg, signing_input, sig) { return Ok(()); }
    }
    Err(OrchError::unauthorized(if matched { "OIDC ID Token signature verification failed" } else { "no matching JWK found for OIDC ID Token" }))
}

fn encode_ec_point<const TOTAL: usize, const COORD: usize>(x: &[u8], y: &[u8]) -> Option<[u8; TOTAL]> {
    debug_assert_eq!(TOTAL, 1 + COORD * 2);
    if x.is_empty() || y.is_empty() || x.len() > COORD || y.len() > COORD { return None; }
    let mut pt = [0u8; TOTAL];
    pt[0] = 0x04;
    pt[1 + COORD - x.len()..1 + COORD].copy_from_slice(x);
    pt[1 + 2 * COORD - y.len()..].copy_from_slice(y);
    Some(pt)
}

fn trim_leading_zeros(b: &[u8]) -> &[u8] { &b[b.iter().position(|&v| v != 0).unwrap_or(b.len())..] }

fn json_numeric_date(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
        .or_else(|| v.as_f64().filter(|f| f.is_finite() && *f >= (i64::MIN as f64) && *f <= (i64::MAX as f64)).map(|f| f.trunc() as i64))
}

fn validate_id_token_claims(claims: &Value, expected_issuer: &str, expected_client_id: &str, expected_nonce: &str, now: i64) -> Result<()> {
    let obj = claims.as_object().ok_or_else(|| OrchError::unauthorized("OIDC ID Token payload must be a JSON object"))?;
    let iss = obj.get("iss").and_then(Value::as_str).map(|s| s.trim().trim_end_matches('/'))
        .ok_or_else(|| OrchError::unauthorized("OIDC ID Token missing iss"))?;
    if iss != expected_issuer { return Err(OrchError::unauthorized("OIDC ID Token issuer mismatch")); }
    if !obj.get("sub").and_then(Value::as_str).map(str::trim).is_some_and(|s| !s.is_empty() && s.len() <= 256) {
        return Err(OrchError::unauthorized("OIDC ID Token missing or invalid sub"));
    }
    let (aud_matches, multi_aud) = match obj.get("aud") {
        Some(Value::String(s)) => (s == expected_client_id, false),
        Some(Value::Array(arr)) => {
            if arr.is_empty() || arr.iter().any(|v| !v.is_string()) {
                return Err(OrchError::unauthorized("OIDC ID Token aud array must contain only strings"));
            }
            (arr.iter().any(|v| v.as_str() == Some(expected_client_id)), arr.len() > 1)
        }
        _ => (false, false),
    };
    if !aud_matches { return Err(OrchError::unauthorized("OIDC ID Token audience mismatch")); }
    match obj.get("azp") {
        None | Some(Value::Null) if multi_aud => return Err(OrchError::unauthorized("OIDC ID Token with multiple audiences must include matching azp")),
        None | Some(Value::Null) => {}
        Some(Value::String(azp)) if azp == expected_client_id => {}
        Some(_) => return Err(OrchError::unauthorized("OIDC ID Token azp mismatch or invalid")),
    }
    let exp = obj.get("exp").and_then(json_numeric_date).ok_or_else(|| OrchError::unauthorized("OIDC ID Token missing numeric exp"))?;
    if now > exp.saturating_add(OIDC_CLOCK_SKEW_SECS) { return Err(OrchError::unauthorized("OIDC ID Token expired")); }
    if let Some(v) = obj.get("nbf").filter(|v| !v.is_null()) {
        let nbf = json_numeric_date(v).ok_or_else(|| OrchError::unauthorized("OIDC ID Token invalid nbf claim"))?;
        if now.saturating_add(OIDC_CLOCK_SKEW_SECS) < nbf { return Err(OrchError::unauthorized("OIDC ID Token not yet valid (nbf)")); }
    }
    if let Some(v) = obj.get("iat").filter(|v| !v.is_null()) {
        let iat = json_numeric_date(v).ok_or_else(|| OrchError::unauthorized("OIDC ID Token invalid iat claim"))?;
        if iat > now.saturating_add(OIDC_CLOCK_SKEW_SECS) { return Err(OrchError::unauthorized("OIDC ID Token issued in the future (iat)")); }
    }
    let nonce = obj.get("nonce").and_then(Value::as_str).ok_or_else(|| OrchError::unauthorized("OIDC ID Token missing nonce"))?;
    if !rsandbox::crypto::constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(OrchError::unauthorized("OIDC ID Token nonce mismatch"));
    }
    Ok(())
}

fn json_trimmed_str<'a>(doc: &'a Value, key: &str) -> Option<&'a str> {
    doc.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
}
fn json_display_name(doc: &Value) -> Option<String> {
    json_trimmed_str(doc, "name").or_else(|| json_trimmed_str(doc, "preferred_username")).map(str::to_string)
}

fn extract_normalized_claims(claims: &Value, groups_claim: &str) -> Result<NormalizedUserClaims> {
    Ok(NormalizedUserClaims {
        sub: json_trimmed_str(claims, "sub").ok_or_else(|| OrchError::unauthorized("OIDC claims missing sub"))?.to_string(),
        email: json_trimmed_str(claims, "email").map(str::to_string),
        email_verified: claims.get("email_verified").and_then(Value::as_bool),
        name: json_display_name(claims),
        groups: extract_groups_from_json(claims, groups_claim),
    })
}

fn merge_userinfo_claims(target: &mut NormalizedUserClaims, ui: &Value, groups_claim: &str) {
    let (ui_email, ui_verified) = (json_trimmed_str(ui, "email"), ui.get("email_verified").and_then(Value::as_bool));
    if target.email.is_none() {
        if let Some(em) = ui_email {
            target.email = Some(em.to_string());
            target.email_verified = ui_verified;
        }
    } else if ui_email.is_none_or(|e| target.email.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(e)))
        && (ui_verified == Some(false) || target.email_verified.is_none())
    {
        target.email_verified = ui_verified.or(target.email_verified);
    }
    if target.name.is_none() { target.name = json_display_name(ui); }
    let extra = extract_groups_from_json(ui, groups_claim);
    if !extra.is_empty() {
        let mut merged: BTreeSet<String> = target.groups.iter().cloned().collect();
        merged.extend(extra);
        target.groups = merged.into_iter().collect();
    }
}

/// Resolves a top-level key (e.g. `groups` or `https://example.com/groups`) or nested JSON object (e.g. `realm_access.roles`).
pub fn extract_groups_from_json(doc: &Value, claim_path: &str) -> Vec<String> {
    let val = doc.get(claim_path).or_else(|| {
        let mut cur = doc;
        for seg in claim_path.split('.') {
            if seg.is_empty() { return None; }
            cur = cur.get(seg)?;
        }
        Some(cur)
    });
    let mut set = BTreeSet::new();
    match val {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) { set.insert(s.to_string()); }
            }
        }
        Some(Value::String(s)) if !s.trim().is_empty() => { set.insert(s.trim().to_string()); }
        _ => {}
    }
    set.into_iter().collect()
}

pub fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for part in raw.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') && k.trim() == name {
                let v = v.trim();
                if !v.is_empty() { return Some(v); }
            }
        }
    }
    None
}

fn format_set_cookie(name: &str, value: &str, path: &str, max_age: u64, secure: bool) -> String {
    format!("{name}={value}; HttpOnly; SameSite=Lax; Path={path}; Max-Age={max_age}{}", if secure { "; Secure" } else { "" })
}

pub fn sanitize_return_to(raw: Option<&str>) -> String {
    let Some(s) = raw.map(str::trim) else { return "/ui/".into(); };
    if s.is_empty() || s.len() > 512 || s.starts_with("//") || s.contains('\\') || s.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return "/ui/".into();
    }
    if s == "/ui" { "/ui/".into() } else if s.starts_with("/ui/") { s.into() } else { "/ui/".into() }
}

pub fn validate_same_origin_headers(headers: &HeaderMap, expected_origin: Option<&str>, allow_cross_port_loopback: bool) -> Result<()> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::trim);
    for origin_val in headers.get_all(header::ORIGIN) {
        let origin_str = origin_val.to_str().map_err(|_| OrchError::forbidden("invalid Origin header"))?;
        if !is_allowed_same_origin(origin_str, host, expected_origin, allow_cross_port_loopback) {
            return Err(OrchError::forbidden(format!("cross-origin request from '{origin_str}' is forbidden")));
        }
    }
    Ok(())
}

pub fn is_allowed_same_origin(origin: &str, host_header: Option<&str>, expected_origin: Option<&str>, allow_cross_port_loopback: bool) -> bool {
    let Ok(parsed) = Url::parse(origin) else { return false; };
    if !matches!(parsed.scheme(), "http" | "https") || !parsed.username().is_empty()
        || parsed.password().is_some() || parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some()
    {
        return false;
    }
    if let Some(exp) = expected_origin {
        return format_url_origin(&parsed).eq_ignore_ascii_case(exp);
    }
    let Some(host) = host_header.map(str::trim).filter(|h| !h.is_empty()) else { return false; };
    let origin_auth = format_url_authority(&parsed);
    let default_port = if parsed.scheme() == "https" { ":443" } else { ":80" };
    if origin_auth.eq_ignore_ascii_case(host.strip_suffix(default_port).unwrap_or(host)) {
        return true;
    }
    allow_cross_port_loopback && is_loopback_authority(&origin_auth) && is_loopback_authority(host)
}

pub fn extract_origin_authority(origin: &str) -> Option<&str> {
    let auth = origin.get(..7).filter(|p| p.eq_ignore_ascii_case("http://")).map(|_| &origin[7..])
        .or_else(|| origin.get(..8).filter(|p| p.eq_ignore_ascii_case("https://")).map(|_| &origin[8..]))?;
    (!auth.is_empty() && !auth.contains(['/', '?', '#', '@', '\\'])).then_some(auth)
}

pub fn is_loopback_authority(host_port: &str) -> bool {
    let t = host_port.trim();
    if t.is_empty() { return false; }
    let host = if let Some(rest) = t.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else { return false };
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) { return false; }
        h
    } else if let Some((h, port)) = t.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) { return false; }
        h
    } else {
        t
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn format_url_authority(u: &Url) -> String {
    let host = u.host_str().unwrap_or("");
    match u.port() { Some(p) => format!("{host}:{p}"), None => host.into() }
}
fn format_url_origin(u: &Url) -> String { format!("{}://{}", u.scheme(), format_url_authority(u)) }

fn normalize_oidc_url(raw: &str, label: &str, allow_insecure_http: bool) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(OrchError::bad_request(format!("invalid {label} '{raw}'")));
    }
    let parsed = Url::parse(trimmed).map_err(|e| OrchError::bad_request(format!("invalid {label} '{raw}': {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OrchError::bad_request(format!("{label} must not contain userinfo")));
    }
    if parsed.fragment().is_some() { return Err(OrchError::bad_request(format!("{label} must not contain fragment"))); }
    let host = parsed.host_str().ok_or_else(|| OrchError::bad_request(format!("{label} missing host")))?;
    match parsed.scheme() {
        "https" => {}
        "http" if is_loopback_authority(host) || allow_insecure_http => {}
        "http" => return Err(OrchError::bad_request(format!("{label} must use https:// (pass --oidc-allow-insecure-http only for trusted internal/dev IdPs)"))),
        other => return Err(OrchError::bad_request(format!("{label} has unsupported scheme '{other}'"))),
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn build_oidc_http_agent(ca_cert: Option<&Path>) -> Result<ureq::Agent> {
    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = ca_cert {
        let f = fs::File::open(ca_path).map_err(|e| OrchError::bad_request(format!("failed opening --oidc-ca-cert '{}': {e}", ca_path.display())))?;
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(f))
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| OrchError::bad_request(format!("failed parsing --oidc-ca-cert '{}': {e}", ca_path.display())))?;
        if certs.is_empty() {
            return Err(OrchError::bad_request(format!("no PEM certificates found in --oidc-ca-cert '{}'", ca_path.display())));
        }
        for c in certs {
            roots.add(c).map_err(|e| OrchError::bad_request(format!("invalid certificate in --oidc-ca-cert: {e}")))?;
        }
    } else {
        for c in rustls_native_certs::load_native_certs().certs { let _ = roots.add(c); }
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().map_err(|e| OrchError::internal(format!("OIDC TLS config error: {e}")))?
        .with_root_certificates(roots).with_no_client_auth();
    let timeout = Duration::from_secs(OIDC_HTTP_TIMEOUT_SECS);
    Ok(ureq::AgentBuilder::new()
        .timeout_connect(timeout).timeout_read(timeout).timeout_write(timeout)
        .redirects(0).try_proxy_from_env(true).max_idle_connections(16).max_idle_connections_per_host(8)
        .tls_config(Arc::new(tls_cfg)).build())
}

fn normalize_optional_secret(secret: Option<Zeroizing<String>>) -> Option<Zeroizing<String>> {
    secret.and_then(|s| (!s.trim().is_empty()).then(|| Zeroizing::new(s.trim().to_string())))
}
fn clean_text(raw: &str, max_chars: usize) -> String {
    raw.trim().chars().filter(|c| !c.is_control()).take(max_chars).collect()
}
fn format_oidc_actor(email: Option<&str>, sub: &str) -> String {
    let base = email.filter(|s| !s.trim().is_empty()).unwrap_or(sub);
    let clean = clean_text(&format!("oidc:{base}"), 128);
    if clean == "oidc:" || clean.is_empty() { "oidc:unknown".into() } else { clean }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
    use serde_json::json;

    #[test]
    fn cookie_cipher_domain_separation_and_tamper_rejection() {
        let cipher = CookieCipher::from_secret(b"super-secret-cluster-key-12345678").unwrap();
        let tx = TxCookiePayload {
            v: 1, state: "st_1".into(), nonce: "nn_1".into(), code_verifier: "cv_1".into(),
            redirect_uri: "http://127.0.0.1:8080/v1/auth/oidc/callback".into(),
            return_to: "/ui/sandboxes".into(), exp: Utc::now().timestamp() + 300,
        };
        let sealed_tx = cipher.seal(&cipher.tx_key, AAD_TX, &tx).unwrap();
        assert_eq!(cipher.open::<TxCookiePayload>(&cipher.tx_key, AAD_TX, &sealed_tx, "tx").unwrap().state, "st_1");
        assert!(cipher.open::<SessionCookiePayload>(&cipher.session_key, AAD_SESSION, &sealed_tx, "sess").is_err());
        assert!(cipher.open::<TxCookiePayload>(&cipher.tx_key, AAD_TX, &format!("{sealed_tx}A"), "tx").is_err());
    }

    #[test]
    fn return_to_blocks_open_redirects() {
        for (inp, exp) in [
            (Some("/ui/sandboxes/orch_1"), "/ui/sandboxes/orch_1"), (Some("/ui"), "/ui/"),
            (Some("//evil.com/phish"), "/ui/"), (Some("https://evil.com/ui/"), "/ui/"),
            (Some("/ui/\\evil"), "/ui/"), (Some("/v1/metrics"), "/ui/"), (None, "/ui/"),
        ] {
            assert_eq!(sanitize_return_to(inp), exp);
        }
    }

    #[test]
    fn same_origin_blocks_loopback_bypass_and_scheme_downgrade() {
        let exp = Some("https://rsandbox.example.com");
        assert!(is_allowed_same_origin("https://rsandbox.example.com", Some("rsandbox.example.com"), exp, false));
        assert!(is_allowed_same_origin("https://rsandbox.example.com:443", Some("rsandbox.example.com"), exp, false));
        assert!(!is_allowed_same_origin("http://rsandbox.example.com", Some("rsandbox.example.com"), exp, false));
        assert!(!is_allowed_same_origin("http://localhost:3000", Some("rsandbox.example.com"), exp, true));
        assert!(!is_allowed_same_origin("https://evil.example.com", Some("rsandbox.example.com"), exp, false));
        assert!(is_allowed_same_origin("http://127.0.0.1:8080", Some("127.0.0.1:8080"), None, false));
        assert!(!is_allowed_same_origin("http://localhost:3000", Some("127.0.0.1:8080"), None, false));
        assert!(is_allowed_same_origin("http://localhost:3000", Some("127.0.0.1:8080"), None, true));
        assert!(!is_allowed_same_origin("http://localhost:3000", Some("rsandbox.example.com"), None, true));
        assert!(is_allowed_same_origin("https://rsandbox.example.com", Some("rsandbox.example.com:443"), None, false));
    }

    #[test]
    fn jws_verifies_eddsa_and_es256_and_rejects_alg_none_hs256_and_non_verify_key_ops() {
        let rng = SystemRandom::new();
        let ed_kp = Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
        let ed_raw = JwkKey {
            kty: "OKP".into(), kid: Some("k-ed".into()), key_use: Some("sig".into()),
            key_ops: Some(vec!["verify".into()]), alg: Some("EdDSA".into()), crv: Some("Ed25519".into()),
            n: None, e: None, x: Some(B64URL.encode(ed_kp.public_key().as_ref())), y: None,
        };
        let ed_jwk = ParsedJwk::from_raw(&ed_raw).unwrap();
        let pay_b64 = B64URL.encode(br#"{"sub":"u1"}"#);
        let si = format!("{}.{pay_b64}", B64URL.encode(br#"{"alg":"EdDSA","kid":"k-ed"}"#));
        let jwt = format!("{si}.{}", B64URL.encode(ed_kp.sign(si.as_bytes()).as_ref()));
        let parsed = parse_jws_compact(&jwt).unwrap();
        assert!(verify_jws_with_keys(&parsed.header, parsed.signing_input, &parsed.signature, &[ed_jwk]).is_ok());
        assert!(ParsedJwk::from_raw(&JwkKey { key_ops: Some(vec!["encrypt".into()]), ..ed_raw }).is_none());

        let ec_kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap().as_ref(),
            &rng,
        ).unwrap();
        let pb = ec_kp.public_key().as_ref();
        let ec_jwk = ParsedJwk::from_raw(&JwkKey {
            kty: "EC".into(), kid: Some("k-ec".into()), key_use: Some("sig".into()), key_ops: None,
            alg: Some("ES256".into()), crv: Some("P-256".into()), n: None, e: None,
            x: Some(B64URL.encode(&pb[1..33])), y: Some(B64URL.encode(&pb[33..65])),
        }).unwrap();
        let si2 = format!("{}.{pay_b64}", B64URL.encode(br#"{"alg":"ES256","kid":"k-ec"}"#));
        let jwt2 = format!("{si2}.{}", B64URL.encode(ec_kp.sign(&rng, si2.as_bytes()).unwrap().as_ref()));
        let parsed2 = parse_jws_compact(&jwt2).unwrap();
        assert!(verify_jws_with_keys(&parsed2.header, parsed2.signing_input, &parsed2.signature, &[ec_jwk]).is_ok());
        assert!(parse_jws_compact(&format!("{}.{pay_b64}.", B64URL.encode(br#"{"alg":"none"}"#))).is_err());
        assert!(parse_jws_compact(&format!("{}.{pay_b64}.{}", B64URL.encode(br#"{"alg":"HS256"}"#), B64URL.encode(b"sig"))).is_err());
    }

    #[test]
    fn id_token_claims_handles_float_dates_and_rejects_malformed_azp_aud_nbf() {
        let now = 1_750_000_000i64;
        let ok_float = json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "client-1", "exp": (now + 300) as f64, "iat": (now - 10) as f64, "nonce": "n-1" });
        assert!(validate_id_token_claims(&ok_float, "https://idp.example.com", "client-1", "n-1", now).is_ok());
        for bad in [
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": [123, "client-1"], "azp": "client-1", "exp": now + 300, "nonce": "n-1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "client-1", "azp": 42, "exp": now + 300, "nonce": "n-1" }),
            json!({ "iss": "https://idp.example.com", "sub": "u-1", "aud": "client-1", "exp": now + 300, "nbf": "tomorrow", "nonce": "n-1" }),
        ] {
            assert!(validate_id_token_claims(&bad, "https://idp.example.com", "client-1", "n-1", now).is_err());
        }
    }

    #[test]
    fn userinfo_merge_prevents_cross_email_verified_spoofing() {
        let mut claims = NormalizedUserClaims { sub: "u-1".into(), email: Some("unverified@evil.com".into()), ..Default::default() };
        merge_userinfo_claims(&mut claims, &json!({ "sub": "u-1", "email": "verified@corp.com", "email_verified": true, "name": "Alice" }), "groups");
        assert_eq!(claims.email.as_deref(), Some("unverified@evil.com"));
        assert_eq!(claims.email_verified, None);
        assert_eq!(claims.name.as_deref(), Some("Alice"));
        claims.email_verified = Some(true);
        merge_userinfo_claims(&mut claims, &json!({ "sub": "u-1", "email": "UNVERIFIED@EVIL.COM", "email_verified": false }), "groups");
        assert_eq!(claims.email_verified, Some(false));
    }

    #[test]
    fn nested_groups_claim_and_rbac_resolution() {
        let doc = json!({ "sub": "u-1", "email": "alice@example.com", "email_verified": true, "realm_access": { "roles": ["platform-viewer", "platform-admin"] } });
        assert_eq!(extract_groups_from_json(&doc, "realm_access.roles"), vec!["platform-admin", "platform-viewer"]);
        let mgr = OidcManager::new(OidcConfig {
            issuer_url: "https://idp.example.com".into(), client_id: "rsandbox-ui".into(), client_secret: None,
            redirect_url: Some("https://console.example.com/v1/auth/oidc/callback".into()),
            scopes: vec!["openid".into(), "email".into()], display_name: "Keycloak".into(),
            disable_token_login: false, session_ttl_secs: 3600, cookie_secure: OidcCookieSecure::Auto,
            ca_cert: None, allow_insecure_http: false, fetch_userinfo: OidcUserInfoMode::Auto, end_session_logout: true,
            rbac: OidcRbacConfig {
                groups_claim: "realm_access.roles".into(), admin_groups: vec!["platform-admin".into()],
                viewer_groups: vec!["platform-viewer".into()], allowed_email_domains: vec!["example.com".into()],
                ..Default::default()
            },
        }, b"0123456789abcdef0123456789abcdef", false).unwrap();

        assert_eq!(mgr.resolve_role(&extract_normalized_claims(&doc, "realm_access.roles").unwrap()).unwrap(), ConsoleRole::Admin);
        assert_eq!(mgr.resolve_role(&NormalizedUserClaims { sub: "u-2".into(), email: Some("bob@example.com".into()), email_verified: Some(true), name: None, groups: vec!["platform-viewer".into()] }).unwrap(), ConsoleRole::Viewer);
        assert!(mgr.resolve_role(&NormalizedUserClaims { sub: "u-3".into(), email: Some("eve@evil.com".into()), email_verified: Some(true), name: None, groups: vec!["platform-admin".into()] }).is_err());
        assert!(mgr.resolve_role(&NormalizedUserClaims { sub: "u-4".into(), email: Some("mallory@example.com".into()), email_verified: Some(false), name: None, groups: vec!["platform-admin".into()] }).is_err());
    }

    #[test]
    fn oidc_session_revocation_and_empty_client_secret_preservation() {
        let mgr = OidcManager::new(OidcConfig {
            issuer_url: "https://idp.example.com".into(), client_id: "rsandbox-ui".into(),
            client_secret: Some(Zeroizing::new("initial-secret".into())),
            redirect_url: Some("https://console.example.com/v1/auth/oidc/callback".into()),
            scopes: vec!["openid".into()], display_name: "OIDC".into(),
            disable_token_login: false, session_ttl_secs: 3600, cookie_secure: OidcCookieSecure::Auto,
            ca_cert: None, allow_insecure_http: false, fetch_userinfo: OidcUserInfoMode::Always, end_session_logout: false,
            rbac: OidcRbacConfig { default_role: OidcDefaultRole::Viewer, ..Default::default() },
        }, b"0123456789abcdef0123456789abcdef", false).unwrap();

        // Empty Vault refresh MUST preserve previous client_secret.
        mgr.update_client_secret(Some(Zeroizing::new("   ".into())));
        mgr.update_client_secret(None);
        assert_eq!(mgr.client_secret.read().unwrap().as_deref().map(String::as_str), Some("initial-secret"));
        mgr.update_client_secret(Some(Zeroizing::new("rotated-secret".into())));
        assert_eq!(mgr.client_secret.read().unwrap().as_deref().map(String::as_str), Some("rotated-secret"));

        // Revoked sid blocks verify_session_cookie.
        let now = Utc::now().timestamp();
        let session = SessionCookiePayload {
            v: SESSION_COOKIE_VERSION, sid: "sid-rev-1".into(), sub: "u-1".into(),
            iss: "https://idp.example.com".into(), email: None, name: None,
            role: ConsoleRole::Viewer, iat: now, exp: now + 3600,
        };
        let sealed = mgr.cipher.seal(&mgr.cipher.session_key, AAD_SESSION, &session).unwrap();
        let mut hdrs = HeaderMap::new();
        hdrs.insert(header::COOKIE, format!("{OIDC_SESSION_COOKIE_NAME}={sealed}").parse().unwrap());
        assert!(mgr.verify_session_cookie(&hdrs).unwrap().is_some());
        mgr.revoke_session("sid-rev-1", now + 3600);
        assert!(mgr.verify_session_cookie(&hdrs).is_err());
    }
}
