use crate::config::{S3ConnectionConfig, S3Credentials, S3CredentialsProvider};
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sha256_file;
use crate::storage::object_store::{ObjectMeta, ObjectStore, normalize_list_prefix, normalize_s3_object_key, strip_store_prefix};
use crate::util::lock_unpoisoned;
use chrono::Utc;
use hmac::{Hmac, Mac};
use quick_xml::Reader;
use quick_xml::events::Event;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const S3_MAX_ATTEMPTS: usize = 3;
const DEFAULT_S3_CREDS_REFRESH_SECS: u64 = 30;
const S3_CREDS_ERROR_BACKOFF_SECS: u64 = 15;

struct CachedS3Auth {
    creds: S3Credentials,
    next_refresh_at: Instant,
    last_forced_or_err_attempt_at: Option<Instant>,
    generation: u64,
    signing_date: String,
    signing_key: Zeroizing<[u8; 32]>,
}

struct S3GetReq<'a> {
    op: &'a str,
    err_key: &'a str,
    url: &'a str,
    canonical_uri: &'a str,
    query: &'a BTreeMap<String, String>,
    host: &'a str,
    not_found_ok: bool,
}

pub struct S3ObjectStore {
    agent: ureq::Agent,
    conditional_delete: Mutex<Option<bool>>,
    auth_cache: RwLock<Arc<CachedS3Auth>>,
    auth_refresh_lock: Mutex<()>,
    creds_refresh_interval: Duration,
    creds_provider: Option<S3CredentialsProvider>,
    cfg: S3ConnectionConfig,
    scheme: String,
    authority: String,
    base_path: String,
}

fn encode_query(query: &BTreeMap<String, String>) -> String {
    query.iter().map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true))).collect::<Vec<_>>().join("&")
}
fn resp_etag(resp: &ureq::Response) -> Option<String> { resp.header("ETag").map(|s| s.trim_matches('"').to_string()) }
fn resp_content_len(resp: &ureq::Response) -> Option<u64> { resp.header("Content-Length").and_then(|s| s.trim().parse::<u64>().ok()) }

impl S3ObjectStore {
    pub fn new(cfg: S3ConnectionConfig) -> Result<Self> {
        Self::new_with_credentials_provider(cfg, None)
    }

    pub fn new_with_credentials_provider(
        cfg: S3ConnectionConfig,
        creds_provider: Option<S3CredentialsProvider>,
    ) -> Result<Self> {
        Self::new_with_credentials_provider_and_ttl(cfg, creds_provider, Duration::from_secs(DEFAULT_S3_CREDS_REFRESH_SECS))
    }

    pub fn new_with_credentials_provider_and_ttl(
        cfg: S3ConnectionConfig,
        creds_provider: Option<S3CredentialsProvider>,
        creds_refresh_interval: Duration,
    ) -> Result<Self> {
        crate::storage::object_store::validate_s3_bucket(&cfg.bucket)?;
        crate::storage::object_store::validate_s3_region(&cfg.region)?;
        if !cfg.path_style && cfg.bucket.contains('_') {
            return Err(SandboxError::invalid_arg(format!(
                "invalid S3 virtual-host bucket name '{}': '_' is not allowed when path_style=false",
                cfg.bucket
            )));
        }
        let raw_endpoint = cfg.endpoint.clone().unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", cfg.region));
        let (scheme, authority, base_path) = parse_http_endpoint(&raw_endpoint)?;
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(60))
            .max_idle_connections(64)
            .max_idle_connections_per_host(16)
            .build();
        let initial_creds = S3Credentials {
            access_key: cfg.access_key.clone(),
            secret_key: cfg.secret_key.clone(),
            session_token: cfg.session_token.clone(),
        };
        let today = Utc::now().format("%Y%m%d").to_string();
        let signing_key = derive_sigv4_key_array(&initial_creds.secret_key, &today, &cfg.region, "s3");
        let auth = Arc::new(CachedS3Auth {
            creds: initial_creds,
            next_refresh_at: Instant::now() + creds_refresh_interval,
            last_forced_or_err_attempt_at: None,
            generation: 0,
            signing_date: today,
            signing_key,
        });
        Ok(Self {
            agent,
            conditional_delete: Mutex::new(None),
            auth_cache: RwLock::new(auth),
            auth_refresh_lock: Mutex::new(()),
            creds_refresh_interval,
            creds_provider,
            cfg,
            scheme,
            authority,
            base_path,
        })
    }

    /// V-BUG-8 fix: O(1) `RwLock::read()` fast path returning cached credentials + pre-derived SigV4 key
    /// (~15 ns/op), with singleflight TTL refresh, deduplicated 403 forced refresh, and 15s outage backoff.
    fn current_auth(&self, date_stamp: &str, force_refresh: bool) -> Arc<CachedS3Auth> {
        self.current_auth_inner(date_stamp, force_refresh, None).0
    }

    /// Returns `(auth, credentials_refreshed_or_advanced)`.
    /// When `force_from_gen` is `Some(seen_gen)` (403 retry path), concurrent callers deduplicate
    /// against `cur.generation != seen_gen` and honor `S3_CREDS_ERROR_BACKOFF_SECS` backoff.
    fn current_auth_inner(&self, date_stamp: &str, force_refresh: bool, force_from_gen: Option<u64>) -> (Arc<CachedS3Auth>, bool) {
        let now = Instant::now();
        {
            let cur = self.auth_cache.read().unwrap_or_else(|e| e.into_inner());
            if let Some(seen_gen) = force_from_gen && cur.generation != seen_gen && cur.signing_date == date_stamp {
                return (Arc::clone(&cur), true);
            }
            let fresh_creds = self.creds_provider.is_none() || (!force_refresh && force_from_gen.is_none() && now < cur.next_refresh_at);
            if fresh_creds && cur.signing_date == date_stamp {
                return (Arc::clone(&cur), false);
            }
        }
        let _guard = lock_unpoisoned(&self.auth_refresh_lock);
        let now = Instant::now();
        let cur = Arc::clone(&self.auth_cache.read().unwrap_or_else(|e| e.into_inner()));
        let backoff = Duration::from_secs(S3_CREDS_ERROR_BACKOFF_SECS).min(self.creds_refresh_interval.max(Duration::from_millis(50)));
        if let Some(seen_gen) = force_from_gen {
            if cur.generation != seen_gen {
                if cur.signing_date == date_stamp { return (cur, true); }
                let signing_key = derive_sigv4_key_array(&cur.creds.secret_key, date_stamp, &self.cfg.region, "s3");
                let updated = Arc::new(CachedS3Auth {
                    creds: cur.creds.clone(), next_refresh_at: cur.next_refresh_at,
                    last_forced_or_err_attempt_at: cur.last_forced_or_err_attempt_at, generation: cur.generation,
                    signing_date: date_stamp.to_string(), signing_key,
                });
                *self.auth_cache.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&updated);
                return (updated, true);
            }
            if cur.last_forced_or_err_attempt_at.is_some_and(|t| now.saturating_duration_since(t) < backoff) {
                return (cur, false);
            }
        }
        let is_forced = force_refresh || force_from_gen.is_some();
        let needs_creds = self.creds_provider.is_some() && (is_forced || now >= cur.next_refresh_at);
        if !needs_creds && cur.signing_date == date_stamp {
            return (cur, false);
        }
        let (next_creds, next_refresh_at, next_gen, next_forced_or_err, advanced) = if needs_creds {
            let res = (self.creds_provider.as_ref().unwrap())();
            let done_at = Instant::now();
            match res {
                Ok(fresh) if !fresh.access_key.is_empty() && !fresh.secret_key.is_empty() => {
                    let changed = fresh.access_key != cur.creds.access_key
                        || fresh.secret_key != cur.creds.secret_key
                        || fresh.session_token != cur.creds.session_token;
                    let bumped_gen = if changed { cur.generation.wrapping_add(1) } else { cur.generation };
                    // Routine TTL refreshes must NOT suppress an immediate 403 forced refresh.
                    let forced_stamp = if is_forced { Some(done_at) } else { None };
                    (fresh, done_at + self.creds_refresh_interval, bumped_gen, forced_stamp, changed)
                }
                Ok(_) => {
                    tracing::warn!("S3 credentials provider returned empty credentials; backing off");
                    (cur.creds.clone(), done_at + backoff, cur.generation, Some(done_at), false)
                }
                Err(e) => {
                    tracing::warn!(error = %e, "S3 credentials refresh failed; keeping previous credentials with backoff");
                    (cur.creds.clone(), done_at + backoff, cur.generation, Some(done_at), false)
                }
            }
        } else {
            (cur.creds.clone(), cur.next_refresh_at, cur.generation, cur.last_forced_or_err_attempt_at, false)
        };
        let signing_key = if cur.signing_date == date_stamp && cur.creds.secret_key == next_creds.secret_key {
            Zeroizing::new(*cur.signing_key)
        } else {
            derive_sigv4_key_array(&next_creds.secret_key, date_stamp, &self.cfg.region, "s3")
        };
        let updated = Arc::new(CachedS3Auth {
            creds: next_creds,
            next_refresh_at,
            last_forced_or_err_attempt_at: next_forced_or_err,
            generation: next_gen,
            signing_date: date_stamp.to_string(),
            signing_key,
        });
        *self.auth_cache.write().unwrap_or_else(|e| e.into_inner()) = Arc::clone(&updated);
        (updated, advanced)
    }

    /// Returns a fast cached snapshot of current S3 credentials and pre-derived SigV4 signing key.
    pub fn snapshot_auth_for_date(&self, date_stamp: &str, force_refresh: bool) -> (S3Credentials, [u8; 32]) {
        let a = self.current_auth(date_stamp, force_refresh);
        (a.creds.clone(), *a.signing_key)
    }

    fn build_target(&self, full_object_key: Option<&str>) -> (String, String, String) {
        let host_header = if self.cfg.path_style {
            self.authority.clone()
        } else {
            format!("{}.{}", self.cfg.bucket.to_ascii_lowercase(), self.authority)
        };
        let mut segments: Vec<String> = self.base_path.trim_matches('/').split('/').filter(|s| !s.is_empty()).map(|s| aws_uri_encode(s, true)).collect();
        if self.cfg.path_style { segments.push(aws_uri_encode(&self.cfg.bucket, true)); }
        if let Some(k) = full_object_key && !k.is_empty() {
            // Preserve empty segments so folder markers (`dir/`) and consecutive slashes (`a//b`)
            // remain distinct S3 object URIs instead of aliasing to another key.
            segments.extend(k.split('/').map(|s| aws_uri_encode(s, true)));
        }
        let canonical_uri = if segments.is_empty() { "/".to_string() } else { format!("/{}", segments.join("/")) };
        (format!("{}://{}{}", self.scheme, host_header, canonical_uri), host_header, canonical_uri)
    }

    fn signed_request(
        &self,
        method: &str,
        url: &str,
        canonical_uri: &str,
        query: &BTreeMap<String, String>,
        host: &str,
        payload_hash: &str,
    ) -> (ureq::Request, u64) {
        let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = &amz_date[..8];
        let auth_snap = self.current_auth(date_stamp, false);
        let auth_gen = auth_snap.generation;
        let creds = &auth_snap.creds;
        let mut canonical_hdrs = BTreeMap::from([
            ("host", host.trim().to_string()),
            ("x-amz-content-sha256", payload_hash.to_string()),
            ("x-amz-date", amz_date.clone()),
        ]);
        if let Some(tok) = &creds.session_token { canonical_hdrs.insert("x-amz-security-token", tok.trim().to_string()); }
        let hdrs_str: String = canonical_hdrs.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_list = canonical_hdrs.keys().copied().collect::<Vec<_>>().join(";");
        let req_hash = hex::encode(Sha256::digest(format!(
            "{method}\n{canonical_uri}\n{}\n{hdrs_str}\n{signed_list}\n{payload_hash}", encode_query(query)
        )));
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");
        let sig = hex::encode(hmac_sha256_array(auth_snap.signing_key.as_slice(), sts.as_bytes()).as_slice());
        let auth = format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_list}, Signature={sig}", creds.access_key);

        let mut req = self.agent.request(method, url)
            .set("Host", host)
            .set("x-amz-date", &amz_date)
            .set("x-amz-content-sha256", payload_hash)
            .set("Authorization", &auth);
        if let Some(tok) = &creds.session_token { req = req.set("x-amz-security-token", tok); }
        (req, auth_gen)
    }

    fn refresh_denied_credentials(&self, err: &ureq::Error, attempt: usize, seen_gen: u64) -> bool {
        if attempt != 0 || self.creds_provider.is_none() || !matches!(err, ureq::Error::Status(403, _)) {
            return false;
        }
        self.current_auth_inner(&Utc::now().format("%Y%m%d").to_string(), false, Some(seen_gen)).1
    }

    fn with_s3_retry<F>(&self, idempotent_retry: bool, mut f: F) -> std::result::Result<ureq::Response, Box<ureq::Error>>
    where F: FnMut() -> (std::result::Result<ureq::Response, Box<ureq::Error>>, u64) {
        for attempt in 0..S3_MAX_ATTEMPTS {
            let (res, seen_gen) = f();
            let res = match res {
                Ok(resp) if !(200..300).contains(&resp.status()) => {
                    let status = resp.status();
                    Err(Box::new(ureq::Error::Status(status, resp)))
                }
                other => other,
            };
            match res {
                Ok(resp) => return Ok(resp),
                Err(e) if self.refresh_denied_credentials(&e, attempt, seen_gen) => continue,
                Err(e) if attempt + 1 < S3_MAX_ATTEMPTS && is_retryable_ureq_err(&e, idempotent_retry) => s3_retry_backoff(attempt),
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn call_get_and_consume<T, F>(&self, get: &S3GetReq<'_>, mut consume: F) -> Result<Option<T>>
    where
        F: FnMut(ureq::Response) -> std::result::Result<T, GetConsumeError>,
    {
        for attempt in 0..S3_MAX_ATTEMPTS {
            let (req, seen_gen) = self.signed_request("GET", get.url, get.canonical_uri, get.query, get.host, EMPTY_SHA256);
            let call_res = match req.call() {
                Ok(resp) if !(200..300).contains(&resp.status()) => {
                    let status = resp.status();
                    Err(ureq::Error::Status(status, resp))
                }
                other => other,
            };
            match call_res {
                Ok(resp) => match consume(resp) {
                    Ok(val) => return Ok(Some(val)),
                    Err(GetConsumeError::Fatal(err)) => return Err(err),
                    Err(GetConsumeError::Retryable(_)) if attempt + 1 < S3_MAX_ATTEMPTS => s3_retry_backoff(attempt),
                    Err(GetConsumeError::Retryable(msg)) => return Err(SandboxError::obj_store(msg)),
                },
                Err(ureq::Error::Status(404, _)) if get.not_found_ok => return Ok(None),
                Err(e) if self.refresh_denied_credentials(&e, attempt, seen_gen) => continue,
                Err(e) if attempt + 1 < S3_MAX_ATTEMPTS && is_retryable_ureq_err(&e, true) => s3_retry_backoff(attempt),
                Err(e) => return Err(map_ureq_err(get.op, get.err_key, e)),
            }
        }
        Err(SandboxError::obj_store(format!("{} '{}' failed after retries", get.op, get.err_key)))
    }

    fn send_get_with_reader<T, F>(&self, op: &str, key: &str, mut consume: F) -> Result<Option<T>>
    where
        F: FnMut(ureq::Response, &str) -> std::result::Result<T, GetConsumeError>,
    {
        let full_key = normalize_s3_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let empty_query = BTreeMap::new();
        let req = S3GetReq { op, err_key: &full_key, url: &url, canonical_uri: &canonical_uri, query: &empty_query, host: &host, not_found_ok: true };
        self.call_get_and_consume(&req, |r| consume(r, &full_key))
    }

    fn put_bytes(&self, key: &str, body: &[u8], content_type: Option<&str>, condition: Option<Option<&str>>) -> Result<ObjectMeta> {
        let full_key = normalize_s3_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let (payload_hash, query, ct) = (hex::encode(Sha256::digest(body)), BTreeMap::new(), content_type.unwrap_or("application/octet-stream"));
        let resp = self.with_s3_retry(condition.is_none(), || {
            let (req, seen_gen) = self.signed_request("PUT", &url, &canonical_uri, &query, &host, &payload_hash);
            (set_condition(req.set("Content-Type", ct), condition).send_bytes(body).map_err(Box::new), seen_gen)
        })
        .map_err(|e| mutation_error("S3 PUT", &full_key, condition, *e))?;
        Ok(ObjectMeta { key: key.trim_start_matches('/').to_string(), size: body.len() as u64, etag: resp_etag(&resp) })
    }

    fn send_file(&self, key: &str, local_path: &Path, condition: Option<Option<&str>>, known_sha256: Option<&str>) -> Result<ObjectMeta> {
        let full_key = normalize_s3_object_key(&self.cfg.prefix, key)?;
        let size = fs::metadata(local_path)?.len();
        let payload_hash = match known_sha256 { Some(s) => s.to_string(), None => sha256_file(local_path)? };
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let (query, content_len) = (BTreeMap::new(), size.to_string());
        for attempt in 0..S3_MAX_ATTEMPTS {
            let file = fs::File::open(local_path)?;
            let (req, seen_gen) = self.signed_request("PUT", &url, &canonical_uri, &query, &host, &payload_hash);
            let req = req.set("Content-Length", &content_len).set("Content-Type", "application/octet-stream");
            let send_res = match set_condition(req, condition).send(file) {
                Ok(resp) if !(200..300).contains(&resp.status()) => {
                    let status = resp.status();
                    Err(ureq::Error::Status(status, resp))
                }
                other => other,
            };
            match send_res {
                Ok(resp) => return Ok(ObjectMeta { key: key.trim_start_matches('/').to_string(), size, etag: resp_etag(&resp) }),
                Err(e) if self.refresh_denied_credentials(&e, attempt, seen_gen) => continue,
                Err(e) if attempt + 1 < S3_MAX_ATTEMPTS && is_retryable_ureq_err(&e, condition.is_none()) => s3_retry_backoff(attempt),
                Err(e) => return Err(mutation_error("S3 PUT_FILE", &full_key, condition, e)),
            }
        }
        unreachable!()
    }

    fn send_delete(&self, key: &str, condition: Option<Option<&str>>) -> Result<()> {
        let full_key = normalize_s3_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let query = BTreeMap::new();
        match self.with_s3_retry(condition.is_none(), || {
            let (req, seen_gen) = self.signed_request("DELETE", &url, &canonical_uri, &query, &host, EMPTY_SHA256);
            (set_condition(req, condition).call().map_err(Box::new), seen_gen)
        }) {
            Ok(_) => Ok(()),
            Err(e) if matches!(*e, ureq::Error::Status(404, _)) && condition.is_none() => Ok(()),
            Err(e) => Err(mutation_error("S3 DELETE", &full_key, condition, *e)),
        }
    }

    fn check_conditional_delete(&self) -> Result<()> {
        let mut known = lock_unpoisoned(&self.conditional_delete);
        if known.is_none() {
            let key = format!("_rsandbox_checks/{}", crate::crypto::random_token_hex(16)?);
            let tag = self.put_bytes(&key, b"delete probe", None, Some(None))?.etag
                .ok_or_else(|| SandboxError::obj_store("missing probe ETag"))?;
            let wrong = if tag == "00000000000000000000000000000000" { "11111111111111111111111111111111" } else { "00000000000000000000000000000000" };
            let result = self.send_delete(&key, Some(Some(wrong)));
            let survived = match self.head(&key) {
                Ok(meta) => meta.and_then(|m| m.etag).as_ref() == Some(&tag),
                Err(e) => { let _ = self.send_delete(&key, None); return Err(e); }
            };
            if survived { let _ = self.send_delete(&key, None); }
            *known = Some(match result {
                Err(e) if e.code == ErrorCode::SyncConflict => survived,
                Ok(()) => false,
                Err(e) if e.code == ErrorCode::ObjectStoreError
                    && (e.message.contains("HTTP 501") || e.message.contains("HTTP 400") || e.message.contains("NotImplemented")) => false,
                Err(e) => return Err(e),
            });
        }
        if *known == Some(true) { Ok(()) }
        else { Err(SandboxError::obj_store("S3 endpoint does not enforce If-Match on DELETE; conditional deletion disabled")) }
    }

    fn list_v2_pages(&self, full_prefix: &str, delimiter: Option<&str>, op_name: &str) -> Result<Vec<ListV2Page>> {
        const MAX_LIST_PAGES: usize = 10_000;
        const MAX_LIST_XML_BYTES: u64 = 32 * 1024 * 1024;
        let (base_url, host, canonical_uri) = self.build_target(None);
        let (mut pages, mut continuation_token, mut seen_tokens) = (Vec::new(), None::<String>, HashSet::new());

        loop {
            if pages.len() >= MAX_LIST_PAGES {
                return Err(SandboxError::obj_store(format!("{op_name} '{full_prefix}' exceeded maximum pagination limit ({MAX_LIST_PAGES} pages)")));
            }
            let mut query = BTreeMap::from([
                ("list-type".to_string(), "2".to_string()),
                ("encoding-type".to_string(), "url".to_string()),
            ]);
            if !full_prefix.is_empty() { query.insert("prefix".to_string(), full_prefix.to_string()); }
            if let Some(d) = delimiter.filter(|d| !d.is_empty()) { query.insert("delimiter".to_string(), d.to_string()); }
            if let Some(tok) = &continuation_token { query.insert("continuation-token".to_string(), tok.clone()); }
            let url = format!("{base_url}?{}", encode_query(&query));

            let req = S3GetReq { op: op_name, err_key: full_prefix, url: &url, canonical_uri: &canonical_uri, query: &query, host: &host, not_found_ok: false };
            let page = self.call_get_and_consume(&req, |resp| {
                let expected_len = resp_content_len(&resp);
                let mut raw = Vec::with_capacity(expected_len.map_or(8192, |n| (n as usize).min(2 * 1024 * 1024)));
                resp.into_reader().take(MAX_LIST_XML_BYTES.saturating_add(1)).read_to_end(&mut raw)
                    .map_err(|e| GetConsumeError::Retryable(format!("{op_name} '{full_prefix}' failed: {e}")))?;
                if (raw.len() as u64) > MAX_LIST_XML_BYTES {
                    return Err(GetConsumeError::Fatal(SandboxError::obj_store(format!("XML listing exceeded maximum size ({MAX_LIST_XML_BYTES} bytes)"))));
                }
                if let Some(exp) = expected_len.filter(|&exp| raw.len() as u64 != exp) {
                    return Err(GetConsumeError::Retryable(format!("truncated XML body: expected {exp} bytes, got {}", raw.len())));
                }
                let xml_body = String::from_utf8(raw).map_err(|e| GetConsumeError::Retryable(format!("invalid UTF-8 in XML listing: {e}")))?;
                parse_list_objects_v2_xml(&xml_body).map_err(|e| GetConsumeError::Retryable(e.message))
            })?.expect("not_found_ok=false always returns Some");

            let (is_truncated, next_token) = (page.is_truncated, page.next_token.clone());
            pages.push(page);
            if !is_truncated { break; }
            let tok = next_token.ok_or_else(|| SandboxError::obj_store(format!("{op_name} '{full_prefix}' returned IsTruncated=true without NextContinuationToken")))?;
            if !seen_tokens.insert(tok.clone()) {
                return Err(SandboxError::obj_store(format!("{op_name} '{full_prefix}' returned duplicate NextContinuationToken (pagination loop detected)")));
            }
            continuation_token = Some(tok);
        }
        Ok(pages)
    }
}

impl ObjectStore for S3ObjectStore {
    fn backend_kind(&self) -> &'static str { "s3" }
    fn describe_uri(&self) -> String {
        if self.cfg.prefix.is_empty() { format!("s3://{}", self.cfg.bucket) } else { format!("s3://{}/{}", self.cfg.bucket, self.cfg.prefix) }
    }
    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta> { self.put_bytes(key, body, content_type, None) }
    fn put_conditional(&self, key: &str, body: &[u8], etag: Option<&str>) -> Result<ObjectMeta> { self.put_bytes(key, body, Some("application/json"), Some(etag)) }
    fn put_file_conditional(&self, key: &str, path: &Path, expected: Option<&str>) -> Result<ObjectMeta> { self.send_file(key, path, Some(expected), None) }
    fn put_file_conditional_with_sha256(&self, key: &str, path: &Path, expected: Option<&str>, known_sha256: Option<&str>) -> Result<ObjectMeta> { self.send_file(key, path, Some(expected), known_sha256) }
    fn put_file(&self, key: &str, path: &Path) -> Result<ObjectMeta> { self.send_file(key, path, None, None) }
    fn put_file_with_sha256(&self, key: &str, path: &Path, known_sha256: Option<&str>) -> Result<ObjectMeta> { self.send_file(key, path, None, known_sha256) }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> { Ok(self.get_with_etag(key)?.map(|(bytes, _)| bytes)) }

    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        const MAX_IN_MEMORY_GET_BYTES: u64 = 64 * 1024 * 1024;
        self.send_get_with_reader("S3 GET", key, |resp, full_key| {
            let expected_len = resp_content_len(&resp);
            if let Some(exp) = expected_len.filter(|&e| e > MAX_IN_MEMORY_GET_BYTES) {
                return Err(GetConsumeError::Fatal(SandboxError::obj_store(format!("S3 GET '{full_key}' Content-Length ({exp} bytes) exceeds in-memory cap ({MAX_IN_MEMORY_GET_BYTES} bytes)"))));
            }
            let etag = resp_etag(&resp);
            let mut buf = Vec::with_capacity(expected_len.map_or(0, |n| (n as usize).min(16 * 1024 * 1024)));
            resp.into_reader().take(MAX_IN_MEMORY_GET_BYTES + 1).read_to_end(&mut buf)
                .map_err(|e| GetConsumeError::Retryable(format!("S3 GET '{full_key}' body read error: {e}")))?;
            if buf.len() as u64 > MAX_IN_MEMORY_GET_BYTES {
                return Err(GetConsumeError::Fatal(SandboxError::obj_store(format!("S3 GET '{full_key}' body exceeded in-memory cap ({MAX_IN_MEMORY_GET_BYTES} bytes)"))));
            }
            if let Some(exp) = expected_len.filter(|&exp| buf.len() as u64 != exp) {
                return Err(GetConsumeError::Retryable(format!("S3 GET '{full_key}' truncated body: expected {exp} bytes, got {}", buf.len())));
            }
            Ok((buf, etag))
        })
    }

    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool> {
        let written = self.send_get_with_reader("S3 GET_TO_FILE", key, |resp, full_key| {
            let expected_len = resp_content_len(&resp);
            let parent = local_path.parent().unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(parent).map_err(|e| GetConsumeError::Fatal(e.into()))?;
            let mut tmp = tempfile::Builder::new().prefix(".rsbx_s3get_").tempfile_in(parent).map_err(|e| GetConsumeError::Fatal(e.into()))?;
            let (mut reader, mut writer, mut buf, mut copied) = (resp.into_reader(), std::io::BufWriter::with_capacity(64 * 1024, tmp.as_file_mut()), [0u8; 64 * 1024], 0u64);
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(GetConsumeError::Retryable(format!("S3 GET_TO_FILE '{full_key}' read error: {e}"))),
                };
                writer.write_all(&buf[..n]).map_err(|e| GetConsumeError::Fatal(e.into()))?;
                copied = copied.saturating_add(n as u64);
            }
            writer.flush().map_err(|e| GetConsumeError::Fatal(e.into()))?;
            drop(writer);
            if let Some(exp) = expected_len.filter(|&exp| copied != exp) {
                return Err(GetConsumeError::Retryable(format!("S3 GET_TO_FILE '{full_key}' truncated body: expected {exp} bytes, got {copied}")));
            }
            tmp.persist(local_path).map_err(|e| GetConsumeError::Fatal(e.error.into()))?;
            Ok(())
        })?;
        Ok(written.is_some())
    }

    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let full_key = normalize_s3_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let query = BTreeMap::new();
        match self.with_s3_retry(true, || {
            let (req, seen_gen) = self.signed_request("HEAD", &url, &canonical_uri, &query, &host, EMPTY_SHA256);
            (req.call().map_err(Box::new), seen_gen)
        }) {
            Ok(resp) => Ok(Some(ObjectMeta { key: key.trim_start_matches('/').to_string(), size: resp_content_len(&resp).unwrap_or(0), etag: resp_etag(&resp) })),
            Err(e) if matches!(*e, ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(map_ureq_err("S3 HEAD", &full_key, *e)),
        }
    }

    fn supports_conditional_delete(&self) -> Result<bool> {
        match self.check_conditional_delete() {
            Ok(()) => Ok(true),
            Err(e) if e.code == ErrorCode::ObjectStoreError && e.message.contains("conditional deletion disabled") => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> { self.check_conditional_delete()?; self.send_delete(key, Some(Some(expected))) }
    fn delete(&self, key: &str) -> Result<()> { self.send_delete(key, None) }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let full_prefix = normalize_list_prefix(&self.cfg.prefix, prefix)?;
        let mut results = Vec::new();
        for page in self.list_v2_pages(&full_prefix, None, "S3 ListObjectsV2")? {
            for item in page.items {
                if item.key.starts_with(&full_prefix) && let Some(logical_key) = strip_store_prefix(&self.cfg.prefix, &item.key) && !logical_key.is_empty() {
                    results.push(ObjectMeta { key: logical_key, size: item.size, etag: item.etag });
                }
            }
        }
        results.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(results)
    }

    fn list_prefixes(&self, prefix: &str, delimiter: &str) -> Result<Vec<String>> {
        let full_prefix = normalize_list_prefix(&self.cfg.prefix, prefix)?;
        let logical_prefix = strip_store_prefix(&self.cfg.prefix, &full_prefix).unwrap_or_default();
        let mut prefixes = BTreeSet::new();
        for page in self.list_v2_pages(&full_prefix, Some(delimiter), "S3 ListObjectsV2(delimiter)")? {
            for cp in page.common_prefixes {
                if cp.starts_with(&full_prefix) && let Some(logical) = strip_store_prefix(&self.cfg.prefix, &cp) && !logical.is_empty() {
                    prefixes.insert(logical);
                }
            }
            for item in page.items {
                if item.key.starts_with(&full_prefix)
                    && let Some(logical_key) = strip_store_prefix(&self.cfg.prefix, &item.key)
                    && let Some(rest) = logical_key.strip_prefix(&logical_prefix)
                    && let Some((seg, _)) = rest.split_once(delimiter) && !seg.is_empty()
                {
                    prefixes.insert(format!("{logical_prefix}{seg}{delimiter}"));
                }
            }
        }
        Ok(prefixes.into_iter().collect())
    }
}

enum GetConsumeError { Retryable(String), Fatal(SandboxError) }
struct ListV2Page { items: Vec<ObjectMeta>, common_prefixes: Vec<String>, is_truncated: bool, next_token: Option<String> }

#[derive(Default)]
struct ListXmlState {
    in_contents: bool, in_common_prefixes: bool, cur_tag: String, cur_key: String,
    cur_size: String, cur_etag: String, saw_etag: bool, cur_prefix: String,
    is_truncated: String, next_token: String, encoding_type: String,
}

impl ListXmlState {
    fn push_text(&mut self, val: &str) {
        match (self.in_contents, self.in_common_prefixes, self.cur_tag.as_str()) {
            (true, _, "Key") => self.cur_key.push_str(val),
            (true, _, "Size") => self.cur_size.push_str(val),
            (true, _, "ETag") => self.cur_etag.push_str(val),
            (false, true, "Prefix") => self.cur_prefix.push_str(val),
            (false, false, "IsTruncated") => self.is_truncated.push_str(val),
            (false, false, "NextContinuationToken") => self.next_token.push_str(val),
            (false, false, "EncodingType") => self.encoding_type.push_str(val),
            _ => {}
        }
    }
}

fn s3_url_decode(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let hex_val = |b: u8| -> Option<u8> {
                    match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    }
                };
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8(out).map_err(|e| SandboxError::obj_store(format!("invalid UTF-8 in S3 URL-encoded key: {e}")))
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ListV2Page> {
    let mut reader = Reader::from_str(xml);
    let (mut items, mut common_prefixes, mut saw_root_close, mut st) = (Vec::new(), Vec::new(), false, ListXmlState::default());
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                match tag.as_str() {
                    "Contents" => { st.in_contents = true; st.cur_key.clear(); st.cur_size.clear(); st.cur_etag.clear(); st.saw_etag = false; }
                    "CommonPrefixes" => { st.in_common_prefixes = true; st.cur_prefix.clear(); }
                    _ => {
                        if !st.in_contents && !st.in_common_prefixes {
                            if tag == "IsTruncated" { st.is_truncated.clear(); }
                            else if tag == "NextContinuationToken" { st.next_token.clear(); }
                            else if tag == "EncodingType" { st.encoding_type.clear(); }
                        } else if st.in_contents && tag == "ETag" { st.saw_etag = true; }
                        else if st.in_common_prefixes && tag == "Prefix" { st.cur_prefix.clear(); }
                        st.cur_tag = tag;
                    }
                }
            }
            Ok(Event::End(e)) => {
                match String::from_utf8_lossy(e.local_name().as_ref()).as_ref() {
                    "ListBucketResult" => saw_root_close = true,
                    "Contents" => {
                        st.in_contents = false;
                        if !st.cur_key.is_empty() {
                            items.push(ObjectMeta {
                                key: std::mem::take(&mut st.cur_key),
                                size: st.cur_size.trim().parse::<u64>().unwrap_or(0),
                                etag: st.saw_etag.then(|| st.cur_etag.trim().trim_matches('"').to_string()),
                            });
                        }
                    }
                    "CommonPrefixes" => st.in_common_prefixes = false,
                    "Prefix" if st.in_common_prefixes && !st.cur_prefix.is_empty() => common_prefixes.push(std::mem::take(&mut st.cur_prefix)),
                    _ => {}
                }
                st.cur_tag.clear();
            }
            Ok(Event::Empty(e)) if e.local_name().as_ref() == b"ListBucketResult" => saw_root_close = true,
            Ok(Event::Text(t)) => st.push_text(&t.unescape().map_err(|e| SandboxError::obj_store(e.to_string()))?),
            Ok(Event::CData(c)) => st.push_text(&String::from_utf8_lossy(c.as_ref())),
            Ok(Event::Eof) => break,
            Err(e) => return Err(SandboxError::obj_store(format!("failed to parse S3 ListObjectsV2 XML: {e}"))),
            _ => {}
        }
    }
    if !saw_root_close || st.in_contents || st.in_common_prefixes {
        return Err(SandboxError::obj_store("truncated or incomplete S3 ListObjectsV2 XML (missing </ListBucketResult>)"));
    }
    if st.encoding_type.trim().eq_ignore_ascii_case("url") {
        for item in &mut items {
            item.key = s3_url_decode(&item.key)?;
        }
        for cp in &mut common_prefixes {
            *cp = s3_url_decode(cp)?;
        }
    }
    let next_token = { let t = st.next_token.trim(); (!t.is_empty()).then(|| t.to_string()) };
    Ok(ListV2Page { items, common_prefixes, is_truncated: st.is_truncated.trim().eq_ignore_ascii_case("true"), next_token })
}

fn is_retryable_ureq_err(err: &ureq::Error, idempotent_retry: bool) -> bool {
    match err {
        ureq::Error::Status(429 | 503, _) => true,
        ureq::Error::Status(408 | 500 | 502 | 504, _) | ureq::Error::Transport(_) => idempotent_retry,
        ureq::Error::Status(_, _) => false,
    }
}

fn s3_retry_backoff(attempt: usize) { std::thread::sleep(Duration::from_millis(100u64.saturating_mul(1u64 << attempt.min(4)))); }

pub(crate) fn validate_s3_endpoint_url(raw: &str) -> Result<()> {
    parse_http_endpoint(raw).map(|_| ())
}

fn parse_http_endpoint(raw: &str) -> Result<(String, String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'@' | b'\\' | b'?' | b'#')) {
        return Err(SandboxError::invalid_arg(format!(
            "S3 endpoint '{raw}' contains forbidden URL authority/control characters ('@', '\\\\', '?', '#', or whitespace/control)"
        )));
    }
    let (scheme, rest, default_port) = if let Some(r) = trimmed.strip_prefix("https://") { ("https", r, ":443") }
    else if let Some(r) = trimmed.strip_prefix("http://") { ("http", r, ":80") }
    else { return Err(SandboxError::invalid_arg(format!("S3 endpoint must start with http:// or https:// (got '{raw}')"))); };
    let (authority_raw, base_path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if authority_raw.is_empty() {
        return Err(SandboxError::invalid_arg(format!("empty host in S3 endpoint '{raw}'")));
    }
    let normalized_authority = if let Some(after_lbracket) = authority_raw.strip_prefix('[') {
        let Some((ipv6_raw, suffix)) = after_lbracket.split_once(']') else {
            return Err(SandboxError::invalid_arg(format!("unclosed IPv6 bracket in S3 endpoint '{raw}'")));
        };
        if ipv6_raw.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(SandboxError::invalid_arg(format!("invalid IPv6 address in S3 endpoint '{raw}'")));
        }
        let port_opt = if suffix.is_empty() {
            None
        } else if let Some(p_str) = suffix.strip_prefix(':') {
            let port: u16 = p_str.parse().map_err(|_| SandboxError::invalid_arg(format!("invalid port in S3 endpoint '{raw}'")))?;
            if port == 0 { return Err(SandboxError::invalid_arg(format!("port 0 is not allowed in S3 endpoint '{raw}'"))); }
            Some(port)
        } else {
            return Err(SandboxError::invalid_arg(format!("unexpected trailing characters after IPv6 host in S3 endpoint '{raw}'")));
        };
        let host_lc = format!("[{}]", ipv6_raw.to_ascii_lowercase());
        match port_opt {
            Some(p) => format!("{host_lc}:{p}"),
            None => host_lc,
        }
    } else {
        if authority_raw.contains(['[', ']']) {
            return Err(SandboxError::invalid_arg(format!("malformed brackets in S3 endpoint '{raw}'")));
        }
        let (host_raw, port_opt) = match authority_raw.split_once(':') {
            Some((h, p_str)) => {
                if p_str.contains(':') {
                    return Err(SandboxError::invalid_arg(format!("unbracketed IPv6 or extra ':' in S3 endpoint '{raw}'")));
                }
                let port: u16 = p_str.parse().map_err(|_| SandboxError::invalid_arg(format!("invalid port in S3 endpoint '{raw}'")))?;
                if port == 0 { return Err(SandboxError::invalid_arg(format!("port 0 is not allowed in S3 endpoint '{raw}'"))); }
                (h, Some(port))
            }
            None => (authority_raw, None),
        };
        let host_lc = host_raw.to_ascii_lowercase();
        if host_lc.is_empty()
            || host_lc.starts_with('.')
            || host_lc.ends_with('.')
            || host_lc.contains("..")
            || !host_lc.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err(SandboxError::invalid_arg(format!("invalid host '{host_raw}' in S3 endpoint '{raw}'")));
        }
        match port_opt {
            Some(p) => format!("{host_lc}:{p}"),
            None => host_lc,
        }
    };
    let authority = normalized_authority.strip_suffix(default_port).unwrap_or(&normalized_authority);
    if base_path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(SandboxError::invalid_arg(format!("S3 endpoint '{raw}' base path cannot contain '.' or '..'")));
    }
    Ok((scheme.to_string(), authority.to_string(), base_path.to_string()))
}

pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String { crate::util::percent_encode(input, encode_slash) }

fn hmac_sha256_array(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> { hmac_sha256_array(key, data).to_vec() }

fn derive_sigv4_key_array(secret: &str, date_stamp: &str, region: &str, service: &str) -> Zeroizing<[u8; 32]> {
    let k_date = hmac_sha256_array(Zeroizing::new(format!("AWS4{secret}")).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_array(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256_array(k_region.as_slice(), service.as_bytes());
    hmac_sha256_array(k_service.as_slice(), b"aws4_request")
}

pub fn derive_sigv4_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    derive_sigv4_key_array(secret, date_stamp, region, service).to_vec()
}

fn set_condition(req: ureq::Request, condition: Option<Option<&str>>) -> ureq::Request {
    // MinIO can close a connection after a 412 without advertising the close.
    // Reusing it for the next CAS can reset that write with an ambiguous outcome.
    let req = if condition.is_some() && req.method() == "PUT" {
        req.set("Connection", "close")
    } else {
        req
    };
    match condition {
        Some(Some(tag)) => req.set("If-Match", &format!("\"{tag}\"")),
        Some(None) => req.set("If-None-Match", "*"),
        None => req,
    }
}

fn mutation_error(op: &str, key: &str, condition: Option<Option<&str>>, err: ureq::Error) -> SandboxError {
    match err {
        ureq::Error::Status(409 | 412, _) if condition.is_some() => SandboxError::conflict(format!("{op} '{key}': object changed")),
        ureq::Error::Status(404, _) if matches!(condition, Some(Some(_))) => SandboxError::conflict(format!("{op} '{key}': object disappeared")),
        other => map_ureq_err(op, key, other),
    }
}

fn map_ureq_err(op: &str, key: &str, err: ureq::Error) -> SandboxError {
    match err {
        ureq::Error::Status(code, resp) => {
            let mut buf = Vec::new();
            let _ = resp.into_reader().take(4096).read_to_end(&mut buf);
            SandboxError::obj_store(format!("{op} '{key}' failed with HTTP {code}: {}", String::from_utf8_lossy(&buf)))
        }
        ureq::Error::Transport(t) => SandboxError::obj_store(format!("{op} '{key}' transport error: {t}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass6_parse_list_v2_xml_supports_namespace_prefixes() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">
  <s3:IsTruncated>true</s3:IsTruncated>
  <s3:NextContinuationToken>tok-next-1</s3:NextContinuationToken>
  <s3:Contents><s3:Key>prefix/a/b.txt</s3:Key><s3:Size>42</s3:Size><s3:ETag>&quot;deadbeef&quot;</s3:ETag></s3:Contents>
</s3:ListBucketResult>"#;
        let page = parse_list_objects_v2_xml(xml).unwrap();
        assert!(page.is_truncated && page.items.len() == 1);
        assert_eq!((page.next_token.as_deref(), page.items[0].key.as_str(), page.items[0].size, page.items[0].etag.as_deref()),
            (Some("tok-next-1"), "prefix/a/b.txt", 42, Some("deadbeef")));
    }

    #[test]
    fn st04_s3_config_validation_blocks_ssrf_injection_and_lowercases_host() {
        let base_cfg = |bucket: &str, region: &str, endpoint: Option<&str>, path_style: bool| S3ConnectionConfig {
            bucket: bucket.into(),
            prefix: String::new(),
            endpoint: endpoint.map(str::to_string),
            region: region.into(),
            access_key: "AKIA_TEST".into(),
            secret_key: "SECRET_TEST".into(),
            session_token: None,
            path_style,
        };

        // Malicious buckets rejected.
        for bad_bucket in ["", "evil.com#", "evil.com@", "a..b", ".leading", "trailing.", "bad/slash", "bad?q"] {
            assert!(S3ObjectStore::new(base_cfg(bad_bucket, "us-east-1", None, true)).is_err(), "bucket '{bad_bucket}' should fail");
            if !bad_bucket.contains('/') {
                assert!(
                    crate::storage::object_store::parse_object_store_config(
                        &format!("s3://{bad_bucket}/pfx"),
                        None,
                        "us-east-1".into(),
                        Some("ak".into()),
                        Some("sk".into()),
                        true,
                    ).is_err(),
                    "parse_object_store_config bucket '{bad_bucket}' should fail"
                );
            }
        }
        // Underscore allowed in path_style=true (legacy), rejected in virtual-host mode.
        assert!(S3ObjectStore::new(base_cfg("my_bucket", "us-east-1", None, true)).is_ok());
        assert!(S3ObjectStore::new(base_cfg("my_bucket", "us-east-1", None, false)).is_err());

        // Malicious regions rejected.
        for bad_region in ["", "us-east-1.evil.com#", "us-east-1@evil", "-bad", "bad-", "us/east"] {
            assert!(S3ObjectStore::new(base_cfg("good-bucket", bad_region, None, true)).is_err(), "region '{bad_region}' should fail");
        }

        // Malicious endpoints rejected.
        for bad_ep in [
            "https://user:pass@evil.example",
            "https://s3.example.com\\@evil.com",
            "https://s3.example.com?foo=bar",
            "https://s3.example.com#frag",
            "https://s3.example.com\r\nX-Injected: 1",
            "https://s3.example.com:0",
            "https://[::1/bad",
            "https://s3.example.com/a/../b",
            "ftp://s3.example.com",
        ] {
            assert!(S3ObjectStore::new(base_cfg("good-bucket", "us-east-1", Some(bad_ep), true)).is_err(), "endpoint '{bad_ep}' should fail");
        }

        // Uppercase endpoint host and virtual-host bucket are canonicalized to lowercase for SigV4.
        let store_path = S3ObjectStore::new(base_cfg("MyBucket", "us-east-1", Some("https://S3.Example.COM:443/base"), true)).unwrap();
        let (url, host, uri) = store_path.build_target(Some("k/v"));
        assert_eq!(host, "s3.example.com");
        assert_eq!(url, "https://s3.example.com/base/MyBucket/k/v");
        assert_eq!(uri, "/base/MyBucket/k/v");

        let store_vhost = S3ObjectStore::new(base_cfg("MyBucket", "us-east-1", Some("http://MinIO.Local:9000"), false)).unwrap();
        let (vurl, vhost, _) = store_vhost.build_target(Some("k/v"));
        assert_eq!(vhost, "mybucket.minio.local:9000");
        assert_eq!(vurl, "http://mybucket.minio.local:9000/k/v");

        // IPv6 endpoint works and lowercases hex digits.
        let store_v6 = S3ObjectStore::new(base_cfg("good-bucket", "us-east-1", Some("http://[2001:DB8::1]:9000"), true)).unwrap();
        let (_, host_v6, _) = store_v6.build_target(Some("a"));
        assert_eq!(host_v6, "[2001:db8::1]:9000");
    }
}
