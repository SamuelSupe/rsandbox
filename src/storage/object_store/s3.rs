use crate::config::S3ConnectionConfig;
use crate::error::{ErrorCode, Result, SandboxError};
use crate::image::sha256_file;
use crate::storage::object_store::{
    ObjectMeta, ObjectStore, normalize_list_prefix, normalize_object_key, strip_store_prefix,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use quick_xml::Reader;
use quick_xml::events::Event;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const S3_MAX_ATTEMPTS: usize = 3;

pub struct S3ObjectStore {
    agent: ureq::Agent,
    conditional_delete: Mutex<Option<bool>>,
    signing_key_cache: Mutex<Option<(String, Zeroizing<[u8; 32]>)>>,
    cfg: S3ConnectionConfig,
    scheme: String,
    authority: String, // e.g. "127.0.0.1:9000" or "s3.us-east-1.amazonaws.com"
    base_path: String, // optional base path in custom endpoint
}

impl S3ObjectStore {
    pub fn new(cfg: S3ConnectionConfig) -> Result<Self> {
        let raw_endpoint = cfg
            .endpoint
            .clone()
            .unwrap_or_else(|| format!("https://s3.{}.amazonaws.com", cfg.region));
        let (scheme, authority, base_path) = parse_http_endpoint(&raw_endpoint)?;
        // Pooled synchronous agent (reuses TCP/TLS keep-alive sockets; spawns zero background threads)
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(60))
            .timeout_write(Duration::from_secs(60))
            .max_idle_connections(64)
            .max_idle_connections_per_host(16)
            .build();
        Ok(Self {
            agent,
            conditional_delete: Mutex::new(None),
            signing_key_cache: Mutex::new(None),
            cfg,
            scheme,
            authority,
            base_path,
        })
    }

    fn cached_signing_key(&self, date_stamp: &str) -> Zeroizing<[u8; 32]> {
        let mut guard = self
            .signing_key_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((cached_date, cached_key)) = guard.as_ref()
            && cached_date == date_stamp
        {
            return Zeroizing::new(**cached_key);
        }
        let derived = derive_sigv4_key_array(&self.cfg.secret_key, date_stamp, &self.cfg.region, "s3");
        let copy = Zeroizing::new(*derived);
        *guard = Some((date_stamp.to_string(), derived));
        copy
    }

    /// Builds `(full_url, host_header, canonical_uri)` for an S3 request.
    fn build_target(&self, full_object_key: Option<&str>) -> (String, String, String) {
        let host_header = if self.cfg.path_style {
            self.authority.clone()
        } else {
            format!("{}.{}", self.cfg.bucket, self.authority)
        };

        let mut segments = Vec::new();
        if !self.base_path.is_empty() {
            for seg in self.base_path.trim_matches('/').split('/') {
                if !seg.is_empty() {
                    segments.push(aws_uri_encode(seg, true));
                }
            }
        }
        if self.cfg.path_style {
            segments.push(aws_uri_encode(&self.cfg.bucket, true));
        }
        if let Some(k) = full_object_key {
            for seg in k.split('/') {
                if !seg.is_empty() {
                    segments.push(aws_uri_encode(seg, true));
                }
            }
        }

        let canonical_uri = if segments.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", segments.join("/"))
        };
        let url = format!("{}://{}{}", self.scheme, host_header, canonical_uri);
        (url, host_header, canonical_uri)
    }

    fn sign_headers(
        &self,
        method: &str,
        canonical_uri: &str,
        query_params: &BTreeMap<String, String>,
        host_header: &str,
        payload_sha256: &str,
    ) -> Vec<(String, String)> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = &amz_date[..8];

        let canonical_query = query_params
            .iter()
            .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");

        let mut canonical_hdrs = BTreeMap::new();
        canonical_hdrs.insert("host".to_string(), host_header.trim().to_string());
        canonical_hdrs.insert(
            "x-amz-content-sha256".to_string(),
            payload_sha256.to_string(),
        );
        canonical_hdrs.insert("x-amz-date".to_string(), amz_date.clone());
        if let Some(tok) = &self.cfg.session_token {
            canonical_hdrs.insert("x-amz-security-token".to_string(), tok.trim().to_string());
        }

        let canonical_headers_str = canonical_hdrs
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let signed_headers_list = canonical_hdrs
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers_str}\n{signed_headers_list}\n{payload_sha256}"
        );
        let canonical_req_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));

        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}"
        );

        let signing_key = self.cached_signing_key(date_stamp);
        let sig_bytes = hmac_sha256_array(signing_key.as_slice(), string_to_sign.as_bytes());
        let signature = hex::encode(sig_bytes.as_slice());
        let auth_value = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers_list}, Signature={signature}",
            self.cfg.access_key
        );

        let mut out = vec![
            ("Host".to_string(), host_header.to_string()),
            ("x-amz-date".to_string(), amz_date),
            (
                "x-amz-content-sha256".to_string(),
                payload_sha256.to_string(),
            ),
            ("Authorization".to_string(), auth_value),
        ];
        if let Some(tok) = &self.cfg.session_token {
            out.push(("x-amz-security-token".to_string(), tok.clone()));
        }
        out
    }

    fn signed_request(
        &self,
        method: &str,
        url: &str,
        canonical_uri: &str,
        query: &BTreeMap<String, String>,
        host: &str,
        payload_hash: &str,
    ) -> ureq::Request {
        let headers = self.sign_headers(method, canonical_uri, query, host, payload_hash);
        let mut req = self.agent.request(method, url);
        for (k, v) in headers {
            req = req.set(&k, &v);
        }
        req
    }

    fn put_bytes(
        &self,
        key: &str,
        body: &[u8],
        content_type: Option<&str>,
        condition: Option<Option<&str>>,
    ) -> Result<ObjectMeta> {
        let full_key = normalize_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let payload_hash = hex::encode(Sha256::digest(body));
        let query = BTreeMap::new();
        let ct = content_type.unwrap_or("application/octet-stream");

        let resp = with_s3_retry(condition.is_none(), || {
            let req = self
                .signed_request("PUT", &url, &canonical_uri, &query, &host, &payload_hash)
                .set("Content-Type", ct);
            set_condition(req, condition)
                .send_bytes(body)
                .map_err(Box::new)
        })
        .map_err(|e| mutation_error("S3 PUT", &full_key, condition, *e))?;
        let etag = resp.header("ETag").map(|s| s.trim_matches('"').to_string());
        Ok(ObjectMeta {
            key: key.trim_matches('/').to_string(),
            size: body.len() as u64,
            etag,
        })
    }

    fn send_file(
        &self,
        key: &str,
        local_path: &Path,
        condition: Option<Option<&str>>,
        known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        let full_key = normalize_object_key(&self.cfg.prefix, key)?;
        let size = fs::metadata(local_path)?.len();
        let payload_hash = match known_sha256 {
            Some(sha) => sha.to_string(),
            None => sha256_file(local_path)?,
        };
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let query = BTreeMap::new();
        let content_len = size.to_string();

        let mut last_err = None;
        for attempt in 0..S3_MAX_ATTEMPTS {
            let file = fs::File::open(local_path)?;
            let req = self
                .signed_request("PUT", &url, &canonical_uri, &query, &host, &payload_hash)
                .set("Content-Length", &content_len)
                .set("Content-Type", "application/octet-stream");
            match set_condition(req, condition).send(file) {
                Ok(resp) => {
                    let etag = resp.header("ETag").map(|s| s.trim_matches('"').to_string());
                    return Ok(ObjectMeta {
                        key: key.trim_matches('/').to_string(),
                        size,
                        etag,
                    });
                }
                Err(e)
                    if attempt + 1 < S3_MAX_ATTEMPTS
                        && is_retryable_ureq_err(&e, condition.is_none()) =>
                {
                    s3_retry_backoff(attempt);
                    last_err = Some(e);
                }
                Err(e) => return Err(mutation_error("S3 PUT_FILE", &full_key, condition, e)),
            }
        }
        Err(mutation_error(
            "S3 PUT_FILE",
            &full_key,
            condition,
            last_err.expect("retry loop always sets last_err"),
        ))
    }

    /// Executes an S3 GET with retry covering BOTH HTTP transport errors and mid-body
    /// read/truncation errors (verifying `Content-Length` completeness when provided), while
    /// propagating fatal local disk/size errors immediately without redundant re-downloads.
    fn send_get_with_reader<T, F>(
        &self,
        op: &str,
        key: &str,
        mut consume: F,
    ) -> Result<Option<T>>
    where
        F: FnMut(ureq::Response, &str) -> std::result::Result<T, GetConsumeError>,
    {
        let full_key = normalize_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let query = BTreeMap::new();

        for attempt in 0..S3_MAX_ATTEMPTS {
            let call_res = self
                .signed_request("GET", &url, &canonical_uri, &query, &host, EMPTY_SHA256)
                .call();
            match call_res {
                Ok(resp) => match consume(resp, &full_key) {
                    Ok(val) => return Ok(Some(val)),
                    Err(GetConsumeError::Fatal(err)) => return Err(err),
                    Err(GetConsumeError::Retryable(_)) if attempt + 1 < S3_MAX_ATTEMPTS => {
                        s3_retry_backoff(attempt);
                    }
                    Err(GetConsumeError::Retryable(msg)) => {
                        return Err(SandboxError::new(ErrorCode::ObjectStoreError, msg));
                    }
                },
                Err(ureq::Error::Status(404, _)) => return Ok(None),
                Err(e)
                    if attempt + 1 < S3_MAX_ATTEMPTS && is_retryable_ureq_err(&e, true) =>
                {
                    s3_retry_backoff(attempt);
                }
                Err(e) => return Err(map_ureq_err(op, &full_key, e)),
            }
        }
        Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            format!("{op} '{full_key}' failed after retries"),
        ))
    }

    fn send_delete(&self, key: &str, condition: Option<Option<&str>>) -> Result<()> {
        let full_key = normalize_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let query = BTreeMap::new();

        match with_s3_retry(condition.is_none(), || {
            let req =
                self.signed_request("DELETE", &url, &canonical_uri, &query, &host, EMPTY_SHA256);
            set_condition(req, condition).call().map_err(Box::new)
        }) {
            Ok(_) => Ok(()),
            Err(e) if matches!(*e, ureq::Error::Status(404, _)) && condition.is_none() => Ok(()),
            Err(e) => Err(mutation_error("S3 DELETE", &full_key, condition, *e)),
        }
    }

    fn check_conditional_delete(&self) -> Result<()> {
        let mut known = self
            .conditional_delete
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if known.is_none() {
            // Some S3-compatible servers silently delete even when If-Match is wrong.
            let key = format!("_rsandbox_checks/{}", crate::crypto::random_token_hex(16)?);
            let tag = self
                .put_bytes(&key, b"delete probe", None, Some(None))?
                .etag
                .ok_or_else(|| {
                    SandboxError::new(ErrorCode::ObjectStoreError, "missing probe ETag")
                })?;
            let wrong = if tag == "00000000000000000000000000000000" {
                "11111111111111111111111111111111"
            } else {
                "00000000000000000000000000000000"
            };
            let result = self.send_delete(&key, Some(Some(wrong)));
            // Touch only the uniquely-created probe, including when its outcome was ambiguous;
            // clean up unconditionally on head error too so probes never leak.
            let head_res = self.head(&key);
            let survived = match head_res {
                Ok(meta) => meta.and_then(|m| m.etag).as_ref() == Some(&tag),
                Err(e) => {
                    let _ = self.send_delete(&key, None);
                    return Err(e);
                }
            };
            if survived {
                // Clean up unconditionally so servers rejecting If-Match on DELETE don't leak probes.
                let _ = self.send_delete(&key, None);
            }
            *known = Some(match result {
                Err(e) if e.code == ErrorCode::SyncConflict => survived,
                Ok(()) => false,
                Err(e)
                    if e.code == ErrorCode::ObjectStoreError
                        && (e.message.contains("HTTP 501")
                            || e.message.contains("HTTP 400")
                            || e.message.contains("NotImplemented")) =>
                {
                    false
                }
                Err(e) => return Err(e),
            });
        }
        if *known == Some(true) {
            Ok(())
        } else {
            Err(SandboxError::new(
                ErrorCode::ObjectStoreError,
                "S3 endpoint does not enforce If-Match on DELETE; conditional deletion disabled",
            ))
        }
    }

    fn list_v2_pages(
        &self,
        full_prefix: &str,
        delimiter: Option<&str>,
        op_name: &str,
    ) -> Result<Vec<ListV2Page>> {
        let (base_url, host, canonical_uri) = self.build_target(None);
        const MAX_LIST_PAGES: usize = 10_000;
        let mut pages = Vec::new();
        let mut continuation_token: Option<String> = None;
        let mut seen_tokens: std::collections::HashSet<String> = std::collections::HashSet::new();

        loop {
            if pages.len() >= MAX_LIST_PAGES {
                return Err(SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!("{op_name} '{full_prefix}' exceeded maximum pagination limit ({MAX_LIST_PAGES} pages)"),
                ));
            }
            let mut query = BTreeMap::new();
            query.insert("list-type".to_string(), "2".to_string());
            if !full_prefix.is_empty() {
                query.insert("prefix".to_string(), full_prefix.to_string());
            }
            if let Some(d) = delimiter
                && !d.is_empty()
            {
                query.insert("delimiter".to_string(), d.to_string());
            }
            if let Some(tok) = &continuation_token {
                query.insert("continuation-token".to_string(), tok.clone());
            }

            let qs = query
                .iter()
                .map(|(k, v)| format!("{}={}", aws_uri_encode(k, true), aws_uri_encode(v, true)))
                .collect::<Vec<_>>()
                .join("&");
            let url = format!("{base_url}?{qs}");

            // Single retry loop covering BOTH HTTP transport AND Content-Length-verified XML body
            // read/parse (without nested 3x3 retry amplification or retrying deterministic overflow).
            const MAX_LIST_XML_BYTES: u64 = 32 * 1024 * 1024;
            let mut last_io_err: Option<String> = None;
            let mut parsed_page_opt = None;
            for attempt in 0..S3_MAX_ATTEMPTS {
                let resp = match self
                    .signed_request("GET", &url, &canonical_uri, &query, &host, EMPTY_SHA256)
                    .call()
                {
                    Ok(r) => r,
                    Err(e) if attempt + 1 < S3_MAX_ATTEMPTS && is_retryable_ureq_err(&e, true) => {
                        s3_retry_backoff(attempt);
                        continue;
                    }
                    Err(e) => return Err(map_ureq_err(op_name, full_prefix, e)),
                };
                let expected_len = resp
                    .header("Content-Length")
                    .and_then(|s| s.trim().parse::<u64>().ok());
                let mut raw = Vec::with_capacity(
                    expected_len
                        .map(|n| (n as usize).min(2 * 1024 * 1024))
                        .unwrap_or(8192),
                );
                let read_parse_res: std::result::Result<ListV2Page, GetConsumeError> = (|| {
                    resp.into_reader()
                        .take(MAX_LIST_XML_BYTES.saturating_add(1))
                        .read_to_end(&mut raw)
                        .map_err(|e| GetConsumeError::Retryable(e.to_string()))?;
                    if (raw.len() as u64) > MAX_LIST_XML_BYTES {
                        return Err(GetConsumeError::Fatal(SandboxError::new(
                            ErrorCode::ObjectStoreError,
                            format!(
                                "XML listing exceeded maximum size ({MAX_LIST_XML_BYTES} bytes)"
                            ),
                        )));
                    }
                    if let Some(exp) = expected_len
                        && (raw.len() as u64) != exp
                    {
                        return Err(GetConsumeError::Retryable(format!(
                            "truncated XML body: expected {exp} bytes, got {}",
                            raw.len()
                        )));
                    }
                    let xml_body = String::from_utf8(raw).map_err(|e| {
                        GetConsumeError::Retryable(format!("invalid UTF-8 in XML listing: {e}"))
                    })?;
                    parse_list_objects_v2_xml(&xml_body)
                        .map_err(|e| GetConsumeError::Retryable(e.message))
                })();
                match read_parse_res {
                    Ok(page) => {
                        parsed_page_opt = Some(page);
                        break;
                    }
                    Err(GetConsumeError::Fatal(err)) => return Err(err),
                    Err(GetConsumeError::Retryable(msg)) => {
                        last_io_err = Some(msg);
                        if attempt + 1 < S3_MAX_ATTEMPTS {
                            s3_retry_backoff(attempt);
                        }
                    }
                }
            }
            let page = parsed_page_opt.ok_or_else(|| {
                SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!(
                        "{op_name} '{full_prefix}' failed: {}",
                        last_io_err.unwrap_or_default()
                    ),
                )
            })?;
            let is_truncated = page.is_truncated;
            let next_token = page.next_token.clone();
            pages.push(page);

            if is_truncated {
                let Some(tok) = next_token else {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!(
                            "{op_name} '{full_prefix}' returned IsTruncated=true without NextContinuationToken"
                        ),
                    ));
                };
                if !seen_tokens.insert(tok.clone()) {
                    return Err(SandboxError::new(
                        ErrorCode::ObjectStoreError,
                        format!(
                            "{op_name} '{full_prefix}' returned duplicate NextContinuationToken (pagination loop detected)"
                        ),
                    ));
                }
                continuation_token = Some(tok);
            } else {
                break;
            }
        }
        Ok(pages)
    }
}

impl ObjectStore for S3ObjectStore {
    fn backend_kind(&self) -> &'static str {
        "s3"
    }

    fn describe_uri(&self) -> String {
        if self.cfg.prefix.is_empty() {
            format!("s3://{}", self.cfg.bucket)
        } else {
            format!("s3://{}/{}", self.cfg.bucket, self.cfg.prefix)
        }
    }

    fn put(&self, key: &str, body: &[u8], content_type: Option<&str>) -> Result<ObjectMeta> {
        self.put_bytes(key, body, content_type, None)
    }

    fn put_conditional(&self, key: &str, body: &[u8], etag: Option<&str>) -> Result<ObjectMeta> {
        self.put_bytes(key, body, Some("application/json"), Some(etag))
    }

    fn put_file_conditional(
        &self,
        key: &str,
        path: &Path,
        expected: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.send_file(key, path, Some(expected), None)
    }

    fn put_file_conditional_with_sha256(
        &self,
        key: &str,
        path: &Path,
        expected: Option<&str>,
        known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.send_file(key, path, Some(expected), known_sha256)
    }

    fn put_file(&self, key: &str, path: &Path) -> Result<ObjectMeta> {
        self.send_file(key, path, None, None)
    }

    fn put_file_with_sha256(
        &self,
        key: &str,
        path: &Path,
        known_sha256: Option<&str>,
    ) -> Result<ObjectMeta> {
        self.send_file(key, path, None, known_sha256)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.get_with_etag(key)?.map(|(bytes, _)| bytes))
    }

    fn get_with_etag(&self, key: &str) -> Result<Option<(Vec<u8>, Option<String>)>> {
        const MAX_IN_MEMORY_GET_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB cap (use get_to_file for larger blobs)
        self.send_get_with_reader("S3 GET", key, |resp, full_key| {
            let expected_len = resp
                .header("Content-Length")
                .and_then(|s| s.trim().parse::<u64>().ok());
            if let Some(exp) = expected_len
                && exp > MAX_IN_MEMORY_GET_BYTES
            {
                return Err(GetConsumeError::Fatal(SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!(
                        "S3 GET '{full_key}' Content-Length ({exp} bytes) exceeds in-memory cap ({MAX_IN_MEMORY_GET_BYTES} bytes)"
                    ),
                )));
            }
            let etag = resp.header("ETag").map(|s| s.trim_matches('"').to_string());
            let mut buf = Vec::with_capacity(
                expected_len
                    .map(|n| (n as usize).min(16 * 1024 * 1024))
                    .unwrap_or(0),
            );
            resp.into_reader()
                .take(MAX_IN_MEMORY_GET_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| {
                    GetConsumeError::Retryable(format!("S3 GET '{full_key}' body read error: {e}"))
                })?;
            if buf.len() as u64 > MAX_IN_MEMORY_GET_BYTES {
                return Err(GetConsumeError::Fatal(SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!(
                        "S3 GET '{full_key}' body exceeded in-memory cap ({MAX_IN_MEMORY_GET_BYTES} bytes)"
                    ),
                )));
            }
            if let Some(exp) = expected_len
                && (buf.len() as u64) != exp
            {
                return Err(GetConsumeError::Retryable(format!(
                    "S3 GET '{full_key}' truncated body: expected {exp} bytes, got {}",
                    buf.len()
                )));
            }
            Ok((buf, etag))
        })
    }

    fn get_to_file(&self, key: &str, local_path: &Path) -> Result<bool> {
        let written = self.send_get_with_reader("S3 GET_TO_FILE", key, |resp, full_key| {
            let expected_len = resp
                .header("Content-Length")
                .and_then(|s| s.trim().parse::<u64>().ok());
            let parent = local_path.parent().unwrap_or_else(|| Path::new("."));
            fs::create_dir_all(parent).map_err(|e| GetConsumeError::Fatal(e.into()))?;
            let mut tmp = tempfile::Builder::new()
                .prefix(".rsbx_s3get_")
                .tempfile_in(parent)
                .map_err(|e| GetConsumeError::Fatal(e.into()))?;
            // Separate remote network read errors (Retryable) from local disk write errors
            // like ENOSPC/EDQUOT (Fatal — retrying would amplify disk pressure 3x!).
            let mut reader = resp.into_reader();
            let mut writer = std::io::BufWriter::with_capacity(64 * 1024, tmp.as_file_mut());
            let mut buf = [0u8; 64 * 1024];
            let mut copied: u64 = 0;
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        return Err(GetConsumeError::Retryable(format!(
                            "S3 GET_TO_FILE '{full_key}' read error: {e}"
                        )));
                    }
                };
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| GetConsumeError::Fatal(e.into()))?;
                copied = copied.saturating_add(n as u64);
            }
            writer
                .flush()
                .map_err(|e| GetConsumeError::Fatal(e.into()))?;
            drop(writer);
            if let Some(exp) = expected_len
                && copied != exp
            {
                return Err(GetConsumeError::Retryable(format!(
                    "S3 GET_TO_FILE '{full_key}' truncated body: expected {exp} bytes, got {copied}"
                )));
            }
            tmp.persist(local_path)
                .map_err(|e| GetConsumeError::Fatal(e.error.into()))?;
            Ok(())
        })?;
        Ok(written.is_some())
    }

    fn head(&self, key: &str) -> Result<Option<ObjectMeta>> {
        let full_key = normalize_object_key(&self.cfg.prefix, key)?;
        let (url, host, canonical_uri) = self.build_target(Some(&full_key));
        let query = BTreeMap::new();

        match with_s3_retry(true, || {
            self.signed_request("HEAD", &url, &canonical_uri, &query, &host, EMPTY_SHA256)
                .call()
                .map_err(Box::new)
        }) {
            Ok(resp) => {
                let size = resp
                    .header("Content-Length")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let etag = resp.header("ETag").map(|s| s.trim_matches('"').to_string());
                Ok(Some(ObjectMeta {
                    key: key.trim_matches('/').to_string(),
                    size,
                    etag,
                }))
            }
            Err(e) if matches!(*e, ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(map_ureq_err("S3 HEAD", &full_key, *e)),
        }
    }

    fn supports_conditional_delete(&self) -> Result<bool> {
        match self.check_conditional_delete() {
            Ok(()) => Ok(true),
            Err(e)
                if e.code == ErrorCode::ObjectStoreError
                    && e.message.contains("conditional deletion disabled") =>
            {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    fn delete_conditional(&self, key: &str, expected: &str) -> Result<()> {
        self.check_conditional_delete()?;
        self.send_delete(key, Some(Some(expected)))
    }
    fn delete(&self, key: &str) -> Result<()> {
        self.send_delete(key, None)
    }

    fn list(&self, prefix: &str) -> Result<Vec<ObjectMeta>> {
        let full_prefix = normalize_list_prefix(&self.cfg.prefix, prefix)?;
        let mut results = Vec::new();
        for page in self.list_v2_pages(&full_prefix, None, "S3 ListObjectsV2")? {
            for item in page.items {
                if item.key.starts_with(&full_prefix)
                    && let Some(logical_key) = strip_store_prefix(&self.cfg.prefix, &item.key)
                    && !logical_key.is_empty()
                {
                    results.push(ObjectMeta {
                        key: logical_key,
                        size: item.size,
                        etag: item.etag,
                    });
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

        for page in self.list_v2_pages(
            &full_prefix,
            Some(delimiter),
            "S3 ListObjectsV2(delimiter)",
        )? {
            for cp in page.common_prefixes {
                if cp.starts_with(&full_prefix)
                    && let Some(logical) = strip_store_prefix(&self.cfg.prefix, &cp)
                    && !logical.is_empty()
                {
                    prefixes.insert(logical);
                }
            }
            // Fallback for minimal S3-compatible servers that ignore `delimiter` and return `<Contents>`.
            for item in page.items {
                if item.key.starts_with(&full_prefix)
                    && let Some(logical_key) = strip_store_prefix(&self.cfg.prefix, &item.key)
                    && let Some(rest) = logical_key.strip_prefix(&logical_prefix)
                    && let Some((seg, _)) = rest.split_once(delimiter)
                    && !seg.is_empty()
                {
                    prefixes.insert(format!("{logical_prefix}{seg}{delimiter}"));
                }
            }
        }

        Ok(prefixes.into_iter().collect())
    }
}

enum GetConsumeError {
    Retryable(String),
    Fatal(SandboxError),
}

struct ListV2Page {
    items: Vec<ObjectMeta>,
    common_prefixes: Vec<String>,
    is_truncated: bool,
    next_token: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn push_list_xml_text(
    in_contents: bool,
    in_common_prefixes: bool,
    cur_tag: &str,
    val: &str,
    cur_key: &mut String,
    cur_size_buf: &mut String,
    cur_etag_buf: &mut String,
    cur_prefix: &mut String,
    is_truncated_buf: &mut String,
    next_token_buf: &mut String,
) {
    if in_contents {
        match cur_tag {
            "Key" => cur_key.push_str(val),
            "Size" => cur_size_buf.push_str(val),
            "ETag" => cur_etag_buf.push_str(val),
            _ => {}
        }
    } else if in_common_prefixes {
        if cur_tag == "Prefix" {
            cur_prefix.push_str(val);
        }
    } else {
        match cur_tag {
            "IsTruncated" => is_truncated_buf.push_str(val),
            "NextContinuationToken" => next_token_buf.push_str(val),
            _ => {}
        }
    }
}

fn parse_list_objects_v2_xml(xml: &str) -> Result<ListV2Page> {
    // Do NOT trim text globally: S3 object keys may legitimately contain leading/trailing spaces,
    // and XML text nodes can be split across multiple events.
    let mut reader = Reader::from_str(xml);

    let mut items = Vec::new();
    let mut common_prefixes = Vec::new();
    let mut is_truncated_buf = String::new();
    let mut next_token_buf = String::new();

    let mut in_contents = false;
    let mut in_common_prefixes = false;
    let mut saw_root_close = false;
    let mut cur_tag = String::new();
    let mut cur_key = String::new();
    let mut cur_prefix = String::new();
    let mut cur_size_buf = String::new();
    let mut cur_etag_buf = String::new();
    let mut saw_etag = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if tag == "Contents" {
                    in_contents = true;
                    cur_key.clear();
                    cur_size_buf.clear();
                    cur_etag_buf.clear();
                    saw_etag = false;
                } else if tag == "CommonPrefixes" {
                    in_common_prefixes = true;
                    cur_prefix.clear();
                } else {
                    if !in_contents && !in_common_prefixes {
                        match tag.as_str() {
                            "IsTruncated" => is_truncated_buf.clear(),
                            "NextContinuationToken" => next_token_buf.clear(),
                            _ => {}
                        }
                    } else if in_contents && tag == "ETag" {
                        saw_etag = true;
                    } else if in_common_prefixes && tag == "Prefix" {
                        cur_prefix.clear();
                    }
                    cur_tag = tag;
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(e.local_name().as_ref()).into_owned();
                if tag == "ListBucketResult" {
                    saw_root_close = true;
                } else if tag == "Contents" {
                    in_contents = false;
                    if !cur_key.is_empty() {
                        let cur_size = cur_size_buf.trim().parse::<u64>().unwrap_or(0);
                        let cur_etag = saw_etag
                            .then(|| cur_etag_buf.trim().trim_matches('"').to_string());
                        items.push(ObjectMeta {
                            key: std::mem::take(&mut cur_key),
                            size: cur_size,
                            etag: cur_etag,
                        });
                    }
                } else if tag == "CommonPrefixes" {
                    in_common_prefixes = false;
                } else if in_common_prefixes && tag == "Prefix" && !cur_prefix.is_empty() {
                    common_prefixes.push(std::mem::take(&mut cur_prefix));
                }
                cur_tag.clear();
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().as_ref() == b"ListBucketResult" {
                    saw_root_close = true;
                }
            }
            Ok(Event::Text(t)) => {
                let val = t
                    .unescape()
                    .map_err(|e| SandboxError::new(ErrorCode::ObjectStoreError, e.to_string()))?;
                push_list_xml_text(
                    in_contents,
                    in_common_prefixes,
                    &cur_tag,
                    &val,
                    &mut cur_key,
                    &mut cur_size_buf,
                    &mut cur_etag_buf,
                    &mut cur_prefix,
                    &mut is_truncated_buf,
                    &mut next_token_buf,
                );
            }
            Ok(Event::CData(c)) => {
                let val = String::from_utf8_lossy(c.as_ref());
                push_list_xml_text(
                    in_contents,
                    in_common_prefixes,
                    &cur_tag,
                    &val,
                    &mut cur_key,
                    &mut cur_size_buf,
                    &mut cur_etag_buf,
                    &mut cur_prefix,
                    &mut is_truncated_buf,
                    &mut next_token_buf,
                );
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(SandboxError::new(
                    ErrorCode::ObjectStoreError,
                    format!("failed to parse S3 ListObjectsV2 XML: {e}"),
                ));
            }
            _ => {}
        }
    }

    if !saw_root_close || in_contents || in_common_prefixes {
        return Err(SandboxError::new(
            ErrorCode::ObjectStoreError,
            "truncated or incomplete S3 ListObjectsV2 XML (missing </ListBucketResult>)",
        ));
    }

    let is_truncated = is_truncated_buf.trim().eq_ignore_ascii_case("true");
    let next_token = {
        let t = next_token_buf.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    };

    Ok(ListV2Page {
        items,
        common_prefixes,
        is_truncated,
        next_token,
    })
}

fn is_retryable_ureq_err(err: &ureq::Error, idempotent_retry: bool) -> bool {
    match err {
        ureq::Error::Status(429 | 503, _) => true,
        ureq::Error::Status(408 | 500 | 502 | 504, _) => idempotent_retry,
        ureq::Error::Status(_, _) => false,
        ureq::Error::Transport(_) => idempotent_retry,
    }
}

fn s3_retry_backoff(attempt: usize) {
    let ms = 100u64.saturating_mul(1u64 << attempt.min(4));
    std::thread::sleep(Duration::from_millis(ms));
}

fn with_s3_retry<F>(
    idempotent_retry: bool,
    mut f: F,
) -> std::result::Result<ureq::Response, Box<ureq::Error>>
where
    F: FnMut() -> std::result::Result<ureq::Response, Box<ureq::Error>>,
{
    let mut last_err = None;
    for attempt in 0..S3_MAX_ATTEMPTS {
        match f() {
            Ok(resp) => return Ok(resp),
            Err(e)
                if attempt + 1 < S3_MAX_ATTEMPTS
                    && is_retryable_ureq_err(&e, idempotent_retry) =>
            {
                s3_retry_backoff(attempt);
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.expect("retry loop always sets last_err"))
}

fn parse_http_endpoint(raw: &str) -> Result<(String, String, String)> {
    let trimmed = raw.trim().trim_end_matches('/');
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err(SandboxError::invalid_arg(format!(
            "S3 endpoint must start with http:// or https:// (got '{raw}')"
        )));
    };

    let (authority_raw, base_path) = match rest.split_once('/') {
        Some((a, p)) => (a, p.to_string()),
        None => (rest, String::new()),
    };

    // Strip default port (:80 for http, :443 for https) for canonical Host header
    let authority = if scheme == "http" {
        authority_raw
            .strip_suffix(":80")
            .unwrap_or(authority_raw)
            .to_string()
    } else {
        authority_raw
            .strip_suffix(":443")
            .unwrap_or(authority_raw)
            .to_string()
    };

    if authority.is_empty() {
        return Err(SandboxError::invalid_arg(format!(
            "empty host in S3 endpoint '{raw}'"
        )));
    }
    Ok((scheme, authority, base_path))
}

pub fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    crate::util::percent_encode(input, encode_slash)
}

fn hmac_sha256_array(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac_sha256_array(key, data).to_vec()
}

fn derive_sigv4_key_array(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = hmac_sha256_array(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256_array(k_date.as_slice(), region.as_bytes());
    let k_service = hmac_sha256_array(k_region.as_slice(), service.as_bytes());
    hmac_sha256_array(k_service.as_slice(), b"aws4_request")
}

pub fn derive_sigv4_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    derive_sigv4_key_array(secret, date_stamp, region, service).to_vec()
}

fn set_condition(mut req: ureq::Request, condition: Option<Option<&str>>) -> ureq::Request {
    if let Some(expected) = condition {
        req = match expected {
            Some(tag) => req.set("If-Match", &format!("\"{tag}\"")),
            None => req.set("If-None-Match", "*"),
        };
    }
    req
}

fn mutation_error(
    op: &str,
    key: &str,
    condition: Option<Option<&str>>,
    err: ureq::Error,
) -> SandboxError {
    match err {
        ureq::Error::Status(409 | 412, _) if condition.is_some() => SandboxError::new(
            ErrorCode::SyncConflict,
            format!("{op} '{key}': object changed"),
        ),
        ureq::Error::Status(404, _) if matches!(condition, Some(Some(_))) => SandboxError::new(
            ErrorCode::SyncConflict,
            format!("{op} '{key}': object disappeared"),
        ),
        other => map_ureq_err(op, key, other),
    }
}

fn map_ureq_err(op: &str, key: &str, err: ureq::Error) -> SandboxError {
    match err {
        ureq::Error::Status(code, resp) => {
            let mut buf = Vec::new();
            let _ = resp.into_reader().take(4096).read_to_end(&mut buf);
            let body = String::from_utf8_lossy(&buf);
            SandboxError::new(
                ErrorCode::ObjectStoreError,
                format!("{op} '{key}' failed with HTTP {code}: {body}"),
            )
        }
        ureq::Error::Transport(t) => SandboxError::new(
            ErrorCode::ObjectStoreError,
            format!("{op} '{key}' transport error: {t}"),
        ),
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
  <s3:Contents>
    <s3:Key>prefix/a/b.txt</s3:Key>
    <s3:Size>42</s3:Size>
    <s3:ETag>&quot;deadbeef&quot;</s3:ETag>
  </s3:Contents>
</s3:ListBucketResult>"#;
        let page = parse_list_objects_v2_xml(xml).unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.next_token.as_deref(), Some("tok-next-1"));
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].key, "prefix/a/b.txt");
        assert_eq!(page.items[0].size, 42);
        assert_eq!(page.items[0].etag.as_deref(), Some("deadbeef"));
    }
}
