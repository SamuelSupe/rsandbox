use crate::error::{OrchError, Result};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const MAX_HTTP_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Client-side multi-Controller endpoint pool supporting automatic failover across
/// comma-separated URLs while remembering the most recently healthy index.
#[derive(Debug)]
pub struct EndpointPool {
    endpoints: Vec<String>,
    preferred_idx: AtomicUsize,
}

impl EndpointPool {
    pub fn parse(raw: &str) -> Result<Self> {
        let mut endpoints = Vec::new();
        for part in raw.split(',') {
            let trimmed = part.trim().trim_end_matches('/');
            if trimmed.is_empty() { continue; }
            validate_http_endpoint(trimmed)?;
            if !endpoints.iter().any(|e| e == trimmed) {
                endpoints.push(trimmed.to_string());
            }
        }
        if endpoints.is_empty() {
            return Err(OrchError::bad_request("controller URL list cannot be empty"));
        }
        Ok(Self { endpoints, preferred_idx: AtomicUsize::new(0) })
    }

    pub fn endpoints(&self) -> &[String] { &self.endpoints }

    pub fn primary_or_current(&self) -> &str {
        &self.endpoints[self.preferred_idx.load(Ordering::Acquire) % self.endpoints.len()]
    }

    pub fn execute_sync<T, E, F, P>(&self, mut call: F, should_failover: P) -> std::result::Result<T, E>
    where
        F: FnMut(&str) -> std::result::Result<T, E>,
        P: Fn(&E) -> bool,
    {
        let len = self.endpoints.len();
        let start = self.preferred_idx.load(Ordering::Acquire) % len;
        let mut last_err = None;
        for offset in 0..len {
            let idx = (start + offset) % len;
            match call(&self.endpoints[idx]) {
                Ok(val) => {
                    if offset > 0 { self.preferred_idx.store(idx, Ordering::Release); }
                    return Ok(val);
                }
                Err(err) => {
                    let failover = should_failover(&err);
                    if offset > 0 && !failover { self.preferred_idx.store(idx, Ordering::Release); }
                    if offset + 1 >= len || !failover { return Err(err); }
                    last_err = Some(err);
                }
            }
        }
        Err(last_err.expect("endpoints is non-empty"))
    }

    pub fn is_ureq_failover_error(err: &ureq::Error) -> bool {
        match err {
            ureq::Error::Transport(_) => true,
            ureq::Error::Status(code, _) => matches!(*code, 502..=504),
        }
    }

    /// True ONLY when `err` proves the request never reached a live Controller (pre-transmit transport
    /// errors or non-JSON gateway 503); Controller JSON 503s are NOT retried.
    pub fn is_ureq_pre_transmit_failover_error(err: &ureq::Error) -> bool {
        match err {
            ureq::Error::Transport(t) => matches!(
                t.kind(),
                ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::ProxyConnect
            ),
            ureq::Error::Status(503, resp) => !resp.header("content-type")
                .is_some_and(|ct| ct.to_ascii_lowercase().contains("application/json")),
            ureq::Error::Status(_, _) => false,
        }
    }

    pub fn execute_ureq<F>(&self, call: F) -> std::result::Result<ureq::Response, Box<ureq::Error>>
    where
        F: FnMut(&str) -> std::result::Result<ureq::Response, Box<ureq::Error>>,
    {
        self.execute_sync(call, |err| Self::is_ureq_failover_error(err.as_ref()))
    }

    pub fn execute_ureq_non_idempotent<F>(&self, call: F) -> std::result::Result<ureq::Response, Box<ureq::Error>>
    where
        F: FnMut(&str) -> std::result::Result<ureq::Response, Box<ureq::Error>>,
    {
        self.execute_sync(call, |err| Self::is_ureq_pre_transmit_failover_error(err.as_ref()))
    }
}

pub fn validate_http_endpoint(url: &str) -> Result<()> {
    validate_http_endpoint_with_label(url, "controller URL")
}

pub fn validate_http_endpoint_with_label(url: &str, label: &str) -> Result<()> {
    let trimmed = url.trim();
    let bad = |reason: &str| OrchError::bad_request(format!("invalid {label} '{url}': {reason}"));
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(bad("must be 1..=2048 characters"));
    }
    let rest = trimmed.strip_prefix("http://").or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| bad("must start with http:// or https://"))?;
    if trimmed.chars().any(|c| c.is_ascii_whitespace() || c.is_control() || matches!(c, '?' | '#')) {
        return Err(bad("contains whitespace, control characters, query, or fragment"));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(bad("missing host or contains userinfo"));
    }
    let (host, port_opt) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ipv6, after) = bracketed.split_once(']').ok_or_else(|| bad("unclosed IPv6 bracket"))?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':').ok_or_else(|| bad("malformed authority after IPv6 bracket"))?)
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() { return Err(bad("empty host")); }
    if let Some(p) = port_opt && p.parse::<u16>().ok().filter(|&v| v > 0).is_none() {
        return Err(OrchError::bad_request(format!("invalid {label} '{url}': invalid port '{p}'")));
    }
    Ok(())
}

/// Validates a single URL path segment against traversal, delimiters, and control characters,
/// returning its percent-encoded representation.
pub fn validate_path_segment(value: &str, label: &str) -> Result<String> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.chars().any(|c| matches!(c, '/' | '\\' | '?' | '#' | '%' | '\0') || c.is_control())
    {
        return Err(OrchError::bad_request(format!(
            "invalid {label} '{value}': must be a single non-empty path segment without '.', '..', '/', '\\', '?', '#', '%', or control characters"
        )));
    }
    Ok(encode_path_segment(value))
}

#[derive(Debug, Clone, Default)]
pub struct UreqAgentOptions<'a> {
    pub timeout_connect: Option<Duration>,
    pub timeout: Option<Duration>,
    pub timeout_read: Option<Duration>,
    pub timeout_write: Option<Duration>,
    pub max_idle_connections: Option<usize>,
    pub max_idle_connections_per_host: Option<usize>,
    pub try_proxy_from_env: bool,
    pub ca_cert_path: Option<&'a Path>,
    pub ca_cert_pem: Option<&'a [u8]>,
    pub ca_label: &'a str,
}

/// Builds a `ureq::Agent` that ALWAYS disables automatic HTTP redirects (`.redirects(0)`)
/// and optionally configures custom root CA PEM certificates via rustls.
pub fn build_ureq_agent(opts: UreqAgentOptions<'_>) -> Result<ureq::Agent> {
    let mut builder = ureq::AgentBuilder::new().redirects(0);
    if let Some(d) = opts.timeout_connect { builder = builder.timeout_connect(d); }
    if let Some(d) = opts.timeout { builder = builder.timeout(d); }
    if let Some(d) = opts.timeout_read { builder = builder.timeout_read(d); }
    if let Some(d) = opts.timeout_write { builder = builder.timeout_write(d); }
    if let Some(n) = opts.max_idle_connections { builder = builder.max_idle_connections(n); }
    if let Some(n) = opts.max_idle_connections_per_host { builder = builder.max_idle_connections_per_host(n); }
    if opts.try_proxy_from_env { builder = builder.try_proxy_from_env(true); }

    if opts.ca_cert_path.is_some() || opts.ca_cert_pem.is_some() || opts.try_proxy_from_env {
        let label = if opts.ca_label.is_empty() { "CA cert" } else { opts.ca_label };
        let mut roots = RootCertStore::empty();
        if let Some(ca_path) = opts.ca_cert_path {
            let f = std::fs::File::open(ca_path)
                .map_err(|e| OrchError::bad_request(format!("failed opening {label} '{}': {e}", ca_path.display())))?;
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut BufReader::new(f))
                .collect::<std::result::Result<_, _>>()
                .map_err(|e| OrchError::bad_request(format!("failed parsing {label} '{}': {e}", ca_path.display())))?;
            if certs.is_empty() {
                return Err(OrchError::bad_request(format!("no PEM certificates found in {label} '{}'", ca_path.display())));
            }
            for c in certs {
                roots.add(c).map_err(|e| OrchError::bad_request(format!("invalid certificate in {label}: {e}")))?;
            }
        } else if let Some(pem) = opts.ca_cert_pem {
            let mut cursor = std::io::Cursor::new(pem);
            let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cursor)
                .collect::<std::result::Result<_, _>>()
                .map_err(|e| OrchError::bad_request(format!("failed parsing {label} PEM: {e}")))?;
            if certs.is_empty() {
                return Err(OrchError::bad_request(format!("no PEM certificates found in {label}")));
            }
            for c in certs {
                roots.add(c).map_err(|e| OrchError::bad_request(format!("invalid certificate in {label}: {e}")))?;
            }
        } else {
            for c in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(c);
            }
        }
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| OrchError::internal(format!("TLS config error: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        builder = builder.tls_config(Arc::new(tls_cfg));
    }
    Ok(builder.build())
}

pub(crate) fn is_io_timeout(err: &std::io::Error) -> bool {
    matches!(err.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
}

pub fn read_ureq_body_bounded(resp: ureq::Response, max_bytes: u64, url: &str) -> Result<Vec<u8>> {
    let cap_hint = resp.header("content-length").and_then(|s| s.parse::<u64>().ok())
        .map_or(0, |n| n.min(max_bytes).min(16 * 1024 * 1024) as usize);
    let mut buf = Vec::with_capacity(cap_hint);
    resp.into_reader().take(max_bytes.saturating_add(1)).read_to_end(&mut buf).map_err(|e| {
        if is_io_timeout(&e) {
            OrchError::timeout(format!("timed out reading response body from {url}: {e}"))
        } else {
            OrchError::outcome_unknown(format!("failed reading response body from {url}: {e}"))
        }
    })?;
    if buf.len() as u64 > max_bytes {
        return Err(OrchError::internal(format!("HTTP response from {url} exceeded {max_bytes}-byte limit")));
    }
    Ok(buf)
}

pub(crate) fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<Option<bool>> {
    buf.clear();
    let mut exceeded = false;
    loop {
        let avail = match reader.fill_buf() {
            Ok(a) => a,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if avail.is_empty() {
            return Ok((!buf.is_empty() || exceeded).then_some(exceeded));
        }
        let nl_opt = avail.iter().position(|&b| b == b'\n');
        let slice = nl_opt.map_or(avail, |nl| &avail[..nl]);
        if !exceeded {
            if buf.len().saturating_add(slice.len()) > max_bytes {
                exceeded = true;
                buf.clear();
            } else {
                buf.extend_from_slice(slice);
            }
        }
        let consume_len = nl_opt.map_or(avail.len(), |nl| nl + 1);
        reader.consume(consume_len);
        if nl_opt.is_some() { return Ok(Some(exceeded)); }
    }
}

pub fn percent_encode(input: &str, preserve_slash: bool, lowercase_hex: bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') || (preserve_slash && b == b'/') {
            out.push(b as char);
        } else if lowercase_hex {
            let _ = write!(&mut out, "%{b:02x}");
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

pub(crate) fn encode_path_segment(seg: &str) -> String {
    percent_encode(seg, false, false)
}

pub fn percent_decode_strict(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_pool_parses_fails_over_and_remembers_healthy_replica() {
        let pool = EndpointPool::parse(" http://c1:8080/ , http://c2:8080 , http://c3:8080/ ").unwrap();
        assert_eq!(pool.endpoints(), &["http://c1:8080", "http://c2:8080", "http://c3:8080"]);
        assert!(EndpointPool::parse("ftp://c1:8080").is_err());
        assert!(EndpointPool::parse("http://").is_err());
        assert!(EndpointPool::parse("http://c1:8080/bad url").is_err());

        let mut visited = Vec::new();
        let out: std::result::Result<&str, u16> = pool.execute_sync(
            |url| { visited.push(url.to_string()); if url == "http://c1:8080" { Err(503) } else { Ok("ok-from-c2") } },
            |code| matches!(*code, 502..=504),
        );
        assert_eq!(out, Ok("ok-from-c2"));
        assert_eq!(visited, vec!["http://c1:8080", "http://c2:8080"]);
        assert_eq!(pool.primary_or_current(), "http://c2:8080");

        visited.clear();
        let out2: std::result::Result<&str, u16> = pool.execute_sync(|url| { visited.push(url.to_string()); Ok("fast-c2") }, |_| true);
        assert_eq!(out2, Ok("fast-c2"));
        assert_eq!(visited, vec!["http://c2:8080"]);

        visited.clear();
        let err_429: std::result::Result<&str, u16> = pool.execute_sync(|url| { visited.push(url.to_string()); Err(429) }, |code| matches!(*code, 502..=504));
        assert_eq!(err_429, Err(429));
        assert_eq!(visited, vec!["http://c2:8080"]);
    }

    #[test]
    fn test_pass3_pre_transmit_failover_distinguishes_controller_json_503() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let spawn_once = |resp_bytes: &'static [u8]| -> String {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(resp_bytes);
                }
            });
            format!("http://{addr}/v1/sandboxes")
        };

        let url_json_503 = spawn_once(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 23\r\nConnection: close\r\n\r\n{\"error\":\"unavailable\"}");
        let err_json = ureq::post(&url_json_503).send_string("{}").unwrap_err();
        assert!(!EndpointPool::is_ureq_pre_transmit_failover_error(&err_json), "controller JSON 503 must NOT fail over non-idempotent POST");

        let url_gw_503 = spawn_once(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nno upstream");
        let err_gw = ureq::post(&url_gw_503).send_string("{}").unwrap_err();
        assert!(EndpointPool::is_ureq_pre_transmit_failover_error(&err_gw), "non-JSON gateway 503 should allow pre-transmit failover");
    }

    #[test]
    fn shared_ureq_agent_disables_redirects_and_validates_ca_and_urls() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};

        let target_hit = Arc::new(AtomicBool::new(false));
        let target_hit_srv = Arc::clone(&target_hit);
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = target_listener.accept() {
                target_hit_srv.store(true, Ordering::Release);
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });

        let redir_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_addr = redir_listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = redir_listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/stolen\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let agent = build_ureq_agent(UreqAgentOptions {
            timeout_connect: Some(Duration::from_secs(2)),
            timeout: Some(Duration::from_secs(2)),
            ..Default::default()
        }).unwrap();
        let resp = agent
            .get(&format!("http://{redir_addr}/v1/sandboxes"))
            .set("Authorization", "Bearer top-secret")
            .call()
            .unwrap();
        assert_eq!(resp.status(), 302, "shared agent must NOT follow redirects");
        std::thread::sleep(Duration::from_millis(50));
        assert!(!target_hit.load(Ordering::Acquire), "redirect target must never be contacted");

        // Invalid custom CA PEM fails closed.
        assert!(build_ureq_agent(UreqAgentOptions {
            ca_cert_pem: Some(b"not-a-pem-cert"),
            ca_label: "test CA",
            ..Default::default()
        }).is_err());

        // Endpoint URL validation rejects query/fragment/userinfo.
        assert!(validate_http_endpoint_with_label("http://worker:8081", "rpc_url").is_ok());
        for bad in [
            "http://worker:8081?x=1",
            "http://worker:8081#frag",
            "http://user:pass@worker:8081",
            "ftp://worker:8081",
            "http://:8081",
        ] {
            assert!(validate_http_endpoint_with_label(bad, "rpc_url").is_err(), "must reject {bad}");
        }

        // Path segment validation rejects traversal and delimiters.
        assert_eq!(validate_path_segment("sbx-1", "sandbox").unwrap(), "sbx-1");
        for bad in ["", ".", "..", "a/b", "a\\b", "a?x=1", "a#frag", "a%2fb", "a\nb", "a\0b"] {
            assert!(validate_path_segment(bad, "sandbox").is_err(), "must reject {bad:?}");
        }
    }
}
