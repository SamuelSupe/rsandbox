use crate::error::{OrchError, Result};
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};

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

fn validate_http_endpoint(url: &str) -> Result<()> {
    let bad = |reason: &str| OrchError::bad_request(format!("invalid controller URL '{url}': {reason}"));
    let rest = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://"))
        .ok_or_else(|| bad("must start with http:// or https://"))?;
    if url.chars().any(|c| c.is_ascii_whitespace() || c.is_control() || matches!(c, '?' | '#')) {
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
        return Err(OrchError::bad_request(format!("invalid controller URL '{url}': invalid port '{p}'")));
    }
    Ok(())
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
}
