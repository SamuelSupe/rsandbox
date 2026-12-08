use crate::crypto::constant_time_eq;
use crate::storage::sqlite::{KeychainEntry, KeychainMeta};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// Holds host-side decrypted keychain entries and per-exec bearer token; zeroized on drop.
pub struct KeychainServerContext {
    pub entries: BTreeMap<String, KeychainEntry>,
    pub token: String,
}

impl Drop for KeychainServerContext {
    fn drop(&mut self) {
        self.token.zeroize();
        for entry in self.entries.values_mut() { entry.value.zeroize(); }
    }
}

#[cfg(target_os = "linux")]
mod server {
    use super::*;
    use crate::runtime::net_gateway::{ShutdownSignal, WaitOutcome};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    const MAX_HTTP_REQ_BYTES: usize = 16 * 1024;
    const MAX_CONCURRENT_KEYCHAIN_CONNS: usize = 8;
    const CONN_READ_DEADLINE_MS: u64 = 2_000;

    struct ActiveConnGuard(Arc<AtomicUsize>);
    impl Drop for ActiveConnGuard { fn drop(&mut self) { self.0.fetch_sub(1, Ordering::AcqRel); } }

    pub fn start_keychain_http_server(listener: TcpListener, ctx: KeychainServerContext, shutdown: Arc<ShutdownSignal>) -> JoinHandle<()> {
        let _ = listener.set_nonblocking(true);
        let (shared_ctx, active_conns) = (Arc::new(ctx), Arc::new(AtomicUsize::new(0)));
        std::thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while shutdown.wait_readable(&listener) {
                workers.retain(|h| !h.is_finished());
                while !shutdown.is_stopped() {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_KEYCHAIN_CONNS {
                                active_conns.fetch_sub(1, Ordering::AcqRel);
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                                let _ = stream.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 35\r\nConnection: close\r\n\r\n{\"error\":\"too many keychain conns\"}",
                                );
                                continue;
                            }
                            let (ctx_c, sd_c, guard) = (Arc::clone(&shared_ctx), Arc::clone(&shutdown), ActiveConnGuard(Arc::clone(&active_conns)));
                            if let Ok(h) = std::thread::Builder::new().name("rsbx-keychain".into()).spawn(move || {
                                let _g = guard;
                                handle_connection(stream, &ctx_c, &sd_c);
                            }) {
                                workers.push(h);
                                if workers.len() >= MAX_CONCURRENT_KEYCHAIN_CONNS { workers.retain(|h| !h.is_finished()); }
                            }
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => { if !shutdown.is_stopped() { std::thread::sleep(Duration::from_millis(10)); } break; }
                    }
                }
            }
            for h in workers { let _ = h.join(); }
            drop(shared_ctx);
        })
    }

    fn handle_connection(mut stream: TcpStream, ctx: &KeychainServerContext, shutdown: &ShutdownSignal) {
        let _ = stream.set_nonblocking(true);
        let deadline = Instant::now() + Duration::from_millis(CONN_READ_DEADLINE_MS);
        let (mut req_buf, mut chunk, mut header_complete, mut scan_from) = (Vec::with_capacity(512), [0u8; 1024], false, 0usize);
        while req_buf.len() < MAX_HTTP_REQ_BYTES {
            let now = Instant::now();
            if now >= deadline { break; }
            let rem_ms = (deadline.duration_since(now).as_millis().min(u16::MAX as u128) as u16).max(1);
            if !matches!(shutdown.wait_readable_timeout(&stream, rem_ms), WaitOutcome::Ready) { break; }
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    req_buf.extend_from_slice(&chunk[..n]);
                    let w = &req_buf[scan_from..];
                    if w.windows(4).any(|b| b == b"\r\n\r\n") || w.windows(2).any(|b| b == b"\n\n") { header_complete = true; break; }
                    scan_from = req_buf.len().saturating_sub(3);
                }
                Err(ref e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => continue,
                Err(_) => break,
            }
        }
        chunk.zeroize();
        if shutdown.is_stopped() || !header_complete { req_buf.zeroize(); return; }
        let mut resp = match std::str::from_utf8(&req_buf) {
            Ok(raw_req) => handle_http_request(raw_req, ctx),
            Err(_) => json_resp(400, "Bad Request", json!({ "error": "invalid UTF-8 request" })),
        };
        req_buf.zeroize();
        let allow_hdr = if resp.status == 405 { "Allow: GET\r\n" } else { "" };
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{}\r\n",
            resp.status, resp.reason, resp.content_type, resp.body.len(), allow_hdr
        );
        let wd = Instant::now() + Duration::from_secs(2);
        let _ = shutdown.write_all_deadline(&mut stream, head.as_bytes(), wd)
            && shutdown.write_all_deadline(&mut stream, &resp.body, wd);
        resp.body.zeroize();
    }
}

#[cfg(target_os = "linux")]
pub use server::start_keychain_http_server;

#[derive(Debug, PartialEq, Eq)]
pub struct HttpResp { pub status: u16, pub reason: &'static str, pub content_type: &'static str, pub body: Vec<u8> }

fn json_resp(status: u16, reason: &'static str, payload: serde_json::Value) -> HttpResp {
    HttpResp { status, reason, content_type: "application/json; charset=utf-8", body: payload.to_string().into_bytes() }
}

pub fn handle_http_request(raw_req: &str, ctx: &KeychainServerContext) -> HttpResp {
    let mut lines = raw_req.lines();
    let Some(req_line) = lines.next() else { return json_resp(400, "Bad Request", json!({ "error": "empty request" })); };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return json_resp(400, "Bad Request", json!({ "error": "missing HTTP method or request target" }));
    };

    let mut provided_token: Option<&str> = None;
    for line in lines.map(|l| l.trim_end_matches('\r')).take_while(|l| !l.is_empty()) {
        if let Some((name, val)) = line.split_once(':') {
            let (key, val) = (name.trim(), val.trim());
            if key.eq_ignore_ascii_case("authorization") {
                if let Some((scheme, rest)) = val.split_once(' ') && scheme.eq_ignore_ascii_case("bearer") {
                    provided_token = Some(rest.trim());
                }
            } else if key.eq_ignore_ascii_case("x-keychain-token") && provided_token.is_none() {
                provided_token = Some(val);
            }
        }
    }
    if !provided_token.is_some_and(|tok| !ctx.token.is_empty() && constant_time_eq(tok.as_bytes(), ctx.token.as_bytes())) {
        return json_resp(401, "Unauthorized", json!({ "error": "missing or invalid RSANDBOX_KEYCHAIN_TOKEN" }));
    }
    if !method.eq_ignore_ascii_case("GET") {
        return json_resp(405, "Method Not Allowed", json!({ "error": "in-sandbox keychain API is strictly read-only (GET only)" }));
    }

    let (path, query) = target.split_once('?').map_or((target, None), |(p, q)| (p, Some(q)));
    if path == "/v1/keychain" || path == "/v1/keychain/" {
        let metas: Vec<KeychainMeta> = ctx.entries.values().map(|e| KeychainMeta {
            key: e.key.clone(),
            updated_at: e.updated_at.clone(),
            source: e.source,
        }).collect();
        return json_resp(200, "OK", json!({ "keys": metas }));
    }
    if let Some(encoded_key) = path.strip_prefix("/v1/keychain/") {
        let Some(decoded_key) = crate::util::percent_decode_strict(encoded_key).filter(|k| !k.is_empty()) else {
            return json_resp(400, "Bad Request", json!({ "error": "invalid or empty keychain key" }));
        };
        let Some(entry) = ctx.entries.get(&decoded_key) else {
            return json_resp(404, "Not Found", json!({ "error": format!("keychain key '{decoded_key}' not found") }));
        };
        if query.is_some_and(|q| q.split('&').any(|p| matches!(p, "raw=1" | "raw=true" | "raw=yes"))) {
            return HttpResp { status: 200, reason: "OK", content_type: "text/plain; charset=utf-8", body: entry.value.as_bytes().to_vec() };
        }
        #[derive(Serialize)]
        struct EntryRef<'a> { key: &'a str, value: &'a str, updated_at: &'a str }
        let body = serde_json::to_vec(&EntryRef { key: &entry.key, value: &entry.value, updated_at: &entry.updated_at }).unwrap_or_default();
        return HttpResp { status: 200, reason: "OK", content_type: "application/json; charset=utf-8", body };
    }
    json_resp(404, "Not Found", json!({ "error": "unknown endpoint" }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> KeychainServerContext {
        let entries = [("gitlab.password", "abc_secret_123"), ("aws/prod/key", "AKIA_TEST")]
            .into_iter()
            .map(|(k, v)| (k.to_string(), KeychainEntry {
                key: k.to_string(),
                value: v.to_string(),
                updated_at: "2026-12-04T00:00:00Z".into(),
                source: Some(crate::crypto::KeychainValueSource::Literal),
                vault_ref: None,
            }))
            .collect();
        KeychainServerContext { entries, token: "tok_test_999".into() }
    }

    #[test]
    fn keychain_http_auth_readonly_and_routing() {
        let ctx = sample_ctx();
        assert_eq!(handle_http_request("GET /v1/keychain/gitlab.password HTTP/1.1\r\nHost: 127.0.0.2\r\n\r\n", &ctx).status, 401);
        assert_eq!(handle_http_request("GET /v1/keychain/gitlab.password HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n", &ctx).status, 401);
        assert_eq!(handle_http_request("PUT /v1/keychain/gitlab.password HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n", &ctx).status, 405);

        let r_list = handle_http_request("GET /v1/keychain HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n", &ctx);
        assert_eq!(r_list.status, 200);
        let list_body = String::from_utf8(r_list.body).unwrap();
        assert!(list_body.contains("gitlab.password") && !list_body.contains("abc_secret_123"));

        let r_json = handle_http_request("GET /v1/keychain/gitlab.password HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n", &ctx);
        assert_eq!(r_json.status, 200);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&r_json.body).unwrap()["value"], "abc_secret_123");

        let r_raw = handle_http_request("GET /v1/keychain/aws%2Fprod%2Fkey?raw=1 HTTP/1.1\r\nX-Keychain-Token: tok_test_999\r\n\r\n", &ctx);
        assert_eq!((r_raw.status, r_raw.content_type), (200, "text/plain; charset=utf-8"));
        assert_eq!(String::from_utf8(r_raw.body).unwrap(), "AKIA_TEST");
        assert_eq!(handle_http_request("GET /v1/keychain/nonexistent HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n", &ctx).status, 404);
    }
}
