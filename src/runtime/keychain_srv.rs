use crate::crypto::constant_time_eq;
use crate::storage::sqlite::{KeychainEntry, KeychainMeta};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
use crate::runtime::net_gateway::{ShutdownSignal, WaitOutcome};
#[cfg(target_os = "linux")]
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::net::{TcpListener, TcpStream};
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::thread::JoinHandle;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
const MAX_HTTP_REQ_BYTES: usize = 16 * 1024;
#[cfg(target_os = "linux")]
const MAX_CONCURRENT_KEYCHAIN_CONNS: usize = 8;
#[cfg(target_os = "linux")]
const CONN_READ_DEADLINE_MS: u64 = 2_000;

/// Holds the host-side decrypted keychain entries and per-exec bearer token for the
/// read-only in-sandbox HTTP server. All secret material is zeroized on drop.
pub struct KeychainServerContext {
    pub entries: BTreeMap<String, KeychainEntry>,
    pub token: String,
}

impl Drop for KeychainServerContext {
    fn drop(&mut self) {
        self.token.zeroize();
        for entry in self.entries.values_mut() {
            entry.value.zeroize();
        }
    }
}

#[cfg(target_os = "linux")]
struct ActiveConnGuard(Arc<AtomicUsize>);

#[cfg(target_os = "linux")]
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(target_os = "linux")]
pub fn start_keychain_http_server(
    listener: TcpListener,
    ctx: KeychainServerContext,
    shutdown: Arc<ShutdownSignal>,
) -> JoinHandle<()> {
    let _ = listener.set_nonblocking(true);
    let shared_ctx = Arc::new(ctx);
    let active_conns = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        while shutdown.wait_readable(&listener) {
            // Reap finished connection threads to keep handle vector bounded
            workers.retain(|h| !h.is_finished());
            loop {
                if shutdown.is_stopped() {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _peer)) => {
                        let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                        if prev >= MAX_CONCURRENT_KEYCHAIN_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
                            let _ = stream.write_all(
                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 35\r\nConnection: close\r\n\r\n{\"error\":\"too many keychain conns\"}",
                            );
                            continue;
                        }
                        let ctx_clone = Arc::clone(&shared_ctx);
                        let sd_clone = Arc::clone(&shutdown);
                        let guard = ActiveConnGuard(Arc::clone(&active_conns));
                        if let Ok(handle) = std::thread::Builder::new()
                            .name("rsbx-keychain".to_string())
                            .spawn(move || {
                                let _g = guard;
                                handle_connection(stream, &ctx_clone, &sd_clone);
                            })
                        {
                            workers.push(handle);
                            if workers.len() >= MAX_CONCURRENT_KEYCHAIN_CONNS {
                                workers.retain(|h| !h.is_finished());
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if shutdown.is_stopped() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                        break;
                    }
                }
            }
        }
        // Wait for all in-flight connection workers (each wakes instantaneously via `shutdown`)
        // so `shared_ctx` drops to refcount 0 and zeroizes all decrypted secrets before returning!
        for h in workers {
            let _ = h.join();
        }
        drop(shared_ctx);
    })
}

#[cfg(target_os = "linux")]
fn handle_connection(mut stream: TcpStream, ctx: &KeychainServerContext, shutdown: &ShutdownSignal) {
    let _ = stream.set_nonblocking(true);

    let deadline = Instant::now() + Duration::from_millis(CONN_READ_DEADLINE_MS);
    let mut req_buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let mut header_complete = false;
    let mut scan_from = 0usize;
    while req_buf.len() < MAX_HTTP_REQ_BYTES {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem_ms = deadline.duration_since(now).as_millis().min(u16::MAX as u128) as u16;
        match shutdown.wait_readable_timeout(&stream, rem_ms.max(1)) {
            WaitOutcome::Ready => {}
            WaitOutcome::Timeout | WaitOutcome::Shutdown => break,
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                req_buf.extend_from_slice(&chunk[..n]);
                let window = &req_buf[scan_from..];
                if window.windows(4).any(|w| w == b"\r\n\r\n")
                    || window.windows(2).any(|w| w == b"\n\n")
                {
                    header_complete = true;
                    break;
                }
                scan_from = req_buf.len().saturating_sub(3);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    chunk.zeroize();

    if shutdown.is_stopped() || !header_complete {
        req_buf.zeroize();
        return;
    }

    // Zero-copy UTF-8 validation (never allocates an unzeroized heap String copy of Authorization).
    let mut resp = match std::str::from_utf8(&req_buf) {
        Ok(raw_req) => handle_http_request(raw_req, ctx),
        Err(_) => json_resp(400, "Bad Request", json!({ "error": "invalid UTF-8 request" })),
    };
    req_buf.zeroize();

    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{}\r\n",
        resp.status,
        resp.reason,
        resp.content_type,
        resp.body.len(),
        if resp.status == 405 {
            "Allow: GET\r\n"
        } else {
            ""
        }
    );
    let write_deadline = Instant::now() + Duration::from_secs(2);
    let _ = shutdown.write_all_deadline(&mut stream, head.as_bytes(), write_deadline)
        && shutdown.write_all_deadline(&mut stream, &resp.body, write_deadline);
    resp.body.zeroize();
}

#[derive(Debug, PartialEq, Eq)]
pub struct HttpResp {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

fn json_resp(status: u16, reason: &'static str, payload: serde_json::Value) -> HttpResp {
    HttpResp {
        status,
        reason,
        content_type: "application/json; charset=utf-8",
        body: payload.to_string().into_bytes(),
    }
}

pub fn handle_http_request(raw_req: &str, ctx: &KeychainServerContext) -> HttpResp {
    let mut lines = raw_req.lines();
    let Some(req_line) = lines.next() else {
        return json_resp(400, "Bad Request", json!({ "error": "empty request" }));
    };
    let mut parts = req_line.split_whitespace();
    let Some(method) = parts.next() else {
        return json_resp(400, "Bad Request", json!({ "error": "missing HTTP method" }));
    };
    let Some(target) = parts.next() else {
        return json_resp(400, "Bad Request", json!({ "error": "missing request target" }));
    };

    // Parse headers to extract bearer token (case-insensitive)
    let mut provided_token: Option<&str> = None;
    for line in lines {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let key = name.trim();
            let val = val.trim();
            if key.eq_ignore_ascii_case("authorization") {
                if let Some((scheme, rest)) = val.split_once(' ')
                    && scheme.eq_ignore_ascii_case("bearer")
                {
                    provided_token = Some(rest.trim());
                }
            } else if key.eq_ignore_ascii_case("x-keychain-token") && provided_token.is_none() {
                provided_token = Some(val);
            }
        }
    }

    let authed = provided_token
        .is_some_and(|tok| !ctx.token.is_empty() && constant_time_eq(tok.as_bytes(), ctx.token.as_bytes()));
    if !authed {
        return json_resp(
            401,
            "Unauthorized",
            json!({ "error": "missing or invalid RSANDBOX_KEYCHAIN_TOKEN" }),
        );
    }

    if !method.eq_ignore_ascii_case("GET") {
        return json_resp(
            405,
            "Method Not Allowed",
            json!({ "error": "in-sandbox keychain API is strictly read-only (GET only)" }),
        );
    }

    let (path, query) = target
        .split_once('?')
        .map(|(p, q)| (p, Some(q)))
        .unwrap_or((target, None));

    if path == "/v1/keychain" || path == "/v1/keychain/" {
        let metas: Vec<KeychainMeta> = ctx
            .entries
            .values()
            .map(|e| KeychainMeta {
                key: e.key.clone(),
                updated_at: e.updated_at.clone(),
            })
            .collect();
        return json_resp(200, "OK", json!({ "keys": metas }));
    }

    if let Some(encoded_key) = path.strip_prefix("/v1/keychain/") {
        let Some(decoded_key) = percent_decode(encoded_key) else {
            return json_resp(400, "Bad Request", json!({ "error": "invalid percent-encoding in key" }));
        };
        if decoded_key.is_empty() {
            return json_resp(400, "Bad Request", json!({ "error": "empty keychain key" }));
        }
        let Some(entry) = ctx.entries.get(&decoded_key) else {
            return json_resp(
                404,
                "Not Found",
                json!({ "error": format!("keychain key '{decoded_key}' not found") }),
            );
        };
        let raw_mode = query.is_some_and(|q| {
            q.split('&').any(|pair| {
                matches!(pair, "raw=1" | "raw=true" | "raw=yes")
            })
        });
        if raw_mode {
            return HttpResp {
                status: 200,
                reason: "OK",
                content_type: "text/plain; charset=utf-8",
                body: entry.value.as_bytes().to_vec(),
            };
        }
        #[derive(Serialize)]
        struct KeychainEntryRef<'a> {
            key: &'a str,
            value: &'a str,
            updated_at: &'a str,
        }
        let body = serde_json::to_vec(&KeychainEntryRef {
            key: &entry.key,
            value: &entry.value,
            updated_at: &entry.updated_at,
        })
        .unwrap_or_default();
        return HttpResp {
            status: 200,
            reason: "OK",
            content_type: "application/json; charset=utf-8",
            body,
        };
    }

    json_resp(404, "Not Found", json!({ "error": "unknown endpoint" }))
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> KeychainServerContext {
        let mut entries = BTreeMap::new();
        entries.insert(
            "gitlab.password".to_string(),
            KeychainEntry {
                key: "gitlab.password".to_string(),
                value: "abc_secret_123".to_string(),
                updated_at: "2026-12-04T00:00:00Z".to_string(),
            },
        );
        entries.insert(
            "aws/prod/key".to_string(),
            KeychainEntry {
                key: "aws/prod/key".to_string(),
                value: "AKIA_TEST".to_string(),
                updated_at: "2026-12-04T00:00:00Z".to_string(),
            },
        );
        KeychainServerContext {
            entries,
            token: "tok_test_999".to_string(),
        }
    }

    #[test]
    fn keychain_http_auth_readonly_and_routing() {
        let ctx = sample_ctx();

        // Missing token -> 401
        let r_unauth = handle_http_request("GET /v1/keychain/gitlab.password HTTP/1.1\r\nHost: 127.0.0.2\r\n\r\n", &ctx);
        assert_eq!(r_unauth.status, 401);

        // Wrong token -> 401
        let r_bad = handle_http_request(
            "GET /v1/keychain/gitlab.password HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n",
            &ctx,
        );
        assert_eq!(r_bad.status, 401);

        // Non-GET with valid token -> 405
        let r_put = handle_http_request(
            "PUT /v1/keychain/gitlab.password HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n",
            &ctx,
        );
        assert_eq!(r_put.status, 405);

        // List keys returns metadata only (no secret values)
        let r_list = handle_http_request(
            "GET /v1/keychain HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n",
            &ctx,
        );
        assert_eq!(r_list.status, 200);
        let list_body = String::from_utf8(r_list.body).unwrap();
        assert!(list_body.contains("gitlab.password"));
        assert!(!list_body.contains("abc_secret_123"));

        // JSON get
        let r_json = handle_http_request(
            "GET /v1/keychain/gitlab.password HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n",
            &ctx,
        );
        assert_eq!(r_json.status, 200);
        let val: serde_json::Value = serde_json::from_slice(&r_json.body).unwrap();
        assert_eq!(val["value"], "abc_secret_123");

        // Raw get with percent-encoded slash and X-Keychain-Token header
        let r_raw = handle_http_request(
            "GET /v1/keychain/aws%2Fprod%2Fkey?raw=1 HTTP/1.1\r\nX-Keychain-Token: tok_test_999\r\n\r\n",
            &ctx,
        );
        assert_eq!(r_raw.status, 200);
        assert_eq!(r_raw.content_type, "text/plain; charset=utf-8");
        assert_eq!(String::from_utf8(r_raw.body).unwrap(), "AKIA_TEST");

        // Missing key -> 404
        let r_404 = handle_http_request(
            "GET /v1/keychain/nonexistent HTTP/1.1\r\nAuthorization: Bearer tok_test_999\r\n\r\n",
            &ctx,
        );
        assert_eq!(r_404.status, 404);
    }
}
