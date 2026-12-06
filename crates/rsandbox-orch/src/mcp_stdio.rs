use crate::endpoint_pool::{
    EndpointPool, MAX_HTTP_BODY_BYTES, encode_path_segment, read_bounded_line,
    read_ureq_body_bounded,
};
use crate::error::Result;
use clap::Args;
use rsandbox::telemetry::{
    HEADER_REQUEST_ID, inject_current_trace_headers, sanitize_or_generate_request_id,
};
use serde_json::{Value, json};
use std::io::Write;
use std::time::Duration;

const MAX_STDIO_LINE_BYTES: usize = 24 * 1024 * 1024;
const MAX_STDIO_ERR_BODY_BYTES: u64 = 1024 * 1024;

/// Pure JSON-RPC stdio-to-HTTP protocol bridge for local MCP hosts (Claude Desktop, Cursor,
/// Antigravity, etc.).
///
/// Never spawns or manipulates `rsandbox` directly; every line read from `stdin` is forwarded
/// strictly to the Orchestrator's `/mcp` or `/mcp/sandboxes/{sandbox}` Streamable HTTP endpoint.
#[derive(Debug, Args)]
pub struct McpStdioArgs {
    /// Orchestrator Controller / Standalone HTTP base URL (or comma-separated failover URLs)
    #[arg(
        long,
        env = "RSANDBOXD_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub url: String,

    /// Optional pinned sandbox ID or name (binds to `/mcp/sandboxes/{sandbox}`)
    #[arg(long)]
    pub sandbox: Option<String>,

    /// Optional API Bearer token
    #[arg(long, env = "RSANDBOXD_MCP_TOKEN")]
    pub token: Option<String>,

    /// HTTP request timeout in seconds for long-running sandbox tools
    #[arg(long, default_value_t = 300)]
    pub timeout_secs: u64,
}

pub fn run_mcp_stdio(args: McpStdioArgs) -> Result<()> {
    let mut args = args;
    // Treat blank/whitespace token env vars as unset so we never send an empty `Bearer ` header.
    args.token = args
        .token
        .and_then(|t| (!t.trim().is_empty()).then_some(t))
        .or_else(|| {
            std::env::var("RSANDBOXD_API_TOKEN")
                .ok()
                .filter(|t| !t.trim().is_empty())
        });
    let pool = EndpointPool::parse(&args.url)?;
    let path_suffix = match args.sandbox.as_deref().map(str::trim) {
        Some(sbx) if !sbx.is_empty() => format!("/mcp/sandboxes/{}", encode_path_segment(sbx)),
        _ => "/mcp".to_string(),
    };

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(args.timeout_secs.max(1)))
        .build();

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut session_id: Option<String> = None;
    let mut line_bytes = Vec::with_capacity(4096);

    while let Some(exceeded) = read_bounded_line(&mut reader, &mut line_bytes, MAX_STDIO_LINE_BYTES)?
    {
        if exceeded {
            let err_payload = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": {
                    "code": -32600,
                    "message": format!("JSON-RPC line exceeded maximum allowed size ({MAX_STDIO_LINE_BYTES} bytes)")
                }
            });
            writeln!(out, "{err_payload}")?;
            out.flush()?;
            continue;
        }
        let line_str = match std::str::from_utf8(&line_bytes) {
            Ok(s) => s,
            Err(e) => {
                let err_payload = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("invalid UTF-8 JSON-RPC input: {e}") }
                });
                writeln!(out, "{err_payload}")?;
                out.flush()?;
                continue;
            }
        };
        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Validate JSON locally so malformed stdin frames immediately return `-32700` without
        // wasting an HTTP round-trip or mis-classifying idempotency.
        let parsed_req = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_payload = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                writeln!(out, "{err_payload}")?;
                out.flush()?;
                continue;
            }
        };
        let idempotent = is_idempotent_mcp_request(Some(&parsed_req));
        let req_id = sanitize_or_generate_request_id(None);
        let req_span = tracing::info_span!(
            "mcp_stdio.request",
            request_id = %req_id,
            sandbox_id = args.sandbox.as_deref().unwrap_or(""),
        );
        let _span_guard = req_span.enter();
        let mut trace_headers = Vec::with_capacity(2);
        inject_current_trace_headers(&mut trace_headers);
        let call = |base: &str| {
            let endpoint = format!("{}{path_suffix}", base.trim_end_matches('/'));
            let mut req = agent
                .post(&endpoint)
                .set("Content-Type", "application/json")
                .set("Accept", "application/json")
                .set(HEADER_REQUEST_ID, &req_id);
            for (k, v) in &trace_headers {
                req = req.set(k, v);
            }
            if let Some(ref tok) = args.token {
                req = req.set("Authorization", &format!("Bearer {tok}"));
            }
            if let Some(ref sid) = session_id {
                req = req.set("Mcp-Session-Id", sid);
            }
            req.send_string(trimmed).map_err(Box::new)
        };
        let send_res = if idempotent {
            pool.execute_ureq(call)
        } else {
            pool.execute_ureq_non_idempotent(call)
        };

        match send_res {
            Ok(resp) => {
                if let Some(sid) = resp.header("mcp-session-id")
                    && !sid.is_empty()
                {
                    session_id = Some(sid.to_string());
                }
                if resp.status() == 202 {
                    continue;
                }
                let raw_bytes = match read_ureq_body_bounded(resp, MAX_HTTP_BODY_BYTES, &path_suffix)
                {
                    Ok(b) => b,
                    Err(e) => {
                        let msg = format!("failed reading orchestrator MCP response body: {e}");
                        write_synthesized_error(&mut out, Some(&parsed_req), &msg)?;
                        continue;
                    }
                };
                let body = String::from_utf8_lossy(&raw_bytes);
                let compact = body.trim();
                if compact.is_empty() {
                    write_synthesized_error(
                        &mut out,
                        Some(&parsed_req),
                        "orchestrator MCP returned unexpected empty HTTP 200 body",
                    )?;
                    continue;
                }
                // Strictly enforce valid single-line JSON-RPC NDJSON framing on stdout; fast-path
                // already-compact single-line JSON without allocating a `serde_json::Value` DOM.
                if !compact.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r') {
                    match serde_json::from_str::<serde::de::IgnoredAny>(compact) {
                        Ok(_) => {
                            writeln!(out, "{compact}")?;
                            out.flush()?;
                        }
                        Err(e) => {
                            emit_non_json_error(&mut out, Some(&parsed_req), compact, &e)?;
                        }
                    }
                } else {
                    match serde_json::from_str::<Value>(compact) {
                        Ok(parsed) => {
                            writeln!(out, "{parsed}")?;
                            out.flush()?;
                        }
                        Err(e) => {
                            emit_non_json_error(&mut out, Some(&parsed_req), compact, &e)?;
                        }
                    }
                }
            }
            Err(err) => match *err {
                ureq::Error::Status(status, resp) => {
                    let compact = read_ureq_body_bounded(resp, MAX_STDIO_ERR_BODY_BYTES, &path_suffix)
                        .map(|b| String::from_utf8_lossy(&b).into_owned())
                        .unwrap_or_default();
                    let msg = format!("orchestrator MCP HTTP {status}: {}", compact.trim());
                    write_synthesized_error(&mut out, Some(&parsed_req), &msg)?;
                }
                e => {
                    let msg = format!("orchestrator MCP transport error: {e}");
                    write_synthesized_error(&mut out, Some(&parsed_req), &msg)?;
                }
            },
        }
    }

    // Best-effort graceful session termination on stdin EOF with a short 3s deadline
    if let Some(ref sid) = session_id {
        let endpoint = format!("{}{path_suffix}", pool.primary_or_current());
        let mut del = agent
            .delete(&endpoint)
            .timeout(Duration::from_secs(3))
            .set("Mcp-Session-Id", sid);
        if let Some(ref tok) = args.token {
            del = del.set("Authorization", &format!("Bearer {tok}"));
        }
        let _ = del.call();
    }

    Ok(())
}

/// Returns `true` iff every JSON-RPC method in the payload is strictly read-only/idempotent
/// (`initialize`, `ping`, `tools/list`, or `notifications/*`), making post-send retry safe.
fn is_idempotent_mcp_request(parsed_req: Option<&Value>) -> bool {
    fn is_safe_obj(v: &Value) -> bool {
        let Some(method) = v.as_object().and_then(|o| o.get("method")).and_then(|m| m.as_str())
        else {
            return false;
        };
        matches!(method, "initialize" | "ping" | "tools/list")
            || method.starts_with("notifications/")
    }
    match parsed_req {
        Some(v @ Value::Object(_)) => is_safe_obj(v),
        Some(Value::Array(items)) => !items.is_empty() && items.iter().all(is_safe_obj),
        _ => false,
    }
}

fn write_synthesized_error<W: Write>(
    out: &mut W,
    parsed_req: Option<&Value>,
    message: &str,
) -> Result<()> {
    if let Some(err_payload) = synthesize_error_response(parsed_req, message) {
        writeln!(out, "{err_payload}")?;
        out.flush()?;
    }
    Ok(())
}

fn emit_non_json_error<W: Write>(
    out: &mut W,
    parsed_req: Option<&Value>,
    compact: &str,
    err: &serde_json::Error,
) -> Result<()> {
    let preview: String = compact.chars().take(200).collect();
    let msg = format!("orchestrator MCP returned non-JSON response ({err}): {preview}");
    write_synthesized_error(out, parsed_req, &msg)
}

/// Synthesizes a valid JSON-RPC 2.0 error response (for single object OR batch array requests)
/// when the Orchestrator HTTP endpoint is unreachable or returns an HTTP-level error.
fn synthesize_error_response(parsed_req: Option<&Value>, message: &str) -> Option<Value> {
    match parsed_req? {
        Value::Object(obj) => obj.get("id").cloned().map(|id| {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32603, "message": message }
            })
        }),
        Value::Array(items) => {
            let errs: Vec<Value> = items
                .iter()
                .filter_map(|item| item.as_object()?.get("id").cloned())
                .map(|id| {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32603, "message": message }
                    })
                })
                .collect();
            if errs.is_empty() {
                None
            } else {
                Some(Value::Array(errs))
            }
        }
        _ => None,
    }
}
