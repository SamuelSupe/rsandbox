use crate::endpoint_pool::{
    EndpointPool, MAX_HTTP_BODY_BYTES, UreqAgentOptions, build_ureq_agent, read_bounded_line,
    read_ureq_body_bounded, validate_path_segment,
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
/// Antigravity, etc.), forwarding stdin lines to `/mcp` or `/mcp/sandboxes/{sandbox}`.
#[derive(Debug, Args)]
pub struct McpStdioArgs {
    /// Orchestrator Controller / Standalone HTTP base URL (or comma-separated failover URLs)
    #[arg(long, env = "RSANDBOXD_URL", default_value = "http://127.0.0.1:8080")]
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

fn write_rpc_err<W: Write>(out: &mut W, code: i64, message: String) -> Result<()> {
    writeln!(out, "{}", json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": code, "message": message } }))?;
    out.flush()?;
    Ok(())
}

pub fn run_mcp_stdio(args: McpStdioArgs) -> Result<()> {
    run_mcp_stdio_with_resolver(args, &rsandbox::secret::SecretResolver::empty())
}

pub fn run_mcp_stdio_with_resolver(mut args: McpStdioArgs, resolver: &rsandbox::secret::SecretResolver) -> Result<()> {
    let resolved_mcp = resolver
        .resolve_optional(args.token.as_deref(), "mcp_token")
        .map_err(crate::error::OrchError::from)?;
    args.token = match resolved_mcp {
        Some(t) if !t.trim().is_empty() => Some(t.to_string()),
        _ => {
            let api_env = std::env::var("RSANDBOXD_API_TOKEN").ok();
            resolver
                .resolve_optional(api_env.as_deref(), "api_token")
                .map_err(crate::error::OrchError::from)?
                .filter(|t| !t.trim().is_empty())
                .map(|z| z.to_string())
        }
    };
    let pool = EndpointPool::parse(&args.url)?;
    let path_suffix = resolve_mcp_path_suffix(args.sandbox.as_deref())?;
    let agent = build_ureq_agent(UreqAgentOptions {
        timeout_connect: Some(Duration::from_secs(10)),
        timeout: Some(Duration::from_secs(args.timeout_secs.max(1))),
        ..Default::default()
    })?;

    let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
    let (mut reader, mut out) = (stdin.lock(), stdout.lock());
    let mut session_id: Option<String> = None;
    let mut line_bytes = Vec::with_capacity(4096);

    while let Some(exceeded) = read_bounded_line(&mut reader, &mut line_bytes, MAX_STDIO_LINE_BYTES)? {
        if exceeded {
            write_rpc_err(&mut out, -32600, format!("JSON-RPC line exceeded maximum allowed size ({MAX_STDIO_LINE_BYTES} bytes)"))?;
            continue;
        }
        let line_str = match std::str::from_utf8(&line_bytes) {
            Ok(s) => s,
            Err(e) => { write_rpc_err(&mut out, -32700, format!("invalid UTF-8 JSON-RPC input: {e}"))?; continue; }
        };
        let trimmed = line_str.trim();
        if trimmed.is_empty() { continue; }
        let parsed_req = match serde_json::from_str::<Value>(trimmed) {
            Ok(v) => v,
            Err(e) => { write_rpc_err(&mut out, -32700, format!("parse error: {e}"))?; continue; }
        };

        let req_id = sanitize_or_generate_request_id(None);
        let req_span = tracing::info_span!("mcp_stdio.request", request_id = %req_id, sandbox_id = args.sandbox.as_deref().unwrap_or(""));
        let _span_guard = req_span.enter();
        let mut trace_headers = Vec::with_capacity(2);
        inject_current_trace_headers(&mut trace_headers);

        let call = |base: &str| {
            let mut req = agent.post(&format!("{}{path_suffix}", base.trim_end_matches('/')))
                .set("Content-Type", "application/json")
                .set("Accept", "application/json")
                .set(HEADER_REQUEST_ID, &req_id);
            for (k, v) in &trace_headers { req = req.set(k, v); }
            if let Some(ref tok) = args.token { req = req.set("Authorization", &format!("Bearer {tok}")); }
            if let Some(ref sid) = session_id { req = req.set("Mcp-Session-Id", sid); }
            req.send_string(trimmed).map_err(Box::new)
        };
        let send_res = if is_idempotent_mcp_request(Some(&parsed_req)) {
            pool.execute_ureq(call)
        } else {
            pool.execute_ureq_non_idempotent(call)
        };

        match send_res {
            Ok(resp) => {
                if (300..400).contains(&resp.status()) {
                    write_synthesized_error(
                        &mut out,
                        Some(&parsed_req),
                        &format!("orchestrator MCP returned HTTP {} redirect; redirects are disabled", resp.status()),
                    )?;
                    continue;
                }
                if let Some(sid) = resp.header("mcp-session-id") && !sid.is_empty() {
                    session_id = Some(sid.to_string());
                }
                if resp.status() == 202 { continue; }
                let raw_bytes = match read_ureq_body_bounded(resp, MAX_HTTP_BODY_BYTES, &path_suffix) {
                    Ok(b) => b,
                    Err(e) => { write_synthesized_error(&mut out, Some(&parsed_req), &format!("failed reading orchestrator MCP response body: {e}"))?; continue; }
                };
                let body = String::from_utf8_lossy(&raw_bytes);
                let compact = body.trim();
                if compact.is_empty() {
                    write_synthesized_error(&mut out, Some(&parsed_req), "orchestrator MCP returned unexpected empty HTTP 200 body")?;
                    continue;
                }
                // Fast-path already-compact single-line JSON without allocating a Value DOM.
                if !compact.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r') {
                    match serde_json::from_str::<serde::de::IgnoredAny>(compact) {
                        Ok(_) => { writeln!(out, "{compact}")?; out.flush()?; }
                        Err(e) => emit_non_json_error(&mut out, Some(&parsed_req), compact, &e)?,
                    }
                } else {
                    match serde_json::from_str::<Value>(compact) {
                        Ok(parsed) => { writeln!(out, "{parsed}")?; out.flush()?; }
                        Err(e) => emit_non_json_error(&mut out, Some(&parsed_req), compact, &e)?,
                    }
                }
            }
            Err(err) => {
                let msg = match *err {
                    ureq::Error::Status(status, resp) => {
                        let compact = read_ureq_body_bounded(resp, MAX_STDIO_ERR_BODY_BYTES, &path_suffix)
                            .map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
                        format!("orchestrator MCP HTTP {status}: {}", compact.trim())
                    }
                    e => format!("orchestrator MCP transport error: {e}"),
                };
                write_synthesized_error(&mut out, Some(&parsed_req), &msg)?;
            }
        }
    }

    if let Some(ref sid) = session_id {
        let mut del = agent.delete(&format!("{}{path_suffix}", pool.primary_or_current()))
            .timeout(Duration::from_secs(3))
            .set("Mcp-Session-Id", sid);
        if let Some(ref tok) = args.token { del = del.set("Authorization", &format!("Bearer {tok}")); }
        let _ = del.call();
    }
    Ok(())
}

fn is_idempotent_mcp_request(parsed_req: Option<&Value>) -> bool {
    let is_safe = |v: &Value| {
        v.get("method").and_then(Value::as_str)
            .is_some_and(|m| matches!(m, "initialize" | "ping" | "tools/list") || m.starts_with("notifications/"))
    };
    match parsed_req {
        Some(v @ Value::Object(_)) => is_safe(v),
        Some(Value::Array(items)) => !items.is_empty() && items.iter().all(is_safe),
        _ => false,
    }
}

fn write_synthesized_error<W: Write>(out: &mut W, parsed_req: Option<&Value>, message: &str) -> Result<()> {
    if let Some(err_payload) = synthesize_error_response(parsed_req, message) {
        writeln!(out, "{err_payload}")?;
        out.flush()?;
    }
    Ok(())
}

fn emit_non_json_error<W: Write>(out: &mut W, parsed_req: Option<&Value>, compact: &str, err: &serde_json::Error) -> Result<()> {
    let preview: String = compact.chars().take(200).collect();
    write_synthesized_error(out, parsed_req, &format!("orchestrator MCP returned non-JSON response ({err}): {preview}"))
}

fn resolve_mcp_path_suffix(sandbox: Option<&str>) -> Result<String> {
    match sandbox.map(str::trim) {
        Some(sbx) if !sbx.is_empty() => Ok(format!("/mcp/sandboxes/{}", validate_path_segment(sbx, "sandbox")?)),
        _ => Ok("/mcp".to_string()),
    }
}

fn synthesize_error_response(parsed_req: Option<&Value>, message: &str) -> Option<Value> {
    let mk = |id: Value| json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32603, "message": message } });
    match parsed_req? {
        Value::Object(obj) => obj.get("id").cloned().map(mk),
        Value::Array(items) => {
            let errs: Vec<Value> = items.iter().filter_map(|it| it.as_object()?.get("id").cloned()).map(mk).collect();
            (!errs.is_empty()).then_some(Value::Array(errs))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_stdio_validates_sandbox_path_segment() {
        assert_eq!(resolve_mcp_path_suffix(None).unwrap(), "/mcp");
        assert_eq!(resolve_mcp_path_suffix(Some("  ")).unwrap(), "/mcp");
        assert_eq!(resolve_mcp_path_suffix(Some("orch_abc123")).unwrap(), "/mcp/sandboxes/orch_abc123");
        for bad in [".", "..", "../other", "a/b", "a\\b", "a?x=1", "a#frag", "a%2fb"] {
            assert!(resolve_mcp_path_suffix(Some(bad)).is_err(), "must reject {bad:?}");
        }
    }
}
