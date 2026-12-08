use crate::controller::ControllerEngine;
use crate::endpoint_pool::percent_encode;
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::mcp_schema::{exported_input_schema, tool_annotations};
use crate::model::{
    DbSchemaRequest, FsGlobRequest, FsReadRequest, SandboxInstance, SandboxState, SandboxToolSpec,
    SandboxType, ToolBinding, ToolContentBlock, TypeSessionMode,
};
use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use rsandbox::config::normalize_sandbox_abs_path;
use rsandbox::storage::fs_ops::MAX_FS_READ_BYTES;
use rsandbox::storage::patch::detect_mime_type;
use rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::MissedTickBehavior;
use tokio_stream::wrappers::ReceiverStream;

const PROTOCOL_LATEST: &str = "2025-03-26";
const SUPPORTED_PROTOCOLS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_BATCH_SIZE: usize = 32;
const SSE_KEEPALIVE_SECS: u64 = 20;
const SSE_SEND_TIMEOUT_SECS: u64 = 5;
const RESOURCES_PAGE_SIZE: usize = 200;

fn next_mcp_session_id() -> Result<String> {
    let hex_tok = rsandbox::crypto::random_token_hex(16).map_err(|e| OrchError::internal(format!("CSPRNG session ID error: {e}")))?;
    Ok(format!("mcp_{hex_tok}"))
}

/// Handles `POST /mcp` and `POST /mcp/sandboxes/{sandbox_id}` (MCP Streamable HTTP).
pub async fn handle_mcp_post(ctrl: Arc<ControllerEngine>, pinned_sandbox_id: Option<String>, session_id: Option<String>, body: Bytes) -> Response {
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return json_response(StatusCode::OK, jsonrpc_error(Value::Null, -32700, format!("parse error: {e}")), None),
    };
    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                return json_response(StatusCode::OK, jsonrpc_error(Value::Null, -32600, "empty batch request".into()), None);
            }
            if items.len() > MAX_BATCH_SIZE {
                return json_response(StatusCode::OK, jsonrpc_error(Value::Null, -32600, format!("batch size {} exceeds maximum allowed ({MAX_BATCH_SIZE})", items.len())), None);
            }
            let (mut responses, mut new_sid) = (Vec::with_capacity(items.len()), None::<String>);
            for item in items {
                let eff_sid = new_sid.as_deref().or(session_id.as_deref());
                let (resp_opt, sid_opt) = dispatch_single(&ctrl, pinned_sandbox_id.as_deref(), eff_sid, item).await;
                if sid_opt.is_some() { new_sid = sid_opt; }
                if let Some(resp) = resp_opt { responses.push(resp); }
            }
            if responses.is_empty() { StatusCode::ACCEPTED.into_response() } else { json_response(StatusCode::OK, Value::Array(responses), new_sid) }
        }
        single => match dispatch_single(&ctrl, pinned_sandbox_id.as_deref(), session_id.as_deref(), single).await {
            (Some(resp), sid_opt) => json_response(StatusCode::OK, resp, sid_opt),
            (None, _) => StatusCode::ACCEPTED.into_response(),
        },
    }
}

/// Handles `GET /mcp` and `GET /mcp/sandboxes/{sandbox_id}` (SSE notification stream).
pub async fn handle_mcp_sse(ctrl: Arc<ControllerEngine>, pinned_sandbox_id: Option<String>, session_id: Option<String>) -> Result<Response> {
    let permit = ctrl.try_acquire_sse_permit()?;
    let (filter_type, filter_sandbox_id) = match pinned_sandbox_id.as_deref() {
        Some(pid) => { let (id, bound) = ctrl.get_sandbox_type_binding(pid).await?; (Some(bound), Some(id)) }
        None => (None, None),
    };
    let (mut rx, mut progress_rx, mut shutdown_rx) = (ctrl.subscribe_mcp_changes(), ctrl.subscribe_mcp_progress(), ctrl.subscribe_shutdown());
    let (tx, out_rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(64);
    let stream_guard = crate::telemetry::track_active_stream("mcp_sse");

    crate::telemetry::spawn_traced(async move {
        let (_permit, _stream_guard) = (permit, stream_guard);
        if *shutdown_rx.borrow() || !send_sse_frame(&tx, &mut shutdown_rx, Bytes::from_static(b": connected\n\n")).await { return; }
        let mut keepalive = tokio::time::interval(Duration::from_secs(SSE_KEEPALIVE_SECS));
        keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
        keepalive.tick().await;

        loop {
            tokio::select! {
                _ = tx.closed() => break,
                changed = shutdown_rx.changed() => if changed.is_err() || *shutdown_rx.borrow() { break; },
                recv_res = rx.recv() => {
                    let should_emit = match recv_res {
                        Ok(changed_type) => match &filter_type {
                            None => true,
                            Some(Some(bound)) => bound == &changed_type || changed_type == "*",
                            Some(None) => false,
                        },
                        Err(broadcast::error::RecvError::Lagged(_)) => !matches!(filter_type, Some(None)),
                        Err(broadcast::error::RecvError::Closed) => break,
                    };
                    if should_emit && !send_sse_frame(&tx, &mut shutdown_rx, Bytes::from_static(
                        b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n",
                    )).await { break; }
                }
                prog_res = progress_rx.recv() => match prog_res {
                    Ok(ev) => {
                        if filter_sandbox_id.as_deref().is_none_or(|pid| ev.sandbox_id.as_deref() == Some(pid)) && session_id == ev.session_id {
                            let mut params = Map::from_iter([("progressToken".into(), ev.progress_token), ("progress".into(), json!(ev.progress))]);
                            if let Some(total) = ev.total { params.insert("total".into(), json!(total)); }
                            if let Some(msg) = ev.message { params.insert("message".into(), Value::String(msg)); }
                            let frame = json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": Value::Object(params) });
                            if let Ok(line) = serde_json::to_string(&frame)
                                && !send_sse_frame(&tx, &mut shutdown_rx, Bytes::from(format!("event: message\ndata: {line}\n\n"))).await { break; }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = keepalive.tick() => if !send_sse_frame(&tx, &mut shutdown_rx, Bytes::from_static(b": ping\n\n")).await { break; },
            }
        }
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("X-Accel-Buffering", "no")
        .body(Body::from_stream(ReceiverStream::new(out_rx)))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()))
}

async fn send_sse_frame(tx: &mpsc::Sender<std::result::Result<Bytes, std::io::Error>>, shutdown_rx: &mut watch::Receiver<bool>, payload: Bytes) -> bool {
    tokio::select! {
        res = tx.send(Ok(payload)) => res.is_ok(),
        _ = shutdown_rx.changed() => false,
        _ = tokio::time::sleep(Duration::from_secs(SSE_SEND_TIMEOUT_SECS)) => false,
    }
}

/// Handles `DELETE /mcp` and `DELETE /mcp/sandboxes/{sandbox_id}`.
pub async fn handle_mcp_delete() -> Response { json_response(StatusCode::OK, json!({ "ok": true }), None) }

async fn dispatch_single(ctrl: &Arc<ControllerEngine>, pinned_sandbox_id: Option<&str>, session_id: Option<&str>, msg: Value) -> (Option<Value>, Option<String>) {
    let Value::Object(mut obj) = msg else {
        return (Some(jsonrpc_error(Value::Null, -32600, "invalid JSON-RPC request: expected object".into())), None);
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        let err_id = match obj.remove("id") { Some(v @ (Value::String(_) | Value::Number(_))) => v, _ => Value::Null };
        return (Some(jsonrpc_error(err_id, -32600, "invalid JSON-RPC version (expected \"2.0\")".into())), None);
    }
    if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error")) { return (None, None); }
    let id_opt = obj.remove("id");
    let is_notification = id_opt.is_none();
    let id = match id_opt {
        None => Value::Null,
        Some(v @ (Value::String(_) | Value::Number(_))) => v,
        Some(_) => return (Some(jsonrpc_error(Value::Null, -32600, "invalid JSON-RPC 'id': must be a non-null string or number".into())), None),
    };
    let Some(Value::String(method)) = obj.remove("method") else {
        return (Some(jsonrpc_error(id, -32600, "missing string 'method'".into())), None);
    };
    let params = obj.remove("params").unwrap_or(Value::Null);

    if method.starts_with("notifications/") {
        if !is_notification {
            crate::telemetry::record_mcp_request(&method, "error");
            return (Some(jsonrpc_error(id, -32600, "JSON-RPC notifications must not include an 'id' field".into())), None);
        }
        if method == "notifications/cancelled" && let Some(req_id) = params.get("requestId") && matches!(req_id, Value::String(_) | Value::Number(_)) {
            let _ = ctrl.cancel_mcp_in_flight(session_id, pinned_sandbox_id, req_id);
        }
        crate::telemetry::record_mcp_request(&method, "ok");
        return (None, None);
    }

    let result = match method.as_str() {
        "initialize" => {
            if let Some(pid) = pinned_sandbox_id { ctrl.prewarm_if_hibernated(pid).await; }
            let client_ver = params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL_LATEST);
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&client_ver) { client_ver } else { PROTOCOL_LATEST };
            match next_mcp_session_id() {
                Err(e) => ((!is_notification).then(|| jsonrpc_error(id, -32603, e.to_string())), None),
                Ok(sid) => ((!is_notification).then(|| jsonrpc_ok(id, json!({
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": { "listChanged": true }, "resources": { "subscribe": false, "listChanged": false } },
                    "serverInfo": { "name": "rsandbox-orchestrator", "version": env!("CARGO_PKG_VERSION") }
                }))), Some(sid)),
            }
        }
        "ping" => {
            if let Some(pid) = pinned_sandbox_id { ctrl.touch_if_running(pid).await; }
            ((!is_notification).then(|| jsonrpc_ok(id, json!({}))), None)
        }
        "tools/list" => (if is_notification { None } else { Some(handle_tools_list(ctrl, pinned_sandbox_id, id).await) }, None),
        "tools/call" => (Some(if is_notification {
            jsonrpc_error(Value::Null, -32600, "tools/call requires a JSON-RPC 'id'".into())
        } else {
            Box::pin(handle_tools_call(ctrl, pinned_sandbox_id, session_id, id, params)).await
        }), None),
        "resources/list" => (if is_notification { None } else { Some(Box::pin(handle_resources_list(ctrl, pinned_sandbox_id, id, params)).await) }, None),
        "resources/templates/list" => (if is_notification { None } else { Some(Box::pin(handle_resources_templates_list(ctrl, pinned_sandbox_id, id)).await) }, None),
        "resources/read" => (Some(if is_notification {
            jsonrpc_error(Value::Null, -32600, "resources/read requires a JSON-RPC 'id'".into())
        } else {
            Box::pin(handle_resources_read(ctrl, pinned_sandbox_id, id, params)).await
        }), None),
        other => ((!is_notification).then(|| jsonrpc_error(id, -32601, format!("method '{other}' not found"))), None),
    };
    let outcome = if result.0.as_ref().is_some_and(|v| v.get("error").is_some()) { "error" } else { "ok" };
    crate::telemetry::record_mcp_request(&method, outcome);
    result
}

fn map_lookup_error(id: Value, err: &OrchError) -> Value {
    let code = match err.code {
        OrchErrorCode::Internal | OrchErrorCode::WorkerUnavailable | OrchErrorCode::UpstreamError
        | OrchErrorCode::Timeout | OrchErrorCode::NoCapacity | OrchErrorCode::OutcomeUnknown => -32603,
        _ => -32602,
    };
    jsonrpc_error(id, code, err.to_string())
}

fn format_tool_entry(name: String, description: String, tool: &SandboxToolSpec, inject_sbx: bool) -> Value {
    json!({
        "name": name, "description": description,
        "inputSchema": exported_input_schema(&tool.input_schema, inject_sbx),
        "annotations": tool_annotations(&tool.binding),
    })
}

async fn handle_tools_list(ctrl: &Arc<ControllerEngine>, pinned_sandbox_id: Option<&str>, id: Value) -> Value {
    if let Some(pid) = pinned_sandbox_id {
        let (sbx, stype_opt, _, _) = match ctrl.get_mcp_pinned_target(pid).await { Ok(v) => v, Err(e) => return map_lookup_error(id, &e) };
        let Some(ref tname) = sbx.sandbox_type else { return jsonrpc_ok(id, json!({ "tools": [] })) };
        let Some(stype) = stype_opt else { return map_lookup_error(id, &OrchError::not_found(format!("sandbox type '{tname}' not found"))) };
        let tools: Vec<Value> = stype.tools.iter().map(|t| format_tool_entry(t.name.clone(), t.description.clone(), t, false)).collect();
        return jsonrpc_ok(id, json!({ "tools": tools }));
    }
    let types = match ctrl.try_list_types().await { Ok(t) => t, Err(e) => return jsonrpc_error(id, -32603, e.to_string()) };
    let mut tools = Vec::new();
    for stype in types {
        let inject_sbx = stype.session_mode == TypeSessionMode::Stateful;
        let mode_label = if inject_sbx { "stateful" } else { "ephemeral" };
        for t in &stype.tools {
            tools.push(format_tool_entry(format!("{}__{}", stype.name, t.name), format!("[{} ({mode_label})] {}", stype.name, t.description), t, inject_sbx));
        }
    }
    jsonrpc_ok(id, json!({ "tools": tools }))
}

async fn handle_tools_call(ctrl: &Arc<ControllerEngine>, pinned_sandbox_id: Option<&str>, session_id: Option<&str>, id: Value, params: Value) -> Value {
    let Value::Object(mut params_obj) = params else { return jsonrpc_error(id, -32602, "tools/call requires object 'params'".into()) };
    let Some(Value::String(name)) = params_obj.remove("name") else { return jsonrpc_error(id, -32602, "tools/call requires string 'params.name'".into()) };
    let arguments = match params_obj.remove("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v @ Value::Object(_)) => v,
        Some(_) => return jsonrpc_error(id, -32602, "tools/call 'params.arguments' must be a JSON object".into()),
    };
    let progress_token = params_obj.remove("_meta")
        .and_then(|v| match v { Value::Object(mut m) => m.remove("progressToken"), _ => None })
        .filter(|v| matches!(v, Value::String(_) | Value::Number(_)));
    let (mcp_ctx, _in_flight_guard) = ctrl.register_mcp_in_flight(session_id, pinned_sandbox_id, &id, progress_token);

    let started = std::time::Instant::now();
    let call_span = tracing::info_span!(
        "mcp.tools_call", tool = %name,
        sandbox_id = tracing::field::Empty, node_id = tracing::field::Empty, lease_epoch = tracing::field::Empty,
    );
    if let Some(pid) = pinned_sandbox_id { call_span.record("sandbox_id", pid); }

    let call_outcome = tracing::Instrument::instrument(async {
        if let Some(pid) = pinned_sandbox_id {
            let (sbx, stype_opt, node_opt, prof_opt) = ctrl.get_mcp_pinned_target(pid).await.map_err(|e| Err(map_lookup_error(id.clone(), &e)))?;
            let Some(ref tname) = sbx.sandbox_type else { return Err(Err(jsonrpc_error(id.clone(), -32602, format!("sandbox '{}' has no registered sandbox_type", sbx.id)))) };
            let Some(stype) = stype_opt else { return Err(Err(map_lookup_error(id.clone(), &OrchError::not_found(format!("sandbox type '{tname}' not found"))))) };
            let idx = stype.tools.iter().position(|t| t.name == name)
                .ok_or_else(|| Err(jsonrpc_error(id.clone(), -32602, format!("unknown tool '{name}' for sandbox type '{tname}'"))))?;
            ctrl.invoke_resolved_type_tool_preloaded((sbx, node_opt, prof_opt), &stype, &stype.tools[idx], arguments, Some(mcp_ctx)).await.map_err(Ok)
        } else {
            let Some((tname, tool)) = name.split_once("__") else {
                return Err(Err(jsonrpc_error(id.clone(), -32602, format!("unknown tool '{name}' (expected '<sandbox_type>__<tool_name>')"))));
            };
            let stype = match ctrl.get_type(tname).await {
                Ok(t) => t,
                Err(e) if e.code == OrchErrorCode::NotFound => return Err(Err(jsonrpc_error(id.clone(), -32602, format!("unknown tool '{name}': sandbox type '{tname}' is not registered")))),
                Err(e) => return Err(Err(map_lookup_error(id.clone(), &e))),
            };
            let idx = stype.tools.iter().position(|t| t.name == tool)
                .ok_or_else(|| Err(jsonrpc_error(id.clone(), -32602, format!("unknown tool '{name}' on sandbox type '{tname}'"))))?;
            ctrl.invoke_resolved_type_tool(None, &stype, &stype.tools[idx], arguments, Some(mcp_ctx)).await.map_err(Ok)
        }
    }, call_span).await;

    let elapsed = started.elapsed().as_secs_f64();
    match call_outcome {
        Ok(outcome) => {
            crate::telemetry::record_mcp_tool(if outcome.is_error { "tool_error" } else { "ok" }, elapsed);
            let content = if outcome.content_blocks.is_empty() {
                json!([{ "type": "text", "text": outcome.text }])
            } else {
                Value::Array(outcome.content_blocks.into_iter().map(render_mcp_content_block).collect())
            };
            let mut result = Map::from_iter([("content".into(), content), ("isError".into(), Value::Bool(outcome.is_error))]);
            if let Some(sc) = outcome.structured_content { result.insert("structuredContent".into(), sc); }
            jsonrpc_ok(id, Value::Object(result))
        }
        Err(Err(rpc_err)) => { crate::telemetry::record_mcp_tool("invalid_request", elapsed); rpc_err }
        Err(Ok(e)) if e.code == OrchErrorCode::Internal => {
            crate::telemetry::record_mcp_tool("internal_error", elapsed);
            tracing::error!(tool = %name, sandbox_id = pinned_sandbox_id.unwrap_or(""), error = %e, "mcp tools/call internal error");
            jsonrpc_error(id, -32603, "internal server error".into())
        }
        Err(Ok(e)) => {
            crate::telemetry::record_mcp_tool("tool_error", elapsed);
            let sanitized = match e.code {
                OrchErrorCode::NoCapacity => Some("no sandbox worker capacity is currently available; retry shortly"),
                OrchErrorCode::WorkerUnavailable => Some("sandbox execution worker is temporarily unavailable; retry shortly"),
                OrchErrorCode::OutcomeUnknown => Some("tool execution outcome could not be confirmed due to a transient backend failure"),
                OrchErrorCode::UpstreamError => Some("upstream storage or runtime error while executing tool"),
                _ => None,
            };
            let msg = if let Some(client_msg) = sanitized {
                tracing::warn!(tool = %name, sandbox_id = pinned_sandbox_id.unwrap_or(""), code = ?e.code, error = %e, "mcp tools/call infrastructure error (sanitized for client)");
                client_msg.to_string()
            } else {
                e.to_string()
            };
            jsonrpc_ok(id, json!({ "content": [{ "type": "text", "text": msg }], "isError": true }))
        }
    }
}

fn render_mcp_content_block(block: ToolContentBlock) -> Value {
    match block {
        ToolContentBlock::Text { text } => json!({ "type": "text", "text": text }),
        ToolContentBlock::Image { data, mime_type } => json!({ "type": "image", "data": data, "mimeType": mime_type }),
        ToolContentBlock::Resource { uri, mime_type, text, blob } => {
            let mut res = Map::from_iter([("uri".into(), Value::String(uri))]);
            if let Some(mt) = mime_type { res.insert("mimeType".into(), Value::String(mt)); }
            if let Some(t) = text { res.insert("text".into(), Value::String(t)); }
            if let Some(b) = blob { res.insert("blob".into(), Value::String(b)); }
            json!({ "type": "resource", "resource": Value::Object(res) })
        }
    }
}

enum ParsedResourceUri { WorkspaceFile { sandbox_id: String, abs_path: String }, SqliteSchema { sandbox_id: String } }

fn percent_decode_segment(input: &str) -> std::result::Result<String, String> {
    let (bytes, mut out, mut i) = (input.as_bytes(), Vec::with_capacity(input.len()), 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() { return Err("malformed percent-encoding in resource URI".into()); }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| "invalid percent-encoding bytes".to_string())?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| format!("invalid percent-encoding '%{hex}'"))?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "resource URI path is not valid UTF-8".into())
}

fn parse_rsandbox_resource_uri(uri: &str) -> std::result::Result<ParsedResourceUri, String> {
    let without_scheme = uri.strip_prefix("rsandbox://")
        .ok_or_else(|| "unsupported resource URI scheme (expected 'rsandbox://<sandbox_id>/workspace/<path>' or 'rsandbox://<sandbox_id>/sqlite/schema')".to_string())?;
    let (raw_sbx, rest) = without_scheme.split_once('/').ok_or_else(|| "malformed rsandbox:// URI: missing resource path".to_string())?;
    let sandbox_id = percent_decode_segment(raw_sbx)?;
    if sandbox_id.is_empty() || sandbox_id.contains(['/', '\\', '\0']) || matches!(sandbox_id.as_str(), "." | "..") {
        return Err(format!("invalid sandbox_id in resource URI: '{raw_sbx}'"));
    }
    if rest == "sqlite/schema" { return Ok(ParsedResourceUri::SqliteSchema { sandbox_id }); }
    if let Some(raw_rel) = rest.strip_prefix("workspace/") {
        let decoded = percent_decode_segment(raw_rel)?;
        if decoded.is_empty() || decoded.contains(['\0', '\\']) || decoded.split('/').any(|seg| seg == "..") {
            return Err("invalid workspace path in resource URI".into());
        }
        let abs_path = normalize_sandbox_abs_path(&format!("/workspace/{decoded}")).map_err(|e| e.to_string())?;
        if abs_path == "/workspace" || !abs_path.starts_with("/workspace/") { return Err("resource URI escapes /workspace".into()); }
        return Ok(ParsedResourceUri::WorkspaceFile { sandbox_id, abs_path });
    }
    Err("forbidden or unknown rsandbox:// resource path (only '/workspace/<path>' and '/sqlite/schema' are exposed)".into())
}

/// Returns `(base_dir, max_bytes)` pairs for `FsRead` tools granting unconstrained subtree read
/// access under `base_dir` (`allow_subpaths == true`, direct `<base_dir>/{{param}}` or `{{param}}`,
/// and no `enum`/`const` narrowing on `param`).
pub fn type_allowed_fs_read_rules(stype: &SandboxType) -> Vec<(String, usize)> {
    let mut rules: Vec<(String, usize)> = Vec::new();
    for tool in &stype.tools {
        let ToolBinding::FsRead { base_dir, path_template, allow_subpaths: true, max_bytes, .. } = &tool.binding else { continue };
        let Ok(norm_base) = normalize_sandbox_abs_path(base_dir) else { continue };
        let trimmed_tpl = path_template.trim();
        let rest = trimmed_tpl.strip_prefix(&format!("{norm_base}/")).unwrap_or(trimmed_tpl);
        let Some(param) = rest.strip_prefix("{{").and_then(|s| s.strip_suffix("}}")).filter(|p| !p.is_empty() && !p.contains(['{', '}', '/'])) else { continue };
        if tool.input_schema.get("properties").and_then(|p| p.get(param)).and_then(Value::as_object)
            .is_some_and(|prop| prop.contains_key("enum") || prop.contains_key("const")) { continue; }
        let cap = (*max_bytes).clamp(1, MAX_FS_READ_BYTES);
        if let Some(existing) = rules.iter_mut().find(|(b, _)| b == &norm_base) { existing.1 = existing.1.max(cap); }
        else { rules.push((norm_base, cap)); }
    }
    rules
}

fn type_allows_sqlite_schema(stype: &SandboxType) -> bool {
    let default_norm = normalize_sandbox_abs_path(DEFAULT_SQLITE_DB_PATH).unwrap_or_else(|_| DEFAULT_SQLITE_DB_PATH.into());
    stype.tools.iter().any(|tool| match &tool.binding {
        ToolBinding::SqliteSchema { db_path } | ToolBinding::SqliteQuery { db_path, .. } => {
            normalize_sandbox_abs_path(db_path).ok().as_deref() == Some(default_norm.as_str())
        }
        _ => false,
    })
}

pub fn max_bytes_for_allowed_resource(abs_path: &str, rules: &[(String, usize)]) -> Option<usize> {
    rules.iter().filter(|(base, _)| abs_path == base || abs_path.strip_prefix(base.as_str()).is_some_and(|r| r.starts_with('/'))).map(|(_, cap)| *cap).max()
}

fn validate_resource_sandbox_access<'a>(sbx: &SandboxInstance, stype_opt: Option<&'a SandboxType>, is_global: bool) -> std::result::Result<&'a SandboxType, String> {
    if sbx.is_warm_provisioning || matches!(sbx.state, SandboxState::WarmPooled | SandboxState::Terminated | SandboxState::Terminating) {
        return Err(format!("sandbox '{}' is not accessible for MCP resource operations", sbx.id));
    }
    let Some(ref tname) = sbx.sandbox_type else {
        return Err(format!("sandbox '{}' has no registered sandbox_type and cannot be accessed via MCP resources", sbx.id));
    };
    let Some(stype) = stype_opt else { return Err(format!("sandbox type '{tname}' not found")) };
    if is_global && stype.session_mode == TypeSessionMode::Ephemeral {
        return Err(format!("ephemeral sandbox '{}' of type '{tname}' cannot be accessed via global /mcp resources", sbx.id));
    }
    Ok(stype)
}

fn build_resource_templates(sbx_placeholder: &str, scope_noun: &str, allow_fs: bool, allow_sql: bool) -> Vec<Value> {
    let mut out = Vec::new();
    if allow_fs {
        out.push(json!({ "uriTemplate": format!("rsandbox://{sbx_placeholder}/workspace/{{path}}"), "name": "workspace-file", "description": format!("Read a file inside {scope_noun} /workspace directory") }));
    }
    if allow_sql {
        out.push(json!({ "uriTemplate": format!("rsandbox://{sbx_placeholder}/sqlite/schema"), "name": "sqlite-schema", "description": format!("Read the SQLite schema of {scope_noun} /workspace/data.db"), "mimeType": "application/json" }));
    }
    out
}

async fn handle_resources_templates_list(ctrl: &Arc<ControllerEngine>, pinned_sandbox_id: Option<&str>, id: Value) -> Value {
    if let Some(pid) = pinned_sandbox_id {
        let (sbx, stype_opt, _, _) = match ctrl.get_mcp_pinned_target(pid).await { Ok(v) => v, Err(e) => return map_lookup_error(id, &e) };
        let Ok(stype) = validate_resource_sandbox_access(&sbx, stype_opt.as_ref(), false) else {
            return jsonrpc_ok(id, json!({ "resourceTemplates": [] }));
        };
        let templates = build_resource_templates(&sbx.id, "this sandbox's", !type_allowed_fs_read_rules(stype).is_empty(), type_allows_sqlite_schema(stype));
        return jsonrpc_ok(id, json!({ "resourceTemplates": templates }));
    }
    jsonrpc_ok(id, json!({ "resourceTemplates": build_resource_templates("{sandbox_id}", "a sandbox's", true, true) }))
}

async fn handle_resources_list(ctrl: &Arc<ControllerEngine>, pinned_sandbox_id: Option<&str>, id: Value, params: Value) -> Value {
    let Some(pid) = pinned_sandbox_id else { return jsonrpc_ok(id, json!({ "resources": [] })) };
    let (sbx, stype_opt, _, _) = match ctrl.get_mcp_pinned_target(pid).await { Ok(v) => v, Err(e) => return map_lookup_error(id, &e) };
    let stype = match validate_resource_sandbox_access(&sbx, stype_opt.as_ref(), false) { Ok(t) => t, Err(msg) => return jsonrpc_error(id, -32602, msg) };
    let offset = match params.get("cursor") {
        None | Some(Value::Null) => 0usize,
        Some(Value::String(s)) => match s.parse::<usize>() {
            Ok(n) => n,
            Err(_) => return jsonrpc_error(id, -32602, "invalid 'cursor' parameter (expected non-negative integer string)".into()),
        },
        Some(_) => return jsonrpc_error(id, -32602, "invalid 'cursor' parameter (expected string)".into()),
    };

    let (fs_rules, mut all_resources) = (type_allowed_fs_read_rules(stype), Vec::new());
    if type_allows_sqlite_schema(stype) {
        all_resources.push(json!({
            "uri": format!("rsandbox://{}/sqlite/schema", sbx.id), "name": "sqlite/schema",
            "description": "SQLite database schema (/workspace/data.db)", "mimeType": "application/json"
        }));
    }
    if !fs_rules.is_empty() {
        let mut seen_paths = BTreeSet::new();
        for (base_dir, _) in &fs_rules {
            let glob_val = match ctrl.fs_glob(&sbx.id, FsGlobRequest {
                pattern: "**/*".into(), base_path: Some(base_dir.clone()), include_dirs: false, max_results: 2000, auto_wake: true,
            }).await {
                Ok(v) => v,
                Err(e) if e.code == OrchErrorCode::NotFound => continue,
                Err(e) => return map_lookup_error(id, &e),
            };
            for entry in glob_val.get("entries").and_then(Value::as_array).into_iter().flatten() {
                let Some(path) = entry.get("path").and_then(Value::as_str) else { continue };
                if max_bytes_for_allowed_resource(path, &fs_rules).is_none() || !seen_paths.insert(path.to_string()) { continue; }
                let rel = path.strip_prefix("/workspace/").unwrap_or(path.trim_start_matches('/'));
                if rel.is_empty() { continue; }
                let mime = detect_mime_type(path, &[]).unwrap_or_else(|| "application/octet-stream".into());
                let mut item = Map::from_iter([
                    ("uri".into(), Value::String(format!("rsandbox://{}/workspace/{}", sbx.id, percent_encode(rel, true, false)))),
                    ("name".into(), Value::String(rel.to_string())),
                    ("mimeType".into(), Value::String(mime)),
                ]);
                if let Some(size) = entry.get("size").and_then(Value::as_u64) { item.insert("size".into(), json!(size)); }
                all_resources.push(Value::Object(item));
            }
        }
    }

    let total = all_resources.len();
    let page: Vec<Value> = all_resources.into_iter().skip(offset).take(RESOURCES_PAGE_SIZE).collect();
    let next_offset = offset.saturating_add(page.len());
    let mut result = Map::from_iter([("resources".into(), Value::Array(page))]);
    if next_offset < total { result.insert("nextCursor".into(), Value::String(next_offset.to_string())); }
    jsonrpc_ok(id, Value::Object(result))
}

async fn handle_resources_read(ctrl: &Arc<ControllerEngine>, pinned_sandbox_id: Option<&str>, id: Value, params: Value) -> Value {
    let Some(uri) = params.get("uri").and_then(Value::as_str) else { return jsonrpc_error(id, -32602, "resources/read requires string 'params.uri'".into()) };
    let parsed = match parse_rsandbox_resource_uri(uri) { Ok(p) => p, Err(msg) => return jsonrpc_error(id, -32602, msg) };
    let target_ref = match &parsed { ParsedResourceUri::WorkspaceFile { sandbox_id, .. } | ParsedResourceUri::SqliteSchema { sandbox_id } => sandbox_id.as_str() };
    let (target_sbx, stype_opt, _, _) = match ctrl.get_mcp_pinned_target(pinned_sandbox_id.unwrap_or(target_ref)).await { Ok(v) => v, Err(e) => return map_lookup_error(id, &e) };
    if let Some(pid) = pinned_sandbox_id && target_ref != target_sbx.id && target_sbx.name.as_deref() != Some(target_ref) && target_ref != pid {
        return jsonrpc_error(id, -32602, format!("cross-sandbox resource access denied on pinned endpoint for '{}'", target_sbx.id));
    }
    let stype = match validate_resource_sandbox_access(&target_sbx, stype_opt.as_ref(), pinned_sandbox_id.is_none()) { Ok(t) => t, Err(msg) => return jsonrpc_error(id, -32602, msg) };

    match parsed {
        ParsedResourceUri::SqliteSchema { .. } => {
            if !type_allows_sqlite_schema(stype) {
                return jsonrpc_error(id, -32602, format!("sandbox type '{}' does not grant SQLite schema resource access", stype.name));
            }
            let val = match ctrl.db_schema(&target_sbx.id, DbSchemaRequest { db_path: DEFAULT_SQLITE_DB_PATH.into(), auto_wake: true }).await {
                Ok(v) => v, Err(e) => return map_lookup_error(id, &e),
            };
            let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
            jsonrpc_ok(id, json!({ "contents": [{ "uri": uri, "mimeType": "application/json", "text": text }] }))
        }
        ParsedResourceUri::WorkspaceFile { abs_path, .. } => {
            let Some(max_bytes) = max_bytes_for_allowed_resource(&abs_path, &type_allowed_fs_read_rules(stype)) else {
                return jsonrpc_error(id, -32602, format!("sandbox type '{}' does not grant file read resource access to '{abs_path}'", stype.name));
            };
            let val = match ctrl.fs_read(&target_sbx.id, FsReadRequest { path: abs_path, max_bytes, auto_wake: true }).await {
                Ok(v) => v, Err(e) => return map_lookup_error(id, &e),
            };
            let (encoding, content, mime) = (
                val.get("encoding").and_then(Value::as_str).unwrap_or("utf-8"),
                val.get("content").and_then(Value::as_str).unwrap_or_default(),
                val.get("mime_type").and_then(Value::as_str),
            );
            let entry = if encoding == "base64" {
                json!({ "uri": uri, "mimeType": mime.unwrap_or("application/octet-stream"), "blob": content })
            } else {
                json!({ "uri": uri, "mimeType": mime.unwrap_or("text/plain"), "text": content })
            };
            jsonrpc_ok(id, json!({ "contents": [entry] }))
        }
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value { json!({ "jsonrpc": "2.0", "id": id, "result": result }) }
fn jsonrpc_error(id: Value, code: i64, message: String) -> Value { json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }) }

fn json_response(status: StatusCode, body: Value, session_id: Option<String>) -> Response {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder().status(status).header(header::CONTENT_TYPE, "application/json");
    if let Some(sid) = session_id && let Ok(hv) = HeaderValue::from_str(&sid) { builder = builder.header("Mcp-Session-Id", hv); }
    builder.body(Body::from(bytes)).unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
