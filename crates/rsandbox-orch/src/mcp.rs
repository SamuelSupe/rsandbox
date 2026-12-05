use crate::controller::ControllerEngine;
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::mcp_schema::{exported_input_schema, tool_annotations};
use crate::model::TypeSessionMode;
use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde_json::{Value, json};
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

fn next_mcp_session_id() -> Result<String> {
    let hex_tok = rsandbox::crypto::random_token_hex(16)
        .map_err(|e| OrchError::internal(format!("CSPRNG session ID error: {e}")))?;
    Ok(format!("mcp_{hex_tok}"))
}

/// Handles `POST /mcp` and `POST /mcp/sandboxes/{sandbox_id}` (MCP Streamable HTTP).
///
/// Strictly exposes ONLY business tools registered by `SandboxType` definitions and forwards
/// every `tools/call` through `ControllerEngine::invoke_resolved_type_tool`. Never exposes sandbox
/// lifecycle/admin controls or arbitrary command execution.
pub async fn handle_mcp_post(
    ctrl: Arc<ControllerEngine>,
    pinned_sandbox_id: Option<String>,
    body: Bytes,
) -> Response {
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            let err = jsonrpc_error(Value::Null, -32700, format!("parse error: {e}"));
            return json_response(StatusCode::OK, err, None);
        }
    };

    match parsed {
        Value::Array(items) => {
            if items.is_empty() {
                let err = jsonrpc_error(Value::Null, -32600, "empty batch request".to_string());
                return json_response(StatusCode::OK, err, None);
            }
            if items.len() > MAX_BATCH_SIZE {
                let err = jsonrpc_error(
                    Value::Null,
                    -32600,
                    format!(
                        "batch size {} exceeds maximum allowed ({MAX_BATCH_SIZE})",
                        items.len()
                    ),
                );
                return json_response(StatusCode::OK, err, None);
            }
            // Execute JSON-RPC batch items sequentially in exact client order so stateful tool
            // mutations inside a single batch never race against each other.
            let mut responses = Vec::with_capacity(items.len());
            let mut new_session_id: Option<String> = None;
            for item in items {
                let (resp_opt, sid_opt) =
                    dispatch_single(&ctrl, pinned_sandbox_id.as_deref(), item).await;
                if sid_opt.is_some() {
                    new_session_id = sid_opt;
                }
                if let Some(resp) = resp_opt {
                    responses.push(resp);
                }
            }
            if responses.is_empty() {
                return StatusCode::ACCEPTED.into_response();
            }
            json_response(StatusCode::OK, Value::Array(responses), new_session_id)
        }
        single => {
            let (resp_opt, sid_opt) =
                dispatch_single(&ctrl, pinned_sandbox_id.as_deref(), single).await;
            match resp_opt {
                Some(resp) => json_response(StatusCode::OK, resp, sid_opt),
                None => StatusCode::ACCEPTED.into_response(),
            }
        }
    }
}

/// Handles `GET /mcp` and `GET /mcp/sandboxes/{sandbox_id}` (SSE notification stream).
/// Pushes `notifications/tools/list_changed` whenever relevant `SandboxType` definitions change.
/// For pinned endpoints, validates the sandbox exists and filters events to its bound type.
pub async fn handle_mcp_sse(
    ctrl: Arc<ControllerEngine>,
    pinned_sandbox_id: Option<String>,
) -> Result<Response> {
    let permit = ctrl.try_acquire_sse_permit()?;

    let filter_type: Option<Option<String>> = if let Some(ref pid) = pinned_sandbox_id {
        let (_id, bound_type) = ctrl.get_sandbox_type_binding(pid).await?;
        Some(bound_type)
    } else {
        None
    };

    let mut rx = ctrl.subscribe_mcp_changes();
    let mut shutdown_rx = ctrl.subscribe_shutdown();
    let (tx, out_rx) = mpsc::channel::<std::result::Result<Bytes, std::io::Error>>(32);

    let stream_guard = crate::telemetry::track_active_stream("mcp_sse");
    crate::telemetry::spawn_traced(async move {
        let _permit = permit;
        let _stream_guard = stream_guard;
        if *shutdown_rx.borrow()
            || !send_sse_frame(&tx, &mut shutdown_rx, Bytes::from_static(b": connected\n\n")).await
        {
            return;
        }
        let mut keepalive = tokio::time::interval(Duration::from_secs(SSE_KEEPALIVE_SECS));
        keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
        keepalive.tick().await; // consume immediate first tick

        loop {
            tokio::select! {
                _ = tx.closed() => break,
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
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
                    if should_emit {
                        let payload = Bytes::from_static(
                            b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n",
                        );
                        if !send_sse_frame(&tx, &mut shutdown_rx, payload).await {
                            break;
                        }
                    }
                }
                _ = keepalive.tick() => {
                    if !send_sse_frame(&tx, &mut shutdown_rx, Bytes::from_static(b": ping\n\n")).await {
                        break;
                    }
                }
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

async fn send_sse_frame(
    tx: &mpsc::Sender<std::result::Result<Bytes, std::io::Error>>,
    shutdown_rx: &mut watch::Receiver<bool>,
    payload: Bytes,
) -> bool {
    tokio::select! {
        res = tx.send(Ok(payload)) => res.is_ok(),
        changed = shutdown_rx.changed() => {
            let _ = changed;
            false
        }
        _ = tokio::time::sleep(Duration::from_secs(SSE_SEND_TIMEOUT_SECS)) => false,
    }
}

/// Handles `DELETE /mcp` and `DELETE /mcp/sandboxes/{sandbox_id}`.
pub async fn handle_mcp_delete() -> Response {
    json_response(StatusCode::OK, json!({ "ok": true }), None)
}

async fn dispatch_single(
    ctrl: &Arc<ControllerEngine>,
    pinned_sandbox_id: Option<&str>,
    msg: Value,
) -> (Option<Value>, Option<String>) {
    let Some(obj) = msg.as_object() else {
        return (
            Some(jsonrpc_error(
                Value::Null,
                -32600,
                "invalid JSON-RPC request: expected object".to_string(),
            )),
            None,
        );
    };

    if obj.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        let err_id = match obj.get("id") {
            Some(v @ (Value::String(_) | Value::Number(_))) => v.clone(),
            _ => Value::Null,
        };
        return (
            Some(jsonrpc_error(
                err_id,
                -32600,
                "invalid JSON-RPC version (expected \"2.0\")".to_string(),
            )),
            None,
        );
    }

    // Per MCP Streamable HTTP specification, JSON-RPC response messages sent by a client
    // (carrying `result` or `error` without `method`) are accepted with HTTP 202 and no body.
    if !obj.contains_key("method") && (obj.contains_key("result") || obj.contains_key("error")) {
        return (None, None);
    }

    let id_opt = obj.get("id");
    let is_notification = id_opt.is_none();
    let id = match id_opt {
        None => Value::Null,
        Some(v @ (Value::String(_) | Value::Number(_))) => v.clone(),
        Some(_) => {
            return (
                Some(jsonrpc_error(
                    Value::Null,
                    -32600,
                    "invalid JSON-RPC 'id': must be a non-null string or number".to_string(),
                )),
                None,
            );
        }
    };

    let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
        return (
            Some(jsonrpc_error(
                id,
                -32600,
                "missing string 'method'".to_string(),
            )),
            None,
        );
    };

    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC 2.0 notifications must NOT include an `id` and produce no response body.
    if method.starts_with("notifications/") {
        if !is_notification {
            crate::telemetry::record_mcp_request(method, "error");
            return (
                Some(jsonrpc_error(
                    id,
                    -32600,
                    "JSON-RPC notifications must not include an 'id' field".to_string(),
                )),
                None,
            );
        }
        crate::telemetry::record_mcp_request(method, "ok");
        return (None, None);
    }

    let result = match method {
        "initialize" => {
            if let Some(pid) = pinned_sandbox_id {
                ctrl.prewarm_if_hibernated(pid).await;
            }
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(PROTOCOL_LATEST);
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&client_ver) {
                client_ver
            } else {
                PROTOCOL_LATEST
            };
            let sid = match next_mcp_session_id() {
                Ok(s) => s,
                Err(e) => {
                    crate::telemetry::record_mcp_request(method, "error");
                    return (
                        if is_notification {
                            None
                        } else {
                            Some(jsonrpc_error(id, -32603, e.to_string()))
                        },
                        None,
                    );
                }
            };
            let result = json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": {
                        "listChanged": true
                    }
                },
                "serverInfo": {
                    "name": "rsandbox-orchestrator",
                    "version": env!("CARGO_PKG_VERSION")
                }
            });
            (
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(id, result))
                },
                Some(sid),
            )
        }
        "ping" => {
            if let Some(pid) = pinned_sandbox_id {
                ctrl.touch_if_running(pid).await;
            }
            (
                if is_notification {
                    None
                } else {
                    Some(jsonrpc_ok(id, json!({})))
                },
                None,
            )
        }
        "tools/list" => {
            if is_notification {
                crate::telemetry::record_mcp_request(method, "ok");
                return (None, None);
            }
            let resp = handle_tools_list(ctrl, pinned_sandbox_id, id).await;
            (Some(resp), None)
        }
        "tools/call" => {
            if is_notification {
                crate::telemetry::record_mcp_request(method, "error");
                return (
                    Some(jsonrpc_error(
                        Value::Null,
                        -32600,
                        "tools/call requires a JSON-RPC 'id'".to_string(),
                    )),
                    None,
                );
            }
            let resp = handle_tools_call(ctrl, pinned_sandbox_id, id, params).await;
            (Some(resp), None)
        }
        other => (
            if is_notification {
                None
            } else {
                Some(jsonrpc_error(
                    id,
                    -32601,
                    format!("method '{other}' not found"),
                ))
            },
            None,
        ),
    };
    let outcome = if result
        .0
        .as_ref()
        .is_some_and(|v| v.get("error").is_some())
    {
        "error"
    } else {
        "ok"
    };
    crate::telemetry::record_mcp_request(method, outcome);
    result
}

fn map_lookup_error(id: Value, err: &OrchError) -> Value {
    let code = match err.code {
        OrchErrorCode::Internal
        | OrchErrorCode::WorkerUnavailable
        | OrchErrorCode::UpstreamError
        | OrchErrorCode::Timeout
        | OrchErrorCode::NoCapacity
        | OrchErrorCode::OutcomeUnknown => -32603,
        _ => -32602,
    };
    jsonrpc_error(id, code, err.to_string())
}

async fn handle_tools_list(
    ctrl: &Arc<ControllerEngine>,
    pinned_sandbox_id: Option<&str>,
    id: Value,
) -> Value {
    if let Some(pid) = pinned_sandbox_id {
        let (_sbx, stype_opt, _node, _prof) = match ctrl.get_mcp_pinned_target(pid).await {
            Ok(v) => v,
            Err(e) => return map_lookup_error(id, &e),
        };
        let Some(ref tname) = _sbx.sandbox_type else {
            return jsonrpc_ok(id, json!({ "tools": [] }));
        };
        let Some(stype) = stype_opt else {
            return map_lookup_error(
                id,
                &OrchError::not_found(format!("sandbox type '{tname}' not found")),
            );
        };
        let tools: Vec<Value> = stype
            .tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": exported_input_schema(&tool.input_schema, false),
                    "annotations": tool_annotations(&tool.binding),
                })
            })
            .collect();
        return jsonrpc_ok(id, json!({ "tools": tools }));
    }

    let types = match ctrl.try_list_types().await {
        Ok(t) => t,
        Err(e) => return jsonrpc_error(id, -32603, e.to_string()),
    };
    let mut tools = Vec::new();
    for stype in types {
        let inject_sandbox_id = stype.session_mode == TypeSessionMode::Stateful;
        let mode_label = match stype.session_mode {
            TypeSessionMode::Stateful => "stateful",
            TypeSessionMode::Ephemeral => "ephemeral",
        };
        for tool in stype.tools {
            tools.push(json!({
                "name": format!("{}__{}", stype.name, tool.name),
                "description": format!("[{} ({})] {}", stype.name, mode_label, tool.description),
                "inputSchema": exported_input_schema(&tool.input_schema, inject_sandbox_id),
                "annotations": tool_annotations(&tool.binding),
            }));
        }
    }
    jsonrpc_ok(id, json!({ "tools": tools }))
}

async fn handle_tools_call(
    ctrl: &Arc<ControllerEngine>,
    pinned_sandbox_id: Option<&str>,
    id: Value,
    params: Value,
) -> Value {
    let Some(params_obj) = params.as_object() else {
        return jsonrpc_error(
            id,
            -32602,
            "tools/call requires object 'params'".to_string(),
        );
    };
    let Some(name) = params_obj.get("name").and_then(|v| v.as_str()) else {
        return jsonrpc_error(
            id,
            -32602,
            "tools/call requires string 'params.name'".to_string(),
        );
    };
    let arguments = match params_obj.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => {
            return jsonrpc_error(
                id,
                -32602,
                "tools/call 'params.arguments' must be a JSON object".to_string(),
            );
        }
    };

    let started = std::time::Instant::now();
    let call_span = tracing::info_span!(
        "mcp.tools_call",
        tool = %name,
        sandbox_id = tracing::field::Empty,
        node_id = tracing::field::Empty,
        lease_epoch = tracing::field::Empty,
    );
    if let Some(pid) = pinned_sandbox_id {
        call_span.record("sandbox_id", pid);
    }

    let call_outcome = async {
        if let Some(pid) = pinned_sandbox_id {
            let (sbx, stype_opt, node_opt, prof_opt) = match ctrl.get_mcp_pinned_target(pid).await {
                Ok(v) => v,
                Err(e) => return Err(Err(map_lookup_error(id.clone(), &e))),
            };
            let Some(ref tname) = sbx.sandbox_type else {
                return Err(Err(jsonrpc_error(
                    id.clone(),
                    -32602,
                    format!("sandbox '{}' has no registered sandbox_type", sbx.id),
                )));
            };
            let Some(stype) = stype_opt else {
                return Err(Err(map_lookup_error(
                    id.clone(),
                    &OrchError::not_found(format!("sandbox type '{tname}' not found")),
                )));
            };
            let Some(idx) = stype.tools.iter().position(|t| t.name == name) else {
                return Err(Err(jsonrpc_error(
                    id.clone(),
                    -32602,
                    format!("unknown tool '{name}' for sandbox type '{tname}'"),
                )));
            };
            ctrl.invoke_resolved_type_tool_preloaded(
                (sbx, node_opt, prof_opt),
                &stype,
                &stype.tools[idx],
                arguments,
            )
            .await
            .map_err(Ok)
        } else {
            let Some((tname, tool)) = name.split_once("__") else {
                return Err(Err(jsonrpc_error(
                    id.clone(),
                    -32602,
                    format!("unknown tool '{name}' (expected '<sandbox_type>__<tool_name>')"),
                )));
            };
            let stype = match ctrl.get_type(tname).await {
                Ok(t) => t,
                Err(e) if e.code == OrchErrorCode::NotFound => {
                    return Err(Err(jsonrpc_error(
                        id.clone(),
                        -32602,
                        format!("unknown tool '{name}': sandbox type '{tname}' is not registered"),
                    )));
                }
                Err(e) => return Err(Err(map_lookup_error(id.clone(), &e))),
            };
            let Some(idx) = stype.tools.iter().position(|t| t.name == tool) else {
                return Err(Err(jsonrpc_error(
                    id.clone(),
                    -32602,
                    format!("unknown tool '{name}' on sandbox type '{tname}'"),
                )));
            };
            ctrl.invoke_resolved_type_tool(None, &stype, &stype.tools[idx], arguments)
                .await
                .map_err(Ok)
        }
    };
    let call_outcome = tracing::Instrument::instrument(call_outcome, call_span).await;

    let elapsed = started.elapsed().as_secs_f64();
    match call_outcome {
        Ok(outcome) => {
            crate::telemetry::record_mcp_tool(
                if outcome.is_error { "tool_error" } else { "ok" },
                elapsed,
            );
            let mut result = serde_json::Map::new();
            result.insert(
                "content".to_string(),
                json!([{ "type": "text", "text": outcome.text }]),
            );
            result.insert("isError".to_string(), Value::Bool(outcome.is_error));
            if let Some(sc) = outcome.structured_content {
                result.insert("structuredContent".to_string(), sc);
            }
            jsonrpc_ok(id, Value::Object(result))
        }
        Err(Err(rpc_err)) => {
            crate::telemetry::record_mcp_tool("invalid_request", elapsed);
            rpc_err
        }
        Err(Ok(e)) if e.code == OrchErrorCode::Internal => {
            crate::telemetry::record_mcp_tool("internal_error", elapsed);
            tracing::error!(
                tool = %name,
                sandbox_id = pinned_sandbox_id.unwrap_or(""),
                error = %e,
                "mcp tools/call internal error"
            );
            jsonrpc_error(id, -32603, "internal server error".to_string())
        }
        Err(Ok(e)) => {
            crate::telemetry::record_mcp_tool("tool_error", elapsed);
            // Surface argument validation, cross-type isolation, or execution errors as `isError: true`
            // so MCP clients & LLMs can read the error detail and self-correct.
            jsonrpc_ok(
                id,
                json!({
                    "content": [{ "type": "text", "text": e.to_string() }],
                    "isError": true
                }),
            )
        }
    }
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

fn json_response(status: StatusCode, body: Value, session_id: Option<String>) -> Response {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(sid) = session_id
        && let Ok(hv) = HeaderValue::from_str(&sid)
    {
        builder = builder.header("Mcp-Session-Id", hv);
    }
    builder
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}
