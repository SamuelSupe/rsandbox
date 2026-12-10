use super::redactor::{SecretRedactor, ZeroizedSecrets};
use super::{ControllerEngine, McpCallContext, McpCancelTarget, McpProgressEvent, PreloadedTarget};
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::mcp_schema::{self, MaterializedAction, ServiceControlAction};
use crate::model::{
    AttachedImage, AuditOutcome, CreateSandboxRequest, CreateSessionRequest, ExecStreamEvent, NodeRecord,
    SandboxInstance, SandboxProfile, SandboxState, SandboxToolSpec, SandboxType,
    SessionExecRequest, SessionStatus, SessionStreamEvent, ToolContentBlock, ToolExecutionOutcome,
    ToolOutputFormat, TypeSessionMode, WorkerFsRpcRequest,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

const MCP_PROGRESS_THROTTLE: Duration = Duration::from_millis(250);
const MCP_PROGRESS_BYTE_STEP: usize = 4096;
const MAX_MCP_STREAM_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MULTIMODAL_IMAGE_B64_BYTES: usize = 6 * 1024 * 1024;

/// RAII cancellation guard ensuring an ephemeral MCP sandbox is destroyed & purged even if
/// the HTTP request future is dropped mid-execution.
struct EphemeralCleanupGuard { ctrl: Arc<ControllerEngine>, sandbox_id: String, active: bool }

impl EphemeralCleanupGuard {
    fn new(ctrl: Arc<ControllerEngine>, sandbox_id: String) -> Self { Self { ctrl, sandbox_id, active: true } }
    fn disarm(&mut self) { self.active = false; }

    fn cleanup_in_background(ctrl: Arc<ControllerEngine>, id: String) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
        let fut = tracing::Instrument::instrument(async move {
            let mut backoff_ms = 50u64;
            for _ in 0..16 {
                match ctrl.delete_sandbox(&id, false).await {
                    Ok(_) => break,
                    Err(e) if e.code == OrchErrorCode::Conflict => {
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        backoff_ms = (backoff_ms * 2).min(1_000);
                    }
                    Err(_) => break,
                }
            }
            ctrl.purge_terminated_sandbox(&id).await;
        }, tracing::Span::current());
        if let Some(req_id) = crate::telemetry::current_request_id() {
            handle.spawn(crate::telemetry::CURRENT_REQUEST_ID.scope(req_id, fut));
        } else {
            handle.spawn(fut);
        }
    }
}

impl Drop for EphemeralCleanupGuard {
    fn drop(&mut self) {
        if self.active { Self::cleanup_in_background(Arc::clone(&self.ctrl), self.sandbox_id.clone()); }
    }
}

struct ProgressTracker<'a> {
    ctrl: &'a ControllerEngine,
    session_id: Option<String>,
    sandbox_id: &'a str,
    token: Option<Value>,
    progress_bytes: u64,
    unemitted_bytes: usize,
    last_emit: Instant,
    last_line: String,
}

impl<'a> ProgressTracker<'a> {
    fn new(ctrl: &'a ControllerEngine, ctx: &McpCallContext, sandbox_id: &'a str) -> Self {
        Self {
            ctrl, session_id: ctx.session_id.clone(), sandbox_id, token: ctx.progress_token.clone(),
            progress_bytes: 0, unemitted_bytes: 0, last_emit: Instant::now(), last_line: String::new(),
        }
    }

    fn emit(&mut self, progress: u64, message: Option<String>) {
        let Some(ref tok) = self.token else { return };
        self.ctrl.emit_mcp_progress(McpProgressEvent {
            session_id: self.session_id.clone(), sandbox_id: Some(self.sandbox_id.to_string()),
            progress_token: tok.clone(), progress, total: None, message,
        });
        (self.unemitted_bytes, self.last_emit) = (0, Instant::now());
    }

    fn emit_started(&mut self, msg: String) { self.emit(0, Some(msg)); }

    fn on_chunk(&mut self, chunk: &str, redactor: &SecretRedactor) {
        if self.token.is_none() { return; }
        self.progress_bytes = self.progress_bytes.saturating_add(chunk.len() as u64);
        self.unemitted_bytes = self.unemitted_bytes.saturating_add(chunk.len());
        // Suppress raw output snippets when Keychain secrets are active so secrets split across chunks never leak.
        if redactor.is_empty() {
            if let Some(line) = chunk.lines().rev().find(|l| !l.trim().is_empty()) {
                let mut full = line.trim().to_string();
                redactor.redact_text(&mut full);
                self.last_line = full.chars().take(240).collect();
            }
        } else {
            self.last_line.clear();
        }
        if self.unemitted_bytes > 0
            && self.last_emit.elapsed() >= MCP_PROGRESS_THROTTLE
            && (self.unemitted_bytes >= MCP_PROGRESS_BYTE_STEP || self.last_emit.elapsed() >= MCP_PROGRESS_THROTTLE)
        {
            let msg = (!self.last_line.is_empty()).then(|| self.last_line.clone());
            self.emit(self.progress_bytes, msg);
        }
    }

    fn flush_final(&mut self, redactor: &SecretRedactor) {
        if self.token.is_some() && self.unemitted_bytes > 0 {
            let msg = (redactor.is_empty() && !self.last_line.is_empty()).then(|| self.last_line.clone());
            self.emit(self.progress_bytes, msg);
        }
    }
}

enum StreamNext<E> { Event(E), Cancelled, Closed }

async fn recv_or_cancel<E>(rx: &mut mpsc::Receiver<E>, cancel_rx: &mut watch::Receiver<bool>, watch_open: &mut bool) -> StreamNext<E> {
    loop {
        tokio::select! {
            biased;
            changed = cancel_rx.changed(), if *watch_open => match changed {
                Ok(()) if *cancel_rx.borrow() => return StreamNext::Cancelled,
                Ok(()) => continue,
                Err(_) => { *watch_open = false; continue; }
            },
            ev = rx.recv() => return match ev { Some(e) => StreamNext::Event(e), None => StreamNext::Closed },
        }
    }
}

impl ControllerEngine {
    /// Single-JOIN hot-path lookup for pinned `/mcp/sandboxes/{id}` `tools/call`.
    pub(crate) async fn get_mcp_pinned_target(
        &self, id_or_name: &str,
    ) -> Result<(SandboxInstance, Option<SandboxType>, Option<NodeRecord>, Option<SandboxProfile>)> {
        if let Some(ref pg) = self.pg { return pg.get_mcp_pinned_target(id_or_name).await; }
        let st = self.state.read().await;
        let id = st.resolve_sandbox_id(id_or_name).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let sbx = st.sandboxes.get(&id).cloned().ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let stype = sbx.sandbox_type.as_deref().and_then(|tn| st.types.get(tn).cloned());
        let node = sbx.assigned_node.as_deref().and_then(|nid| st.nodes.get(nid).cloned());
        let profile = st.profiles.get(&sbx.profile).cloned();
        Ok((sbx, stype, node, profile))
    }

    pub async fn invoke_type_tool(self: &Arc<Self>, pinned_sandbox_id: Option<&str>, type_name: &str, tool_name: &str, raw_args: Value) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let res = async {
            let stype = self.get_type(type_name).await?;
            let tool_spec = stype.tools.iter().find(|t| t.name == tool_name)
                .ok_or_else(|| OrchError::not_found(format!("tool '{tool_name}' not found on sandbox type '{type_name}'")))?;
            self.invoke_resolved_type_tool_inner(pinned_sandbox_id, None, &stype, tool_spec, raw_args, None).await
        }.await;
        self.record_mcp_tool_outcome(&res);
        res
    }

    pub(crate) async fn invoke_resolved_type_tool(
        self: &Arc<Self>, pinned_sandbox_id: Option<&str>, stype: &SandboxType,
        tool_spec: &SandboxToolSpec, raw_args: Value, mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let res = self.invoke_resolved_type_tool_inner(pinned_sandbox_id, None, stype, tool_spec, raw_args, mcp_ctx).await;
        self.record_mcp_tool_outcome(&res);
        res
    }

    pub(crate) async fn invoke_resolved_type_tool_preloaded(
        self: &Arc<Self>, preloaded: PreloadedTarget, stype: &SandboxType,
        tool_spec: &SandboxToolSpec, raw_args: Value, mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let pinned_id = preloaded.0.id.clone();
        let res = self.invoke_resolved_type_tool_inner(Some(&pinned_id), Some(preloaded), stype, tool_spec, raw_args, mcp_ctx).await;
        self.record_mcp_tool_outcome(&res);
        res
    }

    fn record_mcp_tool_outcome(&self, res: &Result<ToolExecutionOutcome>) {
        if matches!(res, Err(_) | Ok(ToolExecutionOutcome { is_error: true, .. })) {
            self.metric_mcp_tool_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_on_existing_sandbox(
        self: &Arc<Self>, stype: &SandboxType, tool_spec: &SandboxToolSpec, target_id: &str,
        preloaded: Option<PreloadedTarget>, args_obj: serde_json::Map<String, Value>, mode_label: &str,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        let triple = match preloaded { Some(t) => t, None => self.load_sandbox_target(target_id).await? };
        let sbx = triple.0.clone();
        if sbx.state == SandboxState::Terminated {
            return Err(OrchError::conflict(format!("sandbox '{}' is Terminated and cannot run tools", sbx.id)));
        }
        if sbx.sandbox_type.as_deref() != Some(stype.name.as_str()) {
            return Err(OrchError::forbidden(format!("sandbox '{}' (type={:?}) does not match required sandbox type '{}'", sbx.id, sbx.sandbox_type, stype.name)));
        }
        let action = mcp_schema::validate_and_materialize(tool_spec, &Value::Object(args_obj))?;
        let outcome = self.execute_materialized_action(&sbx.id, Some(triple), &tool_spec.name, action, mcp_ctx).await?;
        self.audit_result("mcp.tool_call", AuditOutcome::from_succeeded(Some(!outcome.is_error)), Some(&sbx.id), outcome.node_id.as_deref(), format!("type={}, tool={}, mode={mode_label}, ok={}", stype.name, tool_spec.name, !outcome.is_error));
        Ok(outcome)
    }

    async fn invoke_resolved_type_tool_inner(
        self: &Arc<Self>, pinned_sandbox_id: Option<&str>, preloaded: Option<PreloadedTarget>,
        stype: &SandboxType, tool_spec: &SandboxToolSpec, raw_args: Value, mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        let mut args_obj = match raw_args {
            Value::Null => serde_json::Map::new(),
            Value::Object(map) => map,
            _ => return Err(OrchError::bad_request("tool arguments must be a JSON object")),
        };

        if let Some(pinned) = pinned_sandbox_id {
            if args_obj.contains_key("sandbox_id") {
                return Err(OrchError::bad_request("sandbox_id is pinned by this endpoint and cannot be passed in arguments"));
            }
            let mode = if stype.session_mode == TypeSessionMode::Stateful { "stateful" } else { "ephemeral_pinned" };
            return self.invoke_on_existing_sandbox(stype, tool_spec, pinned, preloaded, args_obj, mode, mcp_ctx).await;
        }

        match stype.session_mode {
            TypeSessionMode::Stateful => {
                let target_id = match args_obj.remove("sandbox_id") {
                    Some(Value::String(s)) if !s.trim().is_empty() => s,
                    _ => return Err(OrchError::bad_request(format!("stateful tool '{}__{}' requires non-empty string parameter 'sandbox_id'", stype.name, tool_spec.name))),
                };
                self.invoke_on_existing_sandbox(stype, tool_spec, &target_id, None, args_obj, "stateful", mcp_ctx).await
            }
            TypeSessionMode::Ephemeral => {
                let action = mcp_schema::validate_and_materialize(tool_spec, &Value::Object(args_obj))?;
                let require_linux_exec = matches!(action, MaterializedAction::Exec { .. } | MaterializedAction::SessionExec { .. } | MaterializedAction::ServiceControl(_));
                let cancelled = Arc::new(AtomicBool::new(false));
                struct CancelFlagGuard(Arc<AtomicBool>, bool);
                impl Drop for CancelFlagGuard { fn drop(&mut self) { if self.1 { self.0.store(true, Ordering::Release); } } }
                let mut cancel_guard = CancelFlagGuard(Arc::clone(&cancelled), true);
                let (ctrl_create, cancel_bg) = (Arc::clone(self), Arc::clone(&cancelled));
                let create_req = CreateSandboxRequest {
                    profile: stype.profile.clone(), sandbox_type: Some(stype.name.clone()), name: None,
                    mounts: Vec::new(), env: BTreeMap::new(), idle_ttl_secs: Some(60), auto_start: true,
                    node_selector: BTreeMap::new(), require_linux_exec,
                };
                let (ephemeral, mut guard) = crate::telemetry::spawn_traced(async move {
                    let sbx = ctrl_create.create_sandbox(create_req, None).await?;
                    let guard = EphemeralCleanupGuard::new(ctrl_create, sbx.id.clone());
                    if cancel_bg.load(Ordering::Acquire) {
                        drop(guard);
                        return Err(OrchError::conflict("ephemeral MCP tool request was cancelled during sandbox startup"));
                    }
                    Ok((sbx, guard))
                }).await.map_err(|e| OrchError::internal(format!("ephemeral create join error: {e}")))??;
                cancel_guard.1 = false;

                let exec_res = self.execute_materialized_action(&ephemeral.id, None, &tool_spec.name, action, mcp_ctx).await;
                let del_res = self.delete_sandbox(&ephemeral.id, false).await;
                if del_res.is_ok() || del_res.as_ref().is_err_and(|e| e.code == OrchErrorCode::NotFound) {
                    self.purge_terminated_sandbox(&ephemeral.id).await;
                    guard.disarm();
                }

                let outcome = exec_res?;
                self.audit_result("mcp.tool_call", AuditOutcome::from_succeeded(Some(!outcome.is_error)), Some(&ephemeral.id), ephemeral.assigned_node.as_deref(), format!("type={}, tool={}, mode=ephemeral, ok={}", stype.name, tool_spec.name, !outcome.is_error));
                Ok(outcome)
            }
        }
    }

    async fn run_fs_outcome(self: &Arc<Self>, sbx_id: &str, preloaded: Option<PreloadedTarget>, auto_wake: bool, rpc: WorkerFsRpcRequest, pretty: bool) -> Result<ToolExecutionOutcome> {
        let (val, nid) = Box::pin(self.run_fs_rpc_with_recovery(sbx_id, preloaded, auto_wake, rpc)).await?;
        Ok(json_outcome(val, sbx_id, Some(nid), pretty))
    }

    async fn run_db_outcome(self: &Arc<Self>, sbx_id: &str, preloaded: Option<PreloadedTarget>, auto_wake: bool, op: &str, payload: rsandbox::storage::sqlite::SqlitePayload) -> Result<ToolExecutionOutcome> {
        let (val, nid) = Box::pin(self.run_db_with_recovery(sbx_id, preloaded, auto_wake, op, payload)).await?;
        Ok(json_outcome(val, sbx_id, Some(nid), true))
    }

    async fn execute_materialized_action(
        self: &Arc<Self>, sandbox_id: &str, preloaded: Option<PreloadedTarget>,
        tool_name: &str, action: MaterializedAction, mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        match action {
            MaterializedAction::Exec { req, output_format, keychain_argv_slots, keychain_env_map } => {
                Box::pin(self.execute_exec_action(sandbox_id, preloaded, tool_name, req, output_format, keychain_argv_slots, keychain_env_map, mcp_ctx)).await
            }
            MaterializedAction::FsRead { req, multimodal } => Box::pin(self.execute_fs_read_action(sandbox_id, preloaded, req, multimodal)).await,
            MaterializedAction::FsWrite(req) => {
                let mut rpc = WorkerFsRpcRequest::new("write", req.path);
                (rpc.content, rpc.encoding, rpc.append) = (Some(req.content), req.encoding, req.append);
                self.run_fs_outcome(sandbox_id, preloaded, req.auto_wake, rpc, false).await
            }
            MaterializedAction::FsList(req) => self.run_fs_outcome(sandbox_id, preloaded, req.auto_wake, WorkerFsRpcRequest::new("list", req.path), true).await,
            MaterializedAction::FsDelete(req) => {
                let mut rpc = WorkerFsRpcRequest::new("delete", req.path);
                rpc.recursive = req.recursive;
                self.run_fs_outcome(sandbox_id, preloaded, req.auto_wake, rpc, false).await
            }
            MaterializedAction::FsPatch(req) => {
                let mut rpc = WorkerFsRpcRequest::new("patch", req.path);
                (rpc.patch_spec, rpc.dry_run) = (Some(req.spec), req.dry_run);
                self.run_fs_outcome(sandbox_id, preloaded, req.auto_wake, rpc, true).await
            }
            MaterializedAction::FsGlob(req) => {
                let mut rpc = WorkerFsRpcRequest::new("glob", req.base_path.clone().unwrap_or_else(|| "/workspace".into()));
                rpc.glob_opts = Some(rsandbox::storage::patch::FsGlobOptions {
                    pattern: req.pattern, base_path: req.base_path, include_dirs: req.include_dirs, max_results: req.max_results,
                });
                self.run_fs_outcome(sandbox_id, preloaded, req.auto_wake, rpc, true).await
            }
            MaterializedAction::FsGrep(req) => {
                let mut rpc = WorkerFsRpcRequest::new("grep", req.base_path.clone().unwrap_or_else(|| "/workspace".into()));
                rpc.grep_opts = Some(rsandbox::storage::patch::FsGrepOptions {
                    pattern: req.pattern, fixed_strings: req.fixed_strings, case_insensitive: req.case_insensitive,
                    base_path: req.base_path, glob: req.glob, context_before: req.context_before,
                    context_after: req.context_after, max_matches: req.max_matches, max_file_bytes: req.max_file_bytes,
                });
                self.run_fs_outcome(sandbox_id, preloaded, req.auto_wake, rpc, true).await
            }
            MaterializedAction::SessionExec { kind, workdir, code, session_id, reset, timeout_ms, auto_attach_images } => {
                Box::pin(self.execute_session_exec_action(sandbox_id, tool_name, kind, workdir, code, session_id, reset, timeout_ms, auto_attach_images, mcp_ctx)).await
            }
            MaterializedAction::ServiceControl(action) => Box::pin(self.execute_service_control_action(sandbox_id, action)).await,
            MaterializedAction::SandboxFork(req) => {
                let child = Box::pin(self.fork_sandbox(sandbox_id, req, None)).await?;
                Ok(json_outcome(serde_json::to_value(&child)?, sandbox_id, None, true))
            }
            MaterializedAction::DbQuery(req) => self.run_db_outcome(sandbox_id, preloaded, req.auto_wake, "query", req.into_sqlite_payload()).await,
            MaterializedAction::DbExec(req) => self.run_db_outcome(sandbox_id, preloaded, req.auto_wake, "exec", req.into_sqlite_payload()).await,
            MaterializedAction::DbSchema(req) => self.run_db_outcome(sandbox_id, preloaded, req.auto_wake, "schema", req.into_sqlite_payload()).await,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_exec_action(
        self: &Arc<Self>, sandbox_id: &str, mut preloaded: Option<PreloadedTarget>, tool_name: &str,
        mut req: crate::model::ExecRequest, output_format: ToolOutputFormat,
        keychain_argv_slots: Vec<mcp_schema::KeychainArgSlot>, keychain_env_map: BTreeMap<String, String>,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        req.keychain_keys = Some(Vec::new());
        let (mut injected_secrets, mut display_command) = (ZeroizedSecrets::default(), None);
        if !keychain_argv_slots.is_empty() || !keychain_env_map.is_empty() {
            if !keychain_argv_slots.is_empty() {
                let mut redacted_cmd = req.command.clone();
                for slot in &keychain_argv_slots {
                    if let Some(cell) = redacted_cmd.get_mut(slot.argv_index) {
                        *cell = match &slot.inline_prefix {
                            Some(p) => format!("{p}[REDACTED:keychain:{}]", slot.key),
                            None => format!("[REDACTED:keychain:{}]", slot.key),
                        };
                    }
                }
                display_command = Some(redacted_cmd);
            }
            let needed_keys: BTreeSet<String> = keychain_argv_slots.iter().map(|s| s.key.clone()).chain(keychain_env_map.values().cloned()).collect();
            let needed_vec: Vec<String> = needed_keys.iter().cloned().collect();
            req.keychain_keys = Some(needed_vec.clone());
            let orig_prof = preloaded.as_ref().and_then(|(_, _, p)| p.clone());
            let (mut resolved, refreshed) = self.keychain_get_many_with_preloaded(sandbox_id, preloaded.take(), needed_vec, None, true).await?;
            if let Some((fresh_sbx, fresh_node)) = refreshed { preloaded = Some((fresh_sbx, Some(fresh_node), orig_prof)); }
            for kc_key in &needed_keys {
                let Some(secret_val) = resolved.get(kc_key) else {
                    for v in resolved.values_mut() { zeroize::Zeroize::zeroize(v); }
                    return Err(OrchError::not_found(format!("tool '{tool_name}' requires keychain key '{kc_key}' in sandbox '{sandbox_id}', which is not set")));
                };
                injected_secrets.0.push((kc_key.clone(), secret_val.clone()));
            }
            for slot in &keychain_argv_slots {
                if let Some(secret) = resolved.get(&slot.key) && let Some(cell) = req.command.get_mut(slot.argv_index) {
                    *cell = match &slot.inline_prefix { Some(p) => format!("{p}{secret}"), None => secret.clone() };
                }
            }
            for (env_k, kc_key) in &keychain_env_map {
                if let Some(secret) = resolved.get(kc_key) { req.env.insert(env_k.clone(), secret.clone()); }
            }
            for v in resolved.values_mut() { zeroize::Zeroize::zeroize(v); }
            injected_secrets.0.sort_by_key(|b| std::cmp::Reverse(b.1.len()));
        }

        let redactor = SecretRedactor::compile(&injected_secrets.0);
        drop(injected_secrets);

        let (stdout, stderr, exit_code, timed_out, node_id) = if let Some(mut ctx) = mcp_ctx {
            if ctx.is_cancelled() {
                return Ok(ToolExecutionOutcome::err(format!("tool '{tool_name}' cancelled before start"), Some(sandbox_id.to_string()), None));
            }
            let mut rx = match self.exec_sandbox_stream_with_preloaded(sandbox_id, preloaded, req, display_command).await {
                Ok(r) => r,
                Err(mut e) => { redactor.redact_text(&mut e.message); return Err(e); }
            };
            let (mut stdout, mut stderr, mut exit_code, mut timed_out, mut node_id) = (String::new(), String::new(), None, false, String::new());
            let (mut exec_id_opt, mut progress, mut watch_open) = (None::<String>, ProgressTracker::new(self, &ctx, sandbox_id), true);

            loop {
                match recv_or_cancel(&mut rx, &mut ctx.cancel_rx, &mut watch_open).await {
                    StreamNext::Cancelled => {
                        if let Some(ref eid) = exec_id_opt && ctx.try_claim_kill_dispatch() { let _ = self.kill_exec(sandbox_id, eid).await; }
                        drop(rx);
                        return Ok(ToolExecutionOutcome::err(format!("tool '{tool_name}' cancelled by client"), Some(sandbox_id.to_string()), (!node_id.is_empty()).then_some(node_id)));
                    }
                    StreamNext::Closed => break,
                    StreamNext::Event(ev) => match ev {
                        ExecStreamEvent::Started { exec_id, node_id: nid, .. } => {
                            (node_id, exec_id_opt) = (nid, Some(exec_id.clone()));
                            ctx.set_target(McpCancelTarget::Exec { sandbox_id: sandbox_id.to_string(), exec_id: exec_id.clone() });
                            if ctx.is_cancelled() {
                                if ctx.try_claim_kill_dispatch() { let _ = self.kill_exec(sandbox_id, &exec_id).await; }
                                drop(rx);
                                return Ok(ToolExecutionOutcome::err(format!("tool '{tool_name}' cancelled by client"), Some(sandbox_id.to_string()), Some(node_id)));
                            }
                            progress.emit_started(format!("started {tool_name}"));
                        }
                        ExecStreamEvent::Stdout { data } => { append_capped(&mut stdout, &data, MAX_MCP_STREAM_CAPTURE_BYTES); progress.on_chunk(&data, &redactor); }
                        ExecStreamEvent::Stderr { data } => { append_capped(&mut stderr, &data, MAX_MCP_STREAM_CAPTURE_BYTES); progress.on_chunk(&data, &redactor); }
                        ExecStreamEvent::Exit { exit_code: ec, timed_out: to, .. } => { (exit_code, timed_out) = (ec, to); progress.flush_final(&redactor); break; }
                        ExecStreamEvent::Error { code, mut message } => { redactor.redact_text(&mut message); return Err(OrchError::new(OrchErrorCode::from_code_str(&code), message)); }
                    },
                }
            }
            (stdout, stderr, exit_code, timed_out, node_id)
        } else {
            let resp = match self.exec_sandbox_with_preloaded(sandbox_id, preloaded, req, display_command).await {
                Ok(r) => r,
                Err(mut e) => { redactor.redact_text(&mut e.message); return Err(e); }
            };
            (resp.stdout, resp.stderr, resp.exit_code, resp.timed_out, resp.node_id)
        };

        let (mut is_error, mut structured_content) = (timed_out || exit_code != Some(0), None);
        let mut text = if !is_error && output_format == ToolOutputFormat::Json {
            match serde_json::from_str::<Value>(stdout.trim()) {
                Ok(val) => { structured_content = Some(val); stdout }
                Err(e) => { is_error = true; format!("tool '{tool_name}' declared JSON output, but stdout was not valid JSON ({e}):\n{stdout}") }
            }
        } else {
            format_exec_text(&format!("tool '{tool_name}'"), &format!("{exit_code:?}"), timed_out, is_error, &stdout, &stderr)
        };

        let mut text_already_redacted = false;
        if let Some(ref mut sc) = structured_content {
            redactor.redact_json(sc);
            if !redactor.is_empty() && let Ok(reserialized) = serde_json::to_string(sc) { (text, text_already_redacted) = (reserialized, true); }
        }
        if !text_already_redacted { redactor.redact_text(&mut text); }

        Ok(ToolExecutionOutcome {
            text, content_blocks: Vec::new(), structured_content, is_error,
            sandbox_id: Some(sandbox_id.to_string()), node_id: (!node_id.is_empty()).then_some(node_id),
        })
    }

    async fn execute_fs_read_action(
        self: &Arc<Self>, sandbox_id: &str, preloaded: Option<PreloadedTarget>,
        req: crate::model::FsReadRequest, multimodal: bool,
    ) -> Result<ToolExecutionOutcome> {
        let req_path = req.path.clone();
        let mut rpc = WorkerFsRpcRequest::new("read", req.path);
        rpc.max_bytes = req.max_bytes;
        let (val, node_id) = self.run_fs_rpc_with_recovery(sandbox_id, preloaded, req.auto_wake, rpc).await?;

        let encoding = val.get("encoding").and_then(Value::as_str).unwrap_or("utf-8");
        let mime_type = val.get("mime_type").and_then(Value::as_str).map(str::to_string);
        let size_bytes = val.get("size_bytes").and_then(Value::as_u64).unwrap_or(0);
        let content_str = val.get("content").and_then(Value::as_str);

        if multimodal && encoding == "base64" && let Some(b64) = content_str {
            let mime = mime_type.clone().unwrap_or_else(|| "application/octet-stream".into());
            let is_image = matches!(mime.as_str(), "image/png" | "image/jpeg" | "image/webp" | "image/gif") && b64.len() <= MAX_MULTIMODAL_IMAGE_B64_BYTES;
            let (summary, payload_block) = if is_image {
                (format!("Read image {req_path} ({mime}, {size_bytes} bytes)"), ToolContentBlock::Image { data: b64.to_string(), mime_type: mime })
            } else {
                let rel = req_path.strip_prefix("/workspace/").unwrap_or(req_path.trim_start_matches('/'));
                let uri = format!("rsandbox://{sandbox_id}/workspace/{}", crate::endpoint_pool::percent_encode(rel, true, false));
                (format!("Read binary file {req_path} ({mime}, {size_bytes} bytes)"), ToolContentBlock::Resource { uri, mime_type: Some(mime), text: None, blob: Some(b64.to_string()) })
            };
            return Ok(ToolExecutionOutcome {
                text: summary.clone(), content_blocks: vec![ToolContentBlock::Text { text: summary }, payload_block],
                structured_content: Some(json!({ "path": req_path, "mime_type": mime_type, "size_bytes": size_bytes, "encoding": "base64" })),
                is_error: false, sandbox_id: Some(sandbox_id.to_string()), node_id: Some(node_id),
            });
        }

        let text = content_str.map(str::to_string).unwrap_or_else(|| serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()));
        Ok(ToolExecutionOutcome::ok(text, Some(val), Some(sandbox_id.to_string()), Some(node_id)))
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_session_exec_action(
        self: &Arc<Self>, sandbox_id: &str, tool_name: &str, kind: crate::model::SessionKind,
        workdir: String, code: String, session_id: Option<String>, reset: bool,
        timeout_ms: Option<u64>, auto_attach_images: bool, mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        // MCP sessions strictly disable guest Keychain exposure (`keychain_keys: Some(vec![])`).
        let mk_create_req = |workdir: String| CreateSessionRequest {
            kind, workdir, env: BTreeMap::new(), keychain_keys: Some(Vec::new()), idle_timeout_secs: None, auto_wake: true,
        };
        let existing = self.session_list(sandbox_id).await?;
        let existing_sid = if let Some(explicit_sid) = session_id {
            if !existing.iter().any(|s| s.session_id == explicit_sid && s.keychain_isolated) {
                return Err(OrchError::forbidden(format!(
                    "MCP tool cannot access session '{explicit_sid}' in sandbox '{sandbox_id}' (must be an existing keychain-isolated session)"
                )));
            }
            Some(explicit_sid)
        } else {
            existing.into_iter().find(|s| s.kind == kind && s.keychain_isolated && matches!(s.status, SessionStatus::Running | SessionStatus::Busy)).map(|s| s.session_id)
        };
        let target_sid = match (existing_sid, reset) {
            (Some(sid), false) => sid,
            (Some(sid), true) => { let _ = self.session_close_with_isolation(sandbox_id, &sid, true).await; self.session_create(sandbox_id, mk_create_req(workdir)).await?.session_id }
            (None, _) => self.session_create(sandbox_id, mk_create_req(workdir)).await?.session_id,
        };

        let exec_req = SessionExecRequest { code, timeout_ms, max_output_bytes: None, auto_attach_images, auto_wake: true };
        let (exit_code, timed_out, stdout, stderr, cwd, duration_ms, attached_images) = if let Some(mut ctx) = mcp_ctx {
            if ctx.is_cancelled() {
                return Ok(ToolExecutionOutcome::err(format!("tool '{tool_name}' cancelled before start"), Some(sandbox_id.to_string()), None));
            }
            ctx.set_target(McpCancelTarget::Session { sandbox_id: sandbox_id.to_string(), session_id: target_sid.clone() });
            let mut rx = self.session_exec_stream_with_isolation(sandbox_id, &target_sid, exec_req, true).await?;
            let empty_redactor = SecretRedactor::compile(&[]);
            let (mut stdout, mut stderr, mut exit_code, mut timed_out) = (String::new(), String::new(), 0i32, false);
            let (mut cwd, mut duration_ms, mut attached_images) = ("/workspace".to_string(), 0u64, Vec::<AttachedImage>::new());
            let (mut progress, mut watch_open) = (ProgressTracker::new(self, &ctx, sandbox_id), true);

            loop {
                match recv_or_cancel(&mut rx, &mut ctx.cancel_rx, &mut watch_open).await {
                    StreamNext::Cancelled => {
                        if ctx.try_claim_kill_dispatch() { let _ = self.session_interrupt_with_isolation(sandbox_id, &target_sid, true).await; }
                        drop(rx);
                        let mut out = ToolExecutionOutcome::err(format!("tool '{tool_name}' cancelled by client (session interrupted)"), Some(sandbox_id.to_string()), None);
                        out.structured_content = Some(json!({ "session_id": target_sid, "cancelled": true }));
                        return Ok(out);
                    }
                    StreamNext::Closed => break,
                    StreamNext::Event(ev) => match ev {
                        SessionStreamEvent::Started { .. } => progress.emit_started(format!("running {tool_name}")),
                        SessionStreamEvent::Stdout { data } => { append_capped(&mut stdout, &data, MAX_MCP_STREAM_CAPTURE_BYTES); progress.on_chunk(&data, &empty_redactor); }
                        SessionStreamEvent::Stderr { data } => { append_capped(&mut stderr, &data, MAX_MCP_STREAM_CAPTURE_BYTES); progress.on_chunk(&data, &empty_redactor); }
                        SessionStreamEvent::Exit { exit_code: ec, timed_out: to, cwd: c, duration_ms: dm, attached_images: imgs, .. } => {
                            (exit_code, timed_out, cwd, duration_ms, attached_images) = (ec, to, c, dm, imgs);
                            progress.flush_final(&empty_redactor);
                            break;
                        }
                        SessionStreamEvent::Error { code, message } => return Err(OrchError::new(OrchErrorCode::from_code_str(&code), message)),
                    },
                }
            }
            (exit_code, timed_out, stdout, stderr, cwd, duration_ms, attached_images)
        } else {
            let r = self.session_exec_with_isolation(sandbox_id, &target_sid, exec_req, true).await?;
            (r.exit_code, r.timed_out, r.stdout, r.stderr, r.cwd, r.duration_ms, r.attached_images)
        };

        let is_error = timed_out || exit_code != 0;
        let label = if timed_out { format!("session '{target_sid}' execution") } else { format!("session '{target_sid}'") };
        let text = format_exec_text(&label, &exit_code.to_string(), timed_out, is_error, &stdout, &stderr);

        let (mut content_blocks, mut image_meta) = (Vec::new(), Vec::new());
        if !attached_images.is_empty() {
            content_blocks.push(ToolContentBlock::Text { text: text.clone() });
            for img in attached_images {
                image_meta.push(json!({ "path": img.path, "mime_type": img.mime_type, "size_bytes": img.size_bytes }));
                content_blocks.push(ToolContentBlock::Image { data: img.data_base64, mime_type: img.mime_type });
            }
        }
        Ok(ToolExecutionOutcome {
            text, content_blocks,
            structured_content: Some(json!({
                "session_id": target_sid, "exit_code": exit_code, "timed_out": timed_out,
                "cwd": cwd, "duration_ms": duration_ms, "stdout": stdout, "stderr": stderr, "attached_images": image_meta,
            })),
            is_error, sandbox_id: Some(sandbox_id.to_string()), node_id: None,
        })
    }

    async fn ensure_isolated_service(self: &Arc<Self>, sandbox_id: &str, name: &str, verb: &str) -> Result<()> {
        if self.service_list(sandbox_id).await?.iter().any(|s| s.name == name && !s.keychain_isolated) {
            return Err(OrchError::forbidden(format!("MCP tool cannot {verb} non-keychain-isolated service '{name}' in sandbox '{sandbox_id}'")));
        }
        Ok(())
    }

    async fn execute_service_control_action(self: &Arc<Self>, sandbox_id: &str, action: ServiceControlAction) -> Result<ToolExecutionOutcome> {
        match action {
            ServiceControlAction::Start(mut req) => {
                // MCP services strictly disable guest Keychain exposure!
                req.keychain_keys = Some(Vec::new());
                Ok(json_outcome(serde_json::to_value(self.service_start(sandbox_id, req).await?)?, sandbox_id, None, true))
            }
            ServiceControlAction::List => {
                let list: Vec<_> = self.service_list(sandbox_id).await?.into_iter().filter(|s| s.keychain_isolated).collect();
                Ok(json_outcome(json!({ "services": list }), sandbox_id, None, true))
            }
            ServiceControlAction::Logs { name, query } => {
                self.ensure_isolated_service(sandbox_id, &name, "read logs of").await?;
                Ok(json_outcome(serde_json::to_value(self.service_logs_with_isolation(sandbox_id, &name, query, true).await?)?, sandbox_id, None, true))
            }
            ServiceControlAction::Stop { name } => {
                self.ensure_isolated_service(sandbox_id, &name, "stop").await?;
                let stopped = self.service_stop_with_isolation(sandbox_id, &name, true).await?;
                Ok(json_outcome(json!({ "name": name, "stopped": stopped }), sandbox_id, None, false))
            }
        }
    }
}

fn format_exec_text(label: &str, exit_desc: &str, timed_out: bool, is_error: bool, stdout: &str, stderr: &str) -> String {
    if timed_out {
        let mut msg = format!("{label} timed out");
        if !stdout.is_empty() { msg.push_str("\nstdout:\n"); msg.push_str(stdout); }
        if !stderr.is_empty() { msg.push_str("\nstderr:\n"); msg.push_str(stderr); }
        msg
    } else if is_error {
        let mut msg = format!("{label} failed (exit_code={exit_desc})");
        if !stderr.is_empty() { msg.push_str("\nstderr:\n"); msg.push_str(stderr); }
        if !stdout.is_empty() { msg.push_str("\nstdout:\n"); msg.push_str(stdout); }
        msg
    } else if !stdout.is_empty() { stdout.to_string() }
    else if !stderr.is_empty() { stderr.to_string() }
    else { "(ok)".to_string() }
}

fn append_capped(dst: &mut String, chunk: &str, cap: usize) {
    if dst.len() >= cap { return; }
    let rem = cap - dst.len();
    if chunk.len() <= rem {
        dst.push_str(chunk);
    } else {
        let mut end = rem;
        while end > 0 && !chunk.is_char_boundary(end) { end -= 1; }
        dst.push_str(&chunk[..end]);
    }
}

fn json_outcome(val: Value, sandbox_id: &str, node_id: Option<String>, pretty: bool) -> ToolExecutionOutcome {
    let text = if pretty { serde_json::to_string_pretty(&val) } else { serde_json::to_string(&val) }.unwrap_or_else(|_| val.to_string());
    ToolExecutionOutcome::ok(text, Some(val), Some(sandbox_id.to_string()), node_id)
}
