use super::redactor::{SecretRedactor, ZeroizedSecrets};
use super::{ControllerEngine, McpCallContext, McpCancelTarget, McpProgressEvent, PreloadedTarget};
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::mcp_schema::{self, MaterializedAction, ServiceControlAction};
use crate::model::{
    AttachedImage, CreateSandboxRequest, CreateSessionRequest, ExecStreamEvent, NodeRecord,
    SandboxInstance, SandboxProfile, SandboxState, SandboxToolSpec, SandboxType,
    SessionExecRequest, SessionStatus, SessionStreamEvent, ToolContentBlock, ToolExecutionOutcome,
    ToolOutputFormat, TypeSessionMode,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const MCP_PROGRESS_THROTTLE: Duration = Duration::from_millis(250);
const MCP_PROGRESS_BYTE_STEP: usize = 4096;
const MAX_MCP_STREAM_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MULTIMODAL_IMAGE_B64_BYTES: usize = 6 * 1024 * 1024;

/// RAII cancellation guard ensuring an ephemeral MCP sandbox is destroyed & purged even if
/// the HTTP request future is dropped mid-execution (client disconnect / timeout / task abort).
/// Retries transient transitional `Conflict` errors so an in-flight wake/shutdown never orphans the sandbox.
struct EphemeralCleanupGuard {
    ctrl: Arc<ControllerEngine>,
    sandbox_id: String,
    active: bool,
}

impl EphemeralCleanupGuard {
    fn new(ctrl: Arc<ControllerEngine>, sandbox_id: String) -> Self {
        Self {
            ctrl,
            sandbox_id,
            active: true,
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }

    fn cleanup_in_background(ctrl: Arc<ControllerEngine>, id: String) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let span = tracing::Span::current();
            let fut = tracing::Instrument::instrument(
                async move {
                    let mut backoff_ms = 50u64;
                    for _ in 0..16 {
                        match ctrl.delete_sandbox(&id, false).await {
                            Ok(_) => break,
                            Err(e) if e.code == OrchErrorCode::NotFound => break,
                            Err(e) if e.code == OrchErrorCode::Conflict => {
                                tokio::time::sleep(std::time::Duration::from_millis(backoff_ms))
                                    .await;
                                backoff_ms = (backoff_ms * 2).min(1_000);
                            }
                            Err(_) => break,
                        }
                    }
                    ctrl.purge_terminated_sandbox(&id).await;
                },
                span,
            );
            if let Some(req_id) = crate::telemetry::current_request_id() {
                handle.spawn(crate::telemetry::CURRENT_REQUEST_ID.scope(req_id, fut));
            } else {
                handle.spawn(fut);
            }
        }
    }
}

impl Drop for EphemeralCleanupGuard {
    fn drop(&mut self) {
        if self.active {
            Self::cleanup_in_background(Arc::clone(&self.ctrl), self.sandbox_id.clone());
        }
    }
}

impl ControllerEngine {
    /// Single-JOIN hot-path lookup for pinned `/mcp/sandboxes/{id}` `tools/call`:
    /// loads sandbox + type + node + profile in 1 PG round-trip (or 1 local RwLock read).
    pub(crate) async fn get_mcp_pinned_target(
        &self,
        id_or_name: &str,
    ) -> Result<(
        SandboxInstance,
        Option<SandboxType>,
        Option<NodeRecord>,
        Option<SandboxProfile>,
    )> {
        if let Some(ref pg) = self.pg {
            return pg.get_mcp_pinned_target(id_or_name).await;
        }
        let st = self.state.read().await;
        let id = st
            .resolve_sandbox_id(id_or_name)
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let sbx = st
            .sandboxes
            .get(&id)
            .cloned()
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let stype = sbx
            .sandbox_type
            .as_deref()
            .and_then(|tn| st.types.get(tn).cloned());
        let node = sbx
            .assigned_node
            .as_deref()
            .and_then(|nid| st.nodes.get(nid).cloned());
        let profile = st.profiles.get(&sbx.profile).cloned();
        Ok((sbx, stype, node, profile))
    }

    /// Invokes a declarative business tool registered on `SandboxType`, strictly forwarded
    /// through `ControllerEngine` (auto-wake, Singleflight, Warm Pool, lease fencing, mounts).
    pub async fn invoke_type_tool(
        self: &Arc<Self>,
        pinned_sandbox_id: Option<&str>,
        type_name: &str,
        tool_name: &str,
        raw_args: Value,
    ) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let res = async {
            let stype = self.get_type(type_name).await?;
            let tool_spec = stype
                .tools
                .iter()
                .find(|t| t.name == tool_name)
                .ok_or_else(|| {
                    OrchError::not_found(format!(
                        "tool '{tool_name}' not found on sandbox type '{type_name}'"
                    ))
                })?;
            self.invoke_resolved_type_tool_inner(
                pinned_sandbox_id,
                None,
                &stype,
                tool_spec,
                raw_args,
                None,
            )
            .await
        }
        .await;
        self.record_mcp_tool_outcome(&res);
        res
    }

    /// Invokes a tool whose `SandboxType` and `SandboxToolSpec` have already been resolved
    /// (avoiding duplicate DB/state lookups on the MCP `tools/call` hot path).
    pub(crate) async fn invoke_resolved_type_tool(
        self: &Arc<Self>,
        pinned_sandbox_id: Option<&str>,
        stype: &SandboxType,
        tool_spec: &SandboxToolSpec,
        raw_args: Value,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let res = self
            .invoke_resolved_type_tool_inner(
                pinned_sandbox_id,
                None,
                stype,
                tool_spec,
                raw_args,
                mcp_ctx,
            )
            .await;
        self.record_mcp_tool_outcome(&res);
        res
    }

    /// Invokes a pinned-sandbox tool reusing the single-JOIN preloaded `(sbx, node, profile)`
    /// snapshot so pinned MCP `tools/call` executes with just 1 DB round-trip!
    pub(crate) async fn invoke_resolved_type_tool_preloaded(
        self: &Arc<Self>,
        preloaded: PreloadedTarget,
        stype: &SandboxType,
        tool_spec: &SandboxToolSpec,
        raw_args: Value,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let pinned_id = preloaded.0.id.clone();
        let res = self
            .invoke_resolved_type_tool_inner(
                Some(&pinned_id),
                Some(preloaded),
                stype,
                tool_spec,
                raw_args,
                mcp_ctx,
            )
            .await;
        self.record_mcp_tool_outcome(&res);
        res
    }

    fn record_mcp_tool_outcome(&self, res: &Result<ToolExecutionOutcome>) {
        match res {
            Ok(outcome) if outcome.is_error => {
                self.metric_mcp_tool_errors.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.metric_mcp_tool_errors.fetch_add(1, Ordering::Relaxed);
            }
            Ok(_) => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn invoke_on_existing_sandbox(
        self: &Arc<Self>,
        stype: &SandboxType,
        tool_spec: &SandboxToolSpec,
        target_id: &str,
        preloaded: Option<PreloadedTarget>,
        args_obj: serde_json::Map<String, Value>,
        mode_label: &str,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        let (sbx, preloaded_for_exec) = match preloaded {
            Some(triple) => (triple.0.clone(), Some(triple)),
            None => {
                let triple = self.load_sandbox_target(target_id).await?;
                (triple.0.clone(), Some(triple))
            }
        };
        if sbx.state == SandboxState::Terminated {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is Terminated and cannot run tools",
                sbx.id
            )));
        }
        if sbx.sandbox_type.as_deref() != Some(stype.name.as_str()) {
            return Err(OrchError::forbidden(format!(
                "sandbox '{}' (type={:?}) does not match required sandbox type '{}'",
                sbx.id, sbx.sandbox_type, stype.name
            )));
        }

        let action = mcp_schema::validate_and_materialize(tool_spec, &Value::Object(args_obj))?;
        let outcome = self
            .execute_materialized_action(
                &sbx.id,
                preloaded_for_exec,
                &tool_spec.name,
                action,
                mcp_ctx,
            )
            .await?;
        self.audit(
            "mcp.tool_call",
            Some(&sbx.id),
            outcome.node_id.as_deref(),
            format!(
                "type={}, tool={}, mode={mode_label}, ok={}",
                stype.name, tool_spec.name, !outcome.is_error
            ),
        );
        Ok(outcome)
    }

    async fn invoke_resolved_type_tool_inner(
        self: &Arc<Self>,
        pinned_sandbox_id: Option<&str>,
        preloaded: Option<PreloadedTarget>,
        stype: &SandboxType,
        tool_spec: &SandboxToolSpec,
        raw_args: Value,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        let mut args_obj = match raw_args {
            Value::Null => serde_json::Map::new(),
            Value::Object(map) => map,
            _ => {
                return Err(OrchError::bad_request(
                    "tool arguments must be a JSON object",
                ));
            }
        };

        if let Some(pinned) = pinned_sandbox_id {
            if args_obj.contains_key("sandbox_id") {
                return Err(OrchError::bad_request(
                    "sandbox_id is pinned by this endpoint and cannot be passed in arguments",
                ));
            }
            let mode_label = match stype.session_mode {
                TypeSessionMode::Stateful => "stateful",
                TypeSessionMode::Ephemeral => "ephemeral_pinned",
            };
            return self
                .invoke_on_existing_sandbox(
                    stype,
                    tool_spec,
                    pinned,
                    preloaded,
                    args_obj,
                    mode_label,
                    mcp_ctx,
                )
                .await;
        }

        match stype.session_mode {
            TypeSessionMode::Stateful => {
                let target_id = match args_obj.remove("sandbox_id") {
                    Some(Value::String(s)) if !s.trim().is_empty() => s,
                    _ => {
                        return Err(OrchError::bad_request(format!(
                            "stateful tool '{}__{}' requires non-empty string parameter 'sandbox_id'",
                            stype.name, tool_spec.name
                        )));
                    }
                };
                self.invoke_on_existing_sandbox(
                    stype,
                    tool_spec,
                    &target_id,
                    None,
                    args_obj,
                    "stateful",
                    mcp_ctx,
                )
                .await
            }
            TypeSessionMode::Ephemeral => {
                // Validate & materialize BEFORE allocating an ephemeral sandbox so bad arguments fail fast
                let action =
                    mcp_schema::validate_and_materialize(tool_spec, &Value::Object(args_obj))?;
                let require_linux_exec = matches!(
                    action,
                    MaterializedAction::Exec { .. }
                        | MaterializedAction::SessionExec { .. }
                        | MaterializedAction::ServiceControl(_)
                );
                // Run `create_sandbox(auto_start: true)` inside a detached task guarded by an
                // atomic cancel flag so ephemeral calls preserve the Warm Pool fast path AND
                // still destroy/purge the sandbox if the client disconnects mid-create/wake.
                let cancelled = Arc::new(AtomicBool::new(false));
                struct CancelFlagGuard(Arc<AtomicBool>, bool);
                impl Drop for CancelFlagGuard {
                    fn drop(&mut self) {
                        if self.1 {
                            self.0.store(true, Ordering::Release);
                        }
                    }
                }
                let mut cancel_guard = CancelFlagGuard(Arc::clone(&cancelled), true);
                let ctrl_create = Arc::clone(self);
                let cancel_bg = Arc::clone(&cancelled);
                let create_req = CreateSandboxRequest {
                    profile: stype.profile.clone(),
                    sandbox_type: Some(stype.name.clone()),
                    name: None,
                    mounts: Vec::new(),
                    env: BTreeMap::new(),
                    idle_ttl_secs: Some(60),
                    auto_start: true,
                    node_selector: BTreeMap::new(),
                    require_linux_exec,
                };
                let create_handle = crate::telemetry::spawn_traced(async move {
                    let sbx = ctrl_create.create_sandbox(create_req, None).await?;
                    // Construct the RAII cleanup guard INSIDE the spawned task immediately after
                    // creation succeeds so dropping `create_handle` at ANY `.await` point (even
                    // after `create_sandbox` resolves before the caller polls it) triggers cleanup.
                    let guard = EphemeralCleanupGuard::new(ctrl_create, sbx.id.clone());
                    if cancel_bg.load(Ordering::Acquire) {
                        drop(guard);
                        return Err(OrchError::conflict(
                            "ephemeral MCP tool request was cancelled during sandbox startup",
                        ));
                    }
                    Ok((sbx, guard))
                });
                let (ephemeral, mut guard) = create_handle
                    .await
                    .map_err(|e| OrchError::internal(format!("ephemeral create join error: {e}")))??;
                cancel_guard.1 = false;

                let exec_res = self
                    .execute_materialized_action(
                        &ephemeral.id,
                        None,
                        &tool_spec.name,
                        action,
                        mcp_ctx,
                    )
                    .await;
                let del_res = self.delete_sandbox(&ephemeral.id, false).await;
                if del_res.is_ok()
                    || del_res
                        .as_ref()
                        .is_err_and(|e| e.code == OrchErrorCode::NotFound)
                {
                    self.purge_terminated_sandbox(&ephemeral.id).await;
                    guard.disarm();
                }

                let outcome = exec_res?;
                self.audit(
                    "mcp.tool_call",
                    Some(&ephemeral.id),
                    ephemeral.assigned_node.as_deref(),
                    format!(
                        "type={}, tool={}, mode=ephemeral, ok={}",
                        stype.name, tool_spec.name, !outcome.is_error
                    ),
                );
                Ok(outcome)
            }
        }
    }

    async fn execute_materialized_action(
        self: &Arc<Self>,
        sandbox_id: &str,
        preloaded: Option<PreloadedTarget>,
        tool_name: &str,
        action: MaterializedAction,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        match action {
            MaterializedAction::Exec {
                req,
                output_format,
                keychain_argv_slots,
                keychain_env_map,
            } => {
                Box::pin(self.execute_exec_action(
                    sandbox_id,
                    preloaded,
                    tool_name,
                    req,
                    output_format,
                    keychain_argv_slots,
                    keychain_env_map,
                    mcp_ctx,
                ))
                .await
            }
            MaterializedAction::FsRead { req, multimodal } => {
                Box::pin(self.execute_fs_read_action(sandbox_id, preloaded, req, multimodal)).await
            }
            MaterializedAction::FsWrite(req) => {
                let (val, node_id) = Box::pin(self.run_fs_with_recovery_ext(
                    sandbox_id,
                    preloaded,
                    req.auto_wake,
                    "write",
                    req.path,
                    Some(req.content),
                    req.encoding,
                    req.append,
                    false,
                    0,
                    None,
                    false,
                    None,
                    None,
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, false))
            }
            MaterializedAction::FsList(req) => {
                let (val, node_id) = Box::pin(self.run_fs_with_recovery(
                    sandbox_id,
                    preloaded,
                    req.auto_wake,
                    "list",
                    req.path,
                    None,
                    false,
                    false,
                    0,
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::FsDelete(req) => {
                let (val, node_id) = Box::pin(self.run_fs_with_recovery(
                    sandbox_id,
                    preloaded,
                    req.auto_wake,
                    "delete",
                    req.path,
                    None,
                    false,
                    req.recursive,
                    0,
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, false))
            }
            MaterializedAction::FsPatch(req) => {
                let (val, node_id) = Box::pin(self.run_fs_with_recovery_ext(
                    sandbox_id,
                    preloaded,
                    req.auto_wake,
                    "patch",
                    req.path,
                    None,
                    rsandbox::storage::patch::FsContentEncoding::Utf8,
                    false,
                    false,
                    0,
                    Some(req.spec),
                    req.dry_run,
                    None,
                    None,
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::FsGlob(req) => {
                let base_path = req
                    .base_path
                    .clone()
                    .unwrap_or_else(|| "/workspace".to_string());
                let (val, node_id) = Box::pin(self.run_fs_with_recovery_ext(
                    sandbox_id,
                    preloaded,
                    req.auto_wake,
                    "glob",
                    base_path,
                    None,
                    rsandbox::storage::patch::FsContentEncoding::Utf8,
                    false,
                    false,
                    0,
                    None,
                    false,
                    Some(rsandbox::storage::patch::FsGlobOptions {
                        pattern: req.pattern,
                        base_path: req.base_path,
                        include_dirs: req.include_dirs,
                        max_results: req.max_results,
                    }),
                    None,
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::FsGrep(req) => {
                let base_path = req
                    .base_path
                    .clone()
                    .unwrap_or_else(|| "/workspace".to_string());
                let (val, node_id) = Box::pin(self.run_fs_with_recovery_ext(
                    sandbox_id,
                    preloaded,
                    req.auto_wake,
                    "grep",
                    base_path,
                    None,
                    rsandbox::storage::patch::FsContentEncoding::Utf8,
                    false,
                    false,
                    0,
                    None,
                    false,
                    None,
                    Some(rsandbox::storage::patch::FsGrepOptions {
                        pattern: req.pattern,
                        fixed_strings: req.fixed_strings,
                        case_insensitive: req.case_insensitive,
                        base_path: req.base_path,
                        glob: req.glob,
                        context_before: req.context_before,
                        context_after: req.context_after,
                        max_matches: req.max_matches,
                        max_file_bytes: req.max_file_bytes,
                    }),
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::SessionExec {
                kind,
                workdir,
                code,
                session_id,
                reset,
                timeout_ms,
                auto_attach_images,
            } => {
                Box::pin(self.execute_session_exec_action(
                    sandbox_id,
                    tool_name,
                    kind,
                    workdir,
                    code,
                    session_id,
                    reset,
                    timeout_ms,
                    auto_attach_images,
                    mcp_ctx,
                ))
                .await
            }
            MaterializedAction::ServiceControl(action) => {
                Box::pin(self.execute_service_control_action(sandbox_id, action)).await
            }
            MaterializedAction::SandboxFork(req) => {
                let child = Box::pin(self.fork_sandbox(sandbox_id, req, None)).await?;
                let val = serde_json::to_value(&child)?;
                Ok(json_tool_outcome_no_node(val, sandbox_id, true))
            }
            MaterializedAction::DbQuery(req) => {
                let auto_wake = req.auto_wake;
                let (val, node_id) = Box::pin(self.run_db_with_recovery(
                    sandbox_id,
                    preloaded,
                    auto_wake,
                    "query",
                    req.into_sqlite_payload(),
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::DbExec(req) => {
                let auto_wake = req.auto_wake;
                let (val, node_id) = Box::pin(self.run_db_with_recovery(
                    sandbox_id,
                    preloaded,
                    auto_wake,
                    "exec",
                    req.into_sqlite_payload(),
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::DbSchema(req) => {
                let auto_wake = req.auto_wake;
                let (val, node_id) = Box::pin(self.run_db_with_recovery(
                    sandbox_id,
                    preloaded,
                    auto_wake,
                    "schema",
                    req.into_sqlite_payload(),
                ))
                .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_exec_action(
        self: &Arc<Self>,
        sandbox_id: &str,
        mut preloaded: Option<PreloadedTarget>,
        tool_name: &str,
        mut req: crate::model::ExecRequest,
        output_format: ToolOutputFormat,
        keychain_argv_slots: Vec<mcp_schema::KeychainArgSlot>,
        keychain_env_map: BTreeMap<String, String>,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        // Declarative zero-LLM-exposure Keychain secret injection:
        // Fetch ALL required secrets in a single batched RPC right before exec and
        // redact raw/URL-encoded/JSON-escaped/base64 occurrences from outputs, JSON keys, and errors.
        req.keychain_keys = Some(Vec::new());
        let mut injected_secrets = ZeroizedSecrets::default();
        if !keychain_argv_slots.is_empty() || !keychain_env_map.is_empty() {
            let mut needed_keys = std::collections::BTreeSet::new();
            for slot in &keychain_argv_slots {
                needed_keys.insert(slot.key.clone());
            }
            for kc_key in keychain_env_map.values() {
                needed_keys.insert(kc_key.clone());
            }
            let needed_vec: Vec<String> = needed_keys.iter().cloned().collect();
            req.keychain_keys = Some(needed_vec.clone());
            let orig_prof = preloaded.as_ref().and_then(|(_, _, p)| p.clone());
            let (mut resolved, refreshed_target) = self
                .keychain_get_many_with_preloaded(
                    sandbox_id,
                    preloaded.take(),
                    needed_vec,
                    None,
                    true,
                )
                .await?;
            if let Some((fresh_sbx, fresh_node)) = refreshed_target {
                preloaded = Some((fresh_sbx, Some(fresh_node), orig_prof));
            }
            for kc_key in &needed_keys {
                let Some(secret_val) = resolved.get(kc_key) else {
                    for v in resolved.values_mut() {
                        zeroize::Zeroize::zeroize(v);
                    }
                    return Err(OrchError::not_found(format!(
                        "tool '{tool_name}' requires keychain key '{kc_key}' in sandbox '{sandbox_id}', which is not set"
                    )));
                };
                injected_secrets.0.push((kc_key.clone(), secret_val.clone()));
            }
            for slot in &keychain_argv_slots {
                if let Some(secret) = resolved.get(&slot.key)
                    && let Some(arg_cell) = req.command.get_mut(slot.argv_index)
                {
                    *arg_cell = match &slot.inline_prefix {
                        Some(p) => format!("{p}{secret}"),
                        None => secret.clone(),
                    };
                }
            }
            for (env_k, kc_key) in &keychain_env_map {
                if let Some(secret) = resolved.get(kc_key) {
                    req.env.insert(env_k.clone(), secret.clone());
                }
            }
            for v in resolved.values_mut() {
                zeroize::Zeroize::zeroize(v);
            }
            injected_secrets.0.sort_by_key(|b| std::cmp::Reverse(b.1.len()));
        }

        let redactor = SecretRedactor::compile(&injected_secrets.0);
        drop(injected_secrets);

        let (stdout, stderr, exit_code, timed_out, node_id) = if let Some(mut ctx) = mcp_ctx {
            if ctx.is_cancelled() {
                return Ok(ToolExecutionOutcome {
                    text: format!("tool '{tool_name}' cancelled before start"),
                    content_blocks: Vec::new(),
                    structured_content: None,
                    is_error: true,
                    sandbox_id: Some(sandbox_id.to_string()),
                    node_id: None,
                });
            }
            let mut rx = match self
                .exec_sandbox_stream_with_preloaded(sandbox_id, preloaded, req)
                .await
            {
                Ok(r) => r,
                Err(mut e) => {
                    redactor.redact_text(&mut e.message);
                    return Err(e);
                }
            };
            let mut stdout = String::new();
            let mut stderr = String::new();
            let mut exit_code = None;
            let mut timed_out = false;
            let mut node_id = String::new();
            let mut exec_id_opt: Option<String> = None;
            let mut progress_bytes: u64 = 0;
            let mut unemitted_bytes: usize = 0;
            let mut last_emit = Instant::now();
            let mut last_line = String::new();

            let mut cancel_watch_open = true;
            loop {
                let ev_opt = tokio::select! {
                    biased;
                    changed = ctx.cancel_rx.changed(), if cancel_watch_open => {
                        match changed {
                            Ok(()) if *ctx.cancel_rx.borrow() => {
                                if let Some(ref eid) = exec_id_opt
                                    && ctx.try_claim_kill_dispatch()
                                {
                                    let _ = self.kill_exec(sandbox_id, eid).await;
                                }
                                drop(rx);
                                return Ok(ToolExecutionOutcome {
                                    text: format!("tool '{tool_name}' cancelled by client"),
                                    content_blocks: Vec::new(),
                                    structured_content: None,
                                    is_error: true,
                                    sandbox_id: Some(sandbox_id.to_string()),
                                    node_id: if node_id.is_empty() { None } else { Some(node_id) },
                                });
                            }
                            Ok(()) => {}
                            Err(_) => cancel_watch_open = false,
                        }
                        continue;
                    }
                    ev = rx.recv() => ev,
                };
                let Some(ev) = ev_opt else {
                    break;
                };
                match ev {
                    ExecStreamEvent::Started {
                        exec_id,
                        node_id: nid,
                        ..
                    } => {
                        node_id = nid;
                        exec_id_opt = Some(exec_id.clone());
                        ctx.set_target(McpCancelTarget::Exec {
                            sandbox_id: sandbox_id.to_string(),
                            exec_id: exec_id.clone(),
                        });
                        if ctx.is_cancelled() {
                            if ctx.try_claim_kill_dispatch() {
                                let _ = self.kill_exec(sandbox_id, &exec_id).await;
                            }
                            drop(rx);
                            return Ok(ToolExecutionOutcome {
                                text: format!("tool '{tool_name}' cancelled by client"),
                                content_blocks: Vec::new(),
                                structured_content: None,
                                is_error: true,
                                sandbox_id: Some(sandbox_id.to_string()),
                                node_id: Some(node_id),
                            });
                        }
                        if let Some(ref tok) = ctx.progress_token {
                            self.emit_mcp_progress(McpProgressEvent {
                                session_id: ctx.session_id.clone(),
                                sandbox_id: Some(sandbox_id.to_string()),
                                progress_token: tok.clone(),
                                progress: 0,
                                total: None,
                                message: Some(format!("started {tool_name}")),
                            });
                            last_emit = Instant::now();
                        }
                    }
                    ExecStreamEvent::Stdout { data } => {
                        append_capped(&mut stdout, &data, MAX_MCP_STREAM_CAPTURE_BYTES);
                        record_stream_progress(
                            self,
                            ctx.session_id.as_deref(),
                            sandbox_id,
                            ctx.progress_token.as_ref(),
                            &data,
                            &redactor,
                            &mut progress_bytes,
                            &mut unemitted_bytes,
                            &mut last_emit,
                            &mut last_line,
                        );
                    }
                    ExecStreamEvent::Stderr { data } => {
                        append_capped(&mut stderr, &data, MAX_MCP_STREAM_CAPTURE_BYTES);
                        record_stream_progress(
                            self,
                            ctx.session_id.as_deref(),
                            sandbox_id,
                            ctx.progress_token.as_ref(),
                            &data,
                            &redactor,
                            &mut progress_bytes,
                            &mut unemitted_bytes,
                            &mut last_emit,
                            &mut last_line,
                        );
                    }
                    ExecStreamEvent::Exit {
                        exit_code: ec,
                        timed_out: to,
                        ..
                    } => {
                        exit_code = ec;
                        timed_out = to;
                        if let Some(ref tok) = ctx.progress_token
                            && unemitted_bytes > 0
                        {
                            let message = if !redactor.is_empty() || last_line.is_empty() {
                                None
                            } else {
                                Some(last_line.clone())
                            };
                            self.emit_mcp_progress(McpProgressEvent {
                                session_id: ctx.session_id.clone(),
                                sandbox_id: Some(sandbox_id.to_string()),
                                progress_token: tok.clone(),
                                progress: progress_bytes,
                                total: None,
                                message,
                            });
                        }
                        break;
                    }
                    ExecStreamEvent::Error { code, mut message } => {
                        redactor.redact_text(&mut message);
                        return Err(OrchError::new(
                            OrchErrorCode::from_code_str(&code),
                            message,
                        ));
                    }
                }
            }
            (stdout, stderr, exit_code, timed_out, node_id)
        } else {
            let exec_res = self
                .exec_sandbox_with_preloaded(sandbox_id, preloaded, req)
                .await;
            let resp = match exec_res {
                Ok(r) => r,
                Err(mut e) => {
                    redactor.redact_text(&mut e.message);
                    return Err(e);
                }
            };
            (
                resp.stdout,
                resp.stderr,
                resp.exit_code,
                resp.timed_out,
                resp.node_id,
            )
        };

        let mut is_error = timed_out || exit_code != Some(0);
        let mut structured_content = None;
        let mut text = if !is_error && output_format == ToolOutputFormat::Json {
            match serde_json::from_str::<Value>(stdout.trim()) {
                Ok(val) => {
                    structured_content = Some(val);
                    stdout
                }
                Err(e) => {
                    is_error = true;
                    format!(
                        "tool '{tool_name}' declared JSON output, but stdout was not valid JSON ({e}):\n{stdout}"
                    )
                }
            }
        } else if timed_out {
            let mut msg = format!("tool '{tool_name}' timed out");
            if !stdout.is_empty() {
                msg.push_str("\nstdout:\n");
                msg.push_str(&stdout);
            }
            if !stderr.is_empty() {
                msg.push_str("\nstderr:\n");
                msg.push_str(&stderr);
            }
            msg
        } else if is_error {
            let mut msg = format!("tool '{tool_name}' failed (exit_code={exit_code:?})");
            if !stderr.is_empty() {
                msg.push_str("\nstderr:\n");
                msg.push_str(&stderr);
            }
            if !stdout.is_empty() {
                msg.push_str("\nstdout:\n");
                msg.push_str(&stdout);
            }
            msg
        } else if !stdout.is_empty() {
            stdout
        } else if !stderr.is_empty() {
            stderr
        } else {
            "(ok)".to_string()
        };

        let mut text_already_redacted = false;
        if let Some(ref mut sc) = structured_content {
            redactor.redact_json(sc);
            if !redactor.is_empty()
                && let Ok(reserialized) = serde_json::to_string(sc)
            {
                text = reserialized;
                text_already_redacted = true;
            }
        }
        if !text_already_redacted {
            redactor.redact_text(&mut text);
        }

        Ok(ToolExecutionOutcome {
            text,
            content_blocks: Vec::new(),
            structured_content,
            is_error,
            sandbox_id: Some(sandbox_id.to_string()),
            node_id: if node_id.is_empty() {
                None
            } else {
                Some(node_id)
            },
        })
    }

    async fn execute_fs_read_action(
        self: &Arc<Self>,
        sandbox_id: &str,
        preloaded: Option<PreloadedTarget>,
        req: crate::model::FsReadRequest,
        multimodal: bool,
    ) -> Result<ToolExecutionOutcome> {
        let req_path = req.path.clone();
        let (val, node_id) = self
            .run_fs_with_recovery(
                sandbox_id,
                preloaded,
                req.auto_wake,
                "read",
                req.path,
                None,
                false,
                false,
                req.max_bytes,
            )
            .await?;
        let encoding = val
            .get("encoding")
            .and_then(|v| v.as_str())
            .unwrap_or("utf-8");
        let mime_type = val
            .get("mime_type")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let size_bytes = val.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
        let content_str = val.get("content").and_then(|v| v.as_str());

        if multimodal
            && encoding == "base64"
            && let Some(b64) = content_str
        {
            let mime = mime_type
                .clone()
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let is_supported_image = matches!(
                mime.as_str(),
                "image/png" | "image/jpeg" | "image/webp" | "image/gif"
            );
            if is_supported_image && b64.len() <= MAX_MULTIMODAL_IMAGE_B64_BYTES {
                let summary = format!("Read image {req_path} ({mime}, {size_bytes} bytes)");
                return Ok(ToolExecutionOutcome {
                    text: summary.clone(),
                    content_blocks: vec![
                        ToolContentBlock::Text { text: summary },
                        ToolContentBlock::Image {
                            data: b64.to_string(),
                            mime_type: mime,
                        },
                    ],
                    structured_content: Some(json!({
                        "path": req_path,
                        "mime_type": mime_type,
                        "size_bytes": size_bytes,
                        "encoding": "base64",
                    })),
                    is_error: false,
                    sandbox_id: Some(sandbox_id.to_string()),
                    node_id: Some(node_id),
                });
            }
            let rel = req_path
                .strip_prefix("/workspace/")
                .unwrap_or(req_path.trim_start_matches('/'));
            let encoded_rel = crate::endpoint_pool::percent_encode(rel, true, false);
            let uri = format!("rsandbox://{sandbox_id}/workspace/{encoded_rel}");
            let summary = format!("Read binary file {req_path} ({mime}, {size_bytes} bytes)");
            return Ok(ToolExecutionOutcome {
                text: summary.clone(),
                content_blocks: vec![
                    ToolContentBlock::Text { text: summary },
                    ToolContentBlock::Resource {
                        uri,
                        mime_type: Some(mime),
                        text: None,
                        blob: Some(b64.to_string()),
                    },
                ],
                structured_content: Some(json!({
                    "path": req_path,
                    "mime_type": mime_type,
                    "size_bytes": size_bytes,
                    "encoding": "base64",
                })),
                is_error: false,
                sandbox_id: Some(sandbox_id.to_string()),
                node_id: Some(node_id),
            });
        }

        let text = content_str.map(str::to_string).unwrap_or_else(|| {
            serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
        });
        Ok(ToolExecutionOutcome {
            text,
            content_blocks: Vec::new(),
            structured_content: Some(val),
            is_error: false,
            sandbox_id: Some(sandbox_id.to_string()),
            node_id: Some(node_id),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_session_exec_action(
        self: &Arc<Self>,
        sandbox_id: &str,
        tool_name: &str,
        kind: crate::model::SessionKind,
        workdir: String,
        code: String,
        session_id: Option<String>,
        reset: bool,
        timeout_ms: Option<u64>,
        auto_attach_images: bool,
        mcp_ctx: Option<McpCallContext>,
    ) -> Result<ToolExecutionOutcome> {
        // MCP sessions strictly disable guest Keychain exposure (`keychain_keys: Some(vec![])`).
        let mk_create_req = |workdir: String| CreateSessionRequest {
            kind,
            workdir,
            env: BTreeMap::new(),
            keychain_keys: Some(Vec::new()),
            idle_timeout_secs: None,
            auto_wake: true,
        };
        let target_sid = if let Some(explicit_sid) = session_id {
            if reset {
                let _ = self.session_close(sandbox_id, &explicit_sid).await;
                self.session_create(sandbox_id, mk_create_req(workdir))
                    .await?
                    .session_id
            } else {
                explicit_sid
            }
        } else {
            let existing = self.session_list(sandbox_id).await.unwrap_or_default();
            let matched = existing.into_iter().find(|s| {
                s.kind == kind && matches!(s.status, SessionStatus::Running | SessionStatus::Busy)
            });
            if let Some(info) = matched {
                if reset {
                    let _ = self.session_close(sandbox_id, &info.session_id).await;
                    self.session_create(sandbox_id, mk_create_req(workdir))
                        .await?
                        .session_id
                } else {
                    info.session_id
                }
            } else {
                self.session_create(sandbox_id, mk_create_req(workdir))
                    .await?
                    .session_id
            }
        };

        let exec_req = SessionExecRequest {
            code,
            timeout_ms,
            max_output_bytes: None,
            auto_attach_images,
            auto_wake: true,
        };

        let (exit_code, timed_out, stdout, stderr, cwd, duration_ms, attached_images) =
            if let Some(mut ctx) = mcp_ctx {
                if ctx.is_cancelled() {
                    return Ok(ToolExecutionOutcome {
                        text: format!("tool '{tool_name}' cancelled before start"),
                        content_blocks: Vec::new(),
                        structured_content: None,
                        is_error: true,
                        sandbox_id: Some(sandbox_id.to_string()),
                        node_id: None,
                    });
                }
                ctx.set_target(McpCancelTarget::Session {
                    sandbox_id: sandbox_id.to_string(),
                    session_id: target_sid.clone(),
                });
                let mut rx = self
                    .session_exec_stream(sandbox_id, &target_sid, exec_req)
                    .await?;
                let empty_redactor = SecretRedactor::compile(&[]);
                let mut stdout = String::new();
                let mut stderr = String::new();
                let mut exit_code = 0i32;
                let mut timed_out = false;
                let mut cwd = "/workspace".to_string();
                let mut duration_ms = 0u64;
                let mut attached_images: Vec<AttachedImage> = Vec::new();
                let mut progress_bytes: u64 = 0;
                let mut unemitted_bytes: usize = 0;
                let mut last_emit = Instant::now();
                let mut last_line = String::new();
                let mut cancel_watch_open = true;

                loop {
                    let ev_opt = tokio::select! {
                        biased;
                        changed = ctx.cancel_rx.changed(), if cancel_watch_open => {
                            match changed {
                                Ok(()) if *ctx.cancel_rx.borrow() => {
                                    if ctx.try_claim_kill_dispatch() {
                                        let _ = self.session_interrupt(sandbox_id, &target_sid).await;
                                    }
                                    drop(rx);
                                    return Ok(ToolExecutionOutcome {
                                        text: format!("tool '{tool_name}' cancelled by client (session interrupted)"),
                                        content_blocks: Vec::new(),
                                        structured_content: Some(json!({
                                            "session_id": target_sid,
                                            "cancelled": true,
                                        })),
                                        is_error: true,
                                        sandbox_id: Some(sandbox_id.to_string()),
                                        node_id: None,
                                    });
                                }
                                Ok(()) => {}
                                Err(_) => cancel_watch_open = false,
                            }
                            continue;
                        }
                        ev = rx.recv() => ev,
                    };
                    let Some(ev) = ev_opt else {
                        break;
                    };
                    match ev {
                        SessionStreamEvent::Started { .. } => {
                            if let Some(ref tok) = ctx.progress_token {
                                self.emit_mcp_progress(McpProgressEvent {
                                    session_id: ctx.session_id.clone(),
                                    sandbox_id: Some(sandbox_id.to_string()),
                                    progress_token: tok.clone(),
                                    progress: 0,
                                    total: None,
                                    message: Some(format!("running {tool_name}")),
                                });
                                last_emit = Instant::now();
                            }
                        }
                        SessionStreamEvent::Stdout { data } => {
                            append_capped(&mut stdout, &data, MAX_MCP_STREAM_CAPTURE_BYTES);
                            record_stream_progress(
                                self,
                                ctx.session_id.as_deref(),
                                sandbox_id,
                                ctx.progress_token.as_ref(),
                                &data,
                                &empty_redactor,
                                &mut progress_bytes,
                                &mut unemitted_bytes,
                                &mut last_emit,
                                &mut last_line,
                            );
                        }
                        SessionStreamEvent::Stderr { data } => {
                            append_capped(&mut stderr, &data, MAX_MCP_STREAM_CAPTURE_BYTES);
                            record_stream_progress(
                                self,
                                ctx.session_id.as_deref(),
                                sandbox_id,
                                ctx.progress_token.as_ref(),
                                &data,
                                &empty_redactor,
                                &mut progress_bytes,
                                &mut unemitted_bytes,
                                &mut last_emit,
                                &mut last_line,
                            );
                        }
                        SessionStreamEvent::Exit {
                            exit_code: ec,
                            timed_out: to,
                            cwd: c,
                            duration_ms: dm,
                            attached_images: imgs,
                            ..
                        } => {
                            exit_code = ec;
                            timed_out = to;
                            cwd = c;
                            duration_ms = dm;
                            attached_images = imgs;
                            if let Some(ref tok) = ctx.progress_token
                                && unemitted_bytes > 0
                            {
                                self.emit_mcp_progress(McpProgressEvent {
                                    session_id: ctx.session_id.clone(),
                                    sandbox_id: Some(sandbox_id.to_string()),
                                    progress_token: tok.clone(),
                                    progress: progress_bytes,
                                    total: None,
                                    message: if last_line.is_empty() {
                                        None
                                    } else {
                                        Some(last_line.clone())
                                    },
                                });
                            }
                            break;
                        }
                        SessionStreamEvent::Error { code, message } => {
                            return Err(OrchError::new(
                                OrchErrorCode::from_code_str(&code),
                                message,
                            ));
                        }
                    }
                }
                (
                    exit_code,
                    timed_out,
                    stdout,
                    stderr,
                    cwd,
                    duration_ms,
                    attached_images,
                )
            } else {
                let resp = self.session_exec(sandbox_id, &target_sid, exec_req).await?;
                (
                    resp.exit_code,
                    resp.timed_out,
                    resp.stdout,
                    resp.stderr,
                    resp.cwd,
                    resp.duration_ms,
                    resp.attached_images,
                )
            };

        let is_error = timed_out || exit_code != 0;
        let text = if timed_out {
            let mut msg = format!("session '{target_sid}' execution timed out");
            if !stdout.is_empty() {
                msg.push_str("\nstdout:\n");
                msg.push_str(&stdout);
            }
            if !stderr.is_empty() {
                msg.push_str("\nstderr:\n");
                msg.push_str(&stderr);
            }
            msg
        } else if is_error {
            let mut msg = format!("session '{target_sid}' failed (exit_code={exit_code})");
            if !stderr.is_empty() {
                msg.push_str("\nstderr:\n");
                msg.push_str(&stderr);
            }
            if !stdout.is_empty() {
                msg.push_str("\nstdout:\n");
                msg.push_str(&stdout);
            }
            msg
        } else if !stdout.is_empty() {
            stdout.clone()
        } else if !stderr.is_empty() {
            stderr.clone()
        } else {
            "(ok)".to_string()
        };

        let mut content_blocks = Vec::new();
        let mut image_meta = Vec::new();
        if !attached_images.is_empty() {
            content_blocks.push(ToolContentBlock::Text { text: text.clone() });
            for img in attached_images {
                image_meta.push(json!({
                    "path": img.path,
                    "mime_type": img.mime_type,
                    "size_bytes": img.size_bytes,
                }));
                content_blocks.push(ToolContentBlock::Image {
                    data: img.data_base64,
                    mime_type: img.mime_type,
                });
            }
        }

        Ok(ToolExecutionOutcome {
            text,
            content_blocks,
            structured_content: Some(json!({
                "session_id": target_sid,
                "exit_code": exit_code,
                "timed_out": timed_out,
                "cwd": cwd,
                "duration_ms": duration_ms,
                "stdout": stdout,
                "stderr": stderr,
                "attached_images": image_meta,
            })),
            is_error,
            sandbox_id: Some(sandbox_id.to_string()),
            node_id: None,
        })
    }

    async fn execute_service_control_action(
        self: &Arc<Self>,
        sandbox_id: &str,
        action: ServiceControlAction,
    ) -> Result<ToolExecutionOutcome> {
        match action {
            ServiceControlAction::Start(mut req) => {
                // MCP services strictly disable guest Keychain exposure!
                req.keychain_keys = Some(Vec::new());
                let info = self.service_start(sandbox_id, req).await?;
                let val = serde_json::to_value(&info)?;
                Ok(json_tool_outcome_no_node(val, sandbox_id, true))
            }
            ServiceControlAction::List => {
                let list = self.service_list(sandbox_id).await?;
                let val = json!({ "services": list });
                Ok(json_tool_outcome_no_node(val, sandbox_id, true))
            }
            ServiceControlAction::Logs { name, query } => {
                let logs = self.service_logs(sandbox_id, &name, query).await?;
                let val = serde_json::to_value(&logs)?;
                Ok(json_tool_outcome_no_node(val, sandbox_id, true))
            }
            ServiceControlAction::Stop { name } => {
                let stopped = self.service_stop(sandbox_id, &name).await?;
                let val = json!({ "name": name, "stopped": stopped });
                Ok(json_tool_outcome_no_node(val, sandbox_id, false))
            }
        }
    }
}

fn append_capped(dst: &mut String, chunk: &str, cap: usize) {
    if dst.len() >= cap {
        return;
    }
    let rem = cap - dst.len();
    if chunk.len() <= rem {
        dst.push_str(chunk);
    } else {
        let mut end = rem;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
    }
}

#[allow(clippy::too_many_arguments)]
fn record_stream_progress(
    ctrl: &ControllerEngine,
    session_id: Option<&str>,
    sandbox_id: &str,
    progress_token: Option<&Value>,
    chunk: &str,
    redactor: &SecretRedactor,
    progress_bytes: &mut u64,
    unemitted_bytes: &mut usize,
    last_emit: &mut Instant,
    last_line: &mut String,
) {
    let Some(tok) = progress_token else {
        return;
    };
    *progress_bytes = progress_bytes.saturating_add(chunk.len() as u64);
    *unemitted_bytes = unemitted_bytes.saturating_add(chunk.len());
    // When Keychain secrets are active in this tool call, suppress raw output snippets in
    // streaming progress notifications so a secret split across chunk boundaries can never leak.
    if redactor.is_empty() {
        if let Some(line) = chunk.lines().rev().find(|l| !l.trim().is_empty()) {
            let mut full = line.trim().to_string();
            redactor.redact_text(&mut full);
            *last_line = full.chars().take(240).collect();
        }
    } else {
        last_line.clear();
    }
    // Enforce hard time throttle (`&&` instead of `||`) so fast output cannot flood the
    // broadcast channel and cause `RecvError::Lagged` drops across subscribers.
    if *unemitted_bytes > 0
        && last_emit.elapsed() >= MCP_PROGRESS_THROTTLE
        && (*unemitted_bytes >= MCP_PROGRESS_BYTE_STEP
            || last_emit.elapsed() >= MCP_PROGRESS_THROTTLE)
    {
        let msg = if last_line.is_empty() {
            None
        } else {
            Some(last_line.clone())
        };
        ctrl.emit_mcp_progress(McpProgressEvent {
            session_id: session_id.map(str::to_string),
            sandbox_id: Some(sandbox_id.to_string()),
            progress_token: tok.clone(),
            progress: *progress_bytes,
            total: None,
            message: msg,
        });
        *unemitted_bytes = 0;
        *last_emit = Instant::now();
    }
}

fn json_tool_outcome(
    val: Value,
    sandbox_id: &str,
    node_id: String,
    pretty: bool,
) -> ToolExecutionOutcome {
    let text = if pretty {
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
    } else {
        serde_json::to_string(&val).unwrap_or_else(|_| val.to_string())
    };
    ToolExecutionOutcome {
        text,
        content_blocks: Vec::new(),
        structured_content: Some(val),
        is_error: false,
        sandbox_id: Some(sandbox_id.to_string()),
        node_id: Some(node_id),
    }
}

fn json_tool_outcome_no_node(val: Value, sandbox_id: &str, pretty: bool) -> ToolExecutionOutcome {
    let text = if pretty {
        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
    } else {
        serde_json::to_string(&val).unwrap_or_else(|_| val.to_string())
    };
    ToolExecutionOutcome {
        text,
        content_blocks: Vec::new(),
        structured_content: Some(val),
        is_error: false,
        sandbox_id: Some(sandbox_id.to_string()),
        node_id: None,
    }
}
