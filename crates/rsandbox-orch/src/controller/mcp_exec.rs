use super::redactor::{SecretRedactor, ZeroizedSecrets};
use super::{ControllerEngine, PreloadedTarget};
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::mcp_schema::{self, MaterializedAction};
use crate::model::{
    CreateSandboxRequest, NodeRecord, SandboxInstance, SandboxProfile, SandboxState,
    SandboxToolSpec, SandboxType, ToolExecutionOutcome, ToolOutputFormat, TypeSessionMode,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
    ) -> Result<ToolExecutionOutcome> {
        self.metric_mcp_tool_calls.fetch_add(1, Ordering::Relaxed);
        let res = self
            .invoke_resolved_type_tool_inner(pinned_sandbox_id, None, stype, tool_spec, raw_args)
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

    async fn invoke_on_existing_sandbox(
        self: &Arc<Self>,
        stype: &SandboxType,
        tool_spec: &SandboxToolSpec,
        target_id: &str,
        preloaded: Option<PreloadedTarget>,
        args_obj: serde_json::Map<String, Value>,
        mode_label: &str,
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
            .execute_materialized_action(&sbx.id, preloaded_for_exec, &tool_spec.name, action)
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
                )
                .await
            }
            TypeSessionMode::Ephemeral => {
                // Validate & materialize BEFORE allocating an ephemeral sandbox so bad arguments fail fast
                let action =
                    mcp_schema::validate_and_materialize(tool_spec, &Value::Object(args_obj))?;
                let require_linux_exec = matches!(action, MaterializedAction::Exec { .. });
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
                    .execute_materialized_action(&ephemeral.id, None, &tool_spec.name, action)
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
        mut preloaded: Option<PreloadedTarget>,
        tool_name: &str,
        action: MaterializedAction,
    ) -> Result<ToolExecutionOutcome> {
        match action {
            MaterializedAction::Exec {
                mut req,
                output_format,
                keychain_argv_slots,
                keychain_env_map,
            } => {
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
                    // Refresh `preloaded` with the post-recovery `(sbx, node)` so a Keychain
                    // failover/auto-wake never causes the immediately following `exec` to hit a
                    // stale node/epoch and fail with `OutcomeUnknown`.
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
                    // Sort longest-first so redaction replaces full secrets before substrings
                    injected_secrets.0.sort_by_key(|b| std::cmp::Reverse(b.1.len()));
                }

                let redactor = SecretRedactor::compile(&injected_secrets.0);
                drop(injected_secrets);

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
                let mut is_error = resp.timed_out || resp.exit_code != Some(0);
                let mut structured_content = None;
                let mut text = if !is_error && output_format == ToolOutputFormat::Json {
                    match serde_json::from_str::<Value>(resp.stdout.trim()) {
                        Ok(val) => {
                            structured_content = Some(val);
                            resp.stdout
                        }
                        Err(e) => {
                            is_error = true;
                            format!(
                                "tool '{tool_name}' declared JSON output, but stdout was not valid JSON ({e}):\n{}",
                                resp.stdout
                            )
                        }
                    }
                } else if resp.timed_out {
                    let mut msg = format!("tool '{tool_name}' timed out");
                    if !resp.stdout.is_empty() {
                        msg.push_str("\nstdout:\n");
                        msg.push_str(&resp.stdout);
                    }
                    if !resp.stderr.is_empty() {
                        msg.push_str("\nstderr:\n");
                        msg.push_str(&resp.stderr);
                    }
                    msg
                } else if is_error {
                    let mut msg = format!(
                        "tool '{tool_name}' failed (exit_code={:?})",
                        resp.exit_code
                    );
                    if !resp.stderr.is_empty() {
                        msg.push_str("\nstderr:\n");
                        msg.push_str(&resp.stderr);
                    }
                    if !resp.stdout.is_empty() {
                        msg.push_str("\nstdout:\n");
                        msg.push_str(&resp.stdout);
                    }
                    msg
                } else if !resp.stdout.is_empty() {
                    resp.stdout
                } else if !resp.stderr.is_empty() {
                    resp.stderr
                } else {
                    "(ok)".to_string()
                };

                let mut text_already_redacted = false;
                if let Some(ref mut sc) = structured_content {
                    redactor.redact_json(sc);
                    // Re-serialize redacted JSON when secrets were injected so Unicode escapes
                    // (e.g. `\u0041`) cannot bypass text-level redaction in `text`.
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
                    structured_content,
                    is_error,
                    sandbox_id: Some(sandbox_id.to_string()),
                    node_id: Some(resp.node_id),
                })
            }
            MaterializedAction::FsRead(req) => {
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
                let text = val
                    .get("content")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string())
                    });
                Ok(ToolExecutionOutcome {
                    text,
                    structured_content: Some(val),
                    is_error: false,
                    sandbox_id: Some(sandbox_id.to_string()),
                    node_id: Some(node_id),
                })
            }
            MaterializedAction::FsWrite(req) => {
                let (val, node_id) = self
                    .run_fs_with_recovery(
                        sandbox_id,
                        preloaded,
                        req.auto_wake,
                        "write",
                        req.path,
                        Some(req.content),
                        req.append,
                        false,
                        0,
                    )
                    .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, false))
            }
            MaterializedAction::FsList(req) => {
                let (val, node_id) = self
                    .run_fs_with_recovery(
                        sandbox_id,
                        preloaded,
                        req.auto_wake,
                        "list",
                        req.path,
                        None,
                        false,
                        false,
                        0,
                    )
                    .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::FsDelete(req) => {
                let (val, node_id) = self
                    .run_fs_with_recovery(
                        sandbox_id,
                        preloaded,
                        req.auto_wake,
                        "delete",
                        req.path,
                        None,
                        false,
                        req.recursive,
                        0,
                    )
                    .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, false))
            }
            MaterializedAction::DbQuery(req) => {
                let auto_wake = req.auto_wake;
                let (val, node_id) = self
                    .run_db_with_recovery(
                        sandbox_id,
                        preloaded,
                        auto_wake,
                        "query",
                        req.into_sqlite_payload(),
                    )
                    .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::DbExec(req) => {
                let auto_wake = req.auto_wake;
                let (val, node_id) = self
                    .run_db_with_recovery(
                        sandbox_id,
                        preloaded,
                        auto_wake,
                        "exec",
                        req.into_sqlite_payload(),
                    )
                    .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
            MaterializedAction::DbSchema(req) => {
                let auto_wake = req.auto_wake;
                let (val, node_id) = self
                    .run_db_with_recovery(
                        sandbox_id,
                        preloaded,
                        auto_wake,
                        "schema",
                        req.into_sqlite_payload(),
                    )
                    .await?;
                Ok(json_tool_outcome(val, sandbox_id, node_id, true))
            }
        }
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
        structured_content: Some(val),
        is_error: false,
        sandbox_id: Some(sandbox_id.to_string()),
        node_id: Some(node_id),
    }
}
