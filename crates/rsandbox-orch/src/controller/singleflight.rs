use super::{ControllerEngine, WakeOutcome, validate_mount_security};
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::model::{
    MigrateSandboxRequest, NodeRecord, SandboxInstance, SandboxState, ShutdownMode,
    ShutdownSandboxRequest, StartSandboxRequest, WorkerWakeRequest,
};
use crate::pg_store::{PgWakeDecision, PgWakeLeaderPlan};
use crate::scheduler::{PlacementRequest, Scheduler};
use rsandbox::storage::object_store::sync::SyncEngine;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::watch;

impl ControllerEngine {
    pub(super) async fn wait_for_sleep_transition(
        &self,
        id_or_name: &str,
    ) -> Result<SandboxInstance> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let sbx = self.get_sandbox(id_or_name).await?;
            if !matches!(sbx.state, SandboxState::Hibernating | SandboxState::Stopping) {
                return Ok(sbx);
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is still {:?} after 15s",
                    sbx.id, sbx.state
                )));
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    /// Starts or wakes a sandbox onto an eligible Worker with **Singleflight coalescing**:
    /// concurrent callers targeting the same Hibernated/Provisioning sandbox await a single wake.
    pub async fn start_sandbox(
        self: &Arc<Self>,
        id_or_name: &str,
        req: StartSandboxRequest,
    ) -> Result<SandboxInstance> {
        Ok(self
            .start_sandbox_with_target(id_or_name, req, None, false)
            .await?
            .0)
    }

    async fn validate_running_constraints(
        &self,
        sbx: &SandboxInstance,
        node_opt: Option<&NodeRecord>,
        req: &StartSandboxRequest,
        exclude_node: Option<&str>,
    ) -> Result<()> {
        if req.mounts.is_some() {
            return Err(OrchError::conflict(
                "cannot modify mounts while sandbox is Running; stop or hibernate it first",
            ));
        }
        if let Some(target) = req.target_node.as_deref()
            && sbx.assigned_node.as_deref() != Some(target)
        {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is already Running on {:?}, not requested target_node '{target}'",
                sbx.id, sbx.assigned_node
            )));
        }
        if let Some(ex) = exclude_node
            && sbx.assigned_node.as_deref() == Some(ex)
        {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is already Running on excluded node '{ex}'",
                sbx.id
            )));
        }
        if req.require_linux_exec {
            let owned_node;
            let node_ref = match node_opt {
                Some(n) => Some(n),
                None => {
                    if let Some(nid) = sbx.assigned_node.as_deref() {
                        owned_node = self.backend_get_node(nid).await?;
                        owned_node.as_ref()
                    } else {
                        None
                    }
                }
            };
            if let Some(n) = node_ref
                && !n.capabilities.linux_namespaces
            {
                return Err(OrchError::no_capacity(format!(
                    "sandbox '{}' is Running on non-Linux node '{}' which cannot execute Linux commands",
                    sbx.id, n.node_id
                )));
            }
        }
        Ok(())
    }

    async fn await_singleflight_rx(
        &self,
        sbx_id: &str,
        mut rx: watch::Receiver<Option<WakeOutcome>>,
        req: &StartSandboxRequest,
        exclude_node: Option<&str>,
    ) -> Result<(SandboxInstance, Option<NodeRecord>)> {
        self.metric_singleflight_coalesced
            .fetch_add(1, Ordering::Relaxed);
        let node_opt = loop {
            let outcome_opt = rx.borrow().clone();
            if let Some(outcome) = outcome_opt {
                match outcome {
                    Ok(node_opt) => break node_opt,
                    Err((code, msg)) => return Err(OrchError::new(code, msg)),
                }
            }
            if rx.changed().await.is_err() {
                break None;
            }
        };
        let sbx = self.get_sandbox(sbx_id).await?;
        if sbx.state != SandboxState::Running {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' finished wake in non-running state {:?}",
                sbx.id, sbx.state
            )));
        }
        self.validate_running_constraints(&sbx, node_opt.as_ref(), req, exclude_node)
            .await?;
        Ok((sbx, node_opt))
    }

    pub(super) async fn start_sandbox_with_target(
        self: &Arc<Self>,
        id_or_name: &str,
        req: StartSandboxRequest,
        exclude_node: Option<&str>,
        allow_migrating: bool,
    ) -> Result<(SandboxInstance, Option<NodeRecord>)> {
        let started = std::time::Instant::now();
        let initial = self.wait_for_sleep_transition(id_or_name).await?;
        let sbx_id_initial = initial.id.clone();
        tracing::Span::current().record("sandbox_id", sbx_id_initial.as_str());
        if initial.state == SandboxState::Running {
            self.validate_running_constraints(&initial, None, &req, exclude_node)
                .await?;
            return Ok((initial, None));
        }
        if initial.state == SandboxState::Migrating && !allow_migrating {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is Migrating and cannot be started",
                initial.id
            )));
        }
        // Validate custom mounts BEFORE entering singleflight so malformed requests never
        // claim the singleflight slot or block valid concurrent waiters.
        if let Some(ref custom_mounts) = req.mounts {
            let prof_cur = self.get_profile(&initial.profile).await?;
            validate_mount_security(custom_mounts, prof_cur.encrypted)?;
        }
        let sbx_id = initial.id;

        // Singleflight gate: atomically join an active wake OR claim leadership on this replica.
        // When `allow_migrating` is true, if an external non-migrating caller briefly raced into
        // leadership and exited with `Conflict("... is Migrating ...")`, retry once cleanly.
        enum WakeSlot {
            Follower(watch::Receiver<Option<WakeOutcome>>),
            Leader(watch::Sender<Option<WakeOutcome>>),
        }
        let leader_tx = loop {
            let slot = {
                let mut wakes = self
                    .in_flight_wakes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(existing_rx) = wakes.get(&sbx_id).cloned() {
                    WakeSlot::Follower(existing_rx)
                } else {
                    let (tx, rx) = watch::channel::<Option<WakeOutcome>>(None);
                    wakes.insert(sbx_id.clone(), rx);
                    WakeSlot::Leader(tx)
                }
            };
            match slot {
                WakeSlot::Follower(existing_rx) => {
                    if req.mounts.is_some() {
                        return Err(OrchError::conflict(
                            "cannot modify mounts while sandbox is Provisioning",
                        ));
                    }
                    match self
                        .await_singleflight_rx(&sbx_id, existing_rx, &req, exclude_node)
                        .await
                    {
                        Ok(res) => {
                            crate::telemetry::record_wake(
                                "singleflight_wait",
                                started.elapsed().as_secs_f64(),
                            );
                            return Ok(res);
                        }
                        Err(e)
                            if allow_migrating
                                && e.code == OrchErrorCode::Conflict
                                && e.message.contains("Migrating") =>
                        {
                            continue;
                        }
                        Err(e) => {
                            crate::telemetry::record_wake(
                                "error",
                                started.elapsed().as_secs_f64(),
                            );
                            return Err(e);
                        }
                    }
                }
                WakeSlot::Leader(tx) => break tx,
            }
        };

        struct InFlightWakeGuard {
            ctrl: Arc<ControllerEngine>,
            sbx_id: String,
            tx: Option<watch::Sender<Option<WakeOutcome>>>,
        }
        impl InFlightWakeGuard {
            fn finish(mut self, outcome: WakeOutcome) {
                // Remove from `in_flight_wakes` BEFORE notifying followers so any follower that
                // immediately retries on error never joins the stale completed `watch::Receiver`.
                self.ctrl
                    .in_flight_wakes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.sbx_id);
                if let Some(tx) = self.tx.take() {
                    let _ = tx.send(Some(outcome));
                }
            }
        }
        impl Drop for InFlightWakeGuard {
            fn drop(&mut self) {
                if let Some(tx) = self.tx.take() {
                    self.ctrl
                        .in_flight_wakes
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&self.sbx_id);
                    let _ = tx.send(Some(Err((
                        OrchErrorCode::Internal,
                        "wake leader task aborted unexpectedly".to_string(),
                    ))));
                }
            }
        }

        let ctrl_bg = Arc::clone(self);
        let sbx_id_bg = sbx_id.clone();
        let exclude_owned = exclude_node.map(str::to_string);
        let handle = crate::telemetry::spawn_traced(async move {
            let guard = InFlightWakeGuard {
                ctrl: Arc::clone(&ctrl_bg),
                sbx_id: sbx_id_bg.clone(),
                tx: Some(leader_tx),
            };
            let mut res = ctrl_bg
                .drive_wake_leader(
                    &sbx_id_bg,
                    req.clone(),
                    exclude_owned.as_deref(),
                    true,
                    false,
                    allow_migrating,
                )
                .await;
            if let Err(ref e) = res
                && e.code == OrchErrorCode::Conflict
                && (e.message.contains("is Hibernating") || e.message.contains("is Stopping"))
                && ctrl_bg.wait_for_sleep_transition(&sbx_id_bg).await.is_ok()
            {
                res = ctrl_bg
                    .drive_wake_leader(
                        &sbx_id_bg,
                        req,
                        exclude_owned.as_deref(),
                        true,
                        false,
                        allow_migrating,
                    )
                    .await;
            }
            let elapsed = started.elapsed().as_secs_f64();
            match &res {
                Ok((sbx, _)) => {
                    crate::telemetry::record_wake("ok", elapsed);
                    crate::telemetry::record_span_context(
                        Some(&sbx.id),
                        sbx.assigned_node.as_deref(),
                        Some(sbx.lease_epoch),
                    );
                    tracing::info!(
                        sandbox_id = %sbx.id,
                        node_id = sbx.assigned_node.as_deref().unwrap_or(""),
                        lease_epoch = sbx.lease_epoch,
                        elapsed_ms = (elapsed * 1000.0) as u64,
                        "sandbox wake succeeded"
                    );
                }
                Err(e) => {
                    crate::telemetry::record_wake("error", elapsed);
                    tracing::warn!(
                        sandbox_id = %sbx_id_bg,
                        error = %e,
                        elapsed_ms = (elapsed * 1000.0) as u64,
                        "sandbox wake failed"
                    );
                }
            }
            let outcome = match &res {
                Ok((_, node_opt)) => Ok(node_opt.clone()),
                Err(e) => Err((e.code, e.message.clone())),
            };
            guard.finish(outcome);
            res
        });

        handle
            .await
            .map_err(|e| OrchError::internal(format!("wake leader join error: {e}")))?
    }

    pub(super) async fn drive_wake_leader(
        self: &Arc<Self>,
        sbx_id: &str,
        req: StartSandboxRequest,
        exclude_node: Option<&str>,
        enforce_running_limit: bool,
        target_warm_pool: bool,
        allow_migrating: bool,
    ) -> Result<(SandboxInstance, Option<NodeRecord>)> {
        if let Some(ref custom_mounts) = req.mounts {
            let sbx_cur = self.get_sandbox(sbx_id).await?;
            let prof_cur = self.get_profile(&sbx_cur.profile).await?;
            validate_mount_security(custom_mounts, prof_cur.encrypted)?;
        }

        for remote_attempt in 0..2 {
            let decision = match self
                .backend_begin_wake(
                    sbx_id,
                    &req,
                    exclude_node,
                    enforce_running_limit,
                    allow_migrating,
                )
                .await
            {
                Ok(d) => d,
                Err(e) => {
                    if e.code == OrchErrorCode::TooManyRequests {
                        self.metric_rate_limited.fetch_add(1, Ordering::Relaxed);
                    }
                    return Err(e);
                }
            };

            match decision {
                PgWakeDecision::AlreadyRunning(sbx) => {
                    self.validate_running_constraints(&sbx, None, &req, exclude_node)
                        .await?;
                    return Ok((*sbx, None));
                }
                PgWakeDecision::JoinRemoteWake => {
                    let Some(ref pg) = self.pg else {
                        unreachable!("JoinRemoteWake only returned in PostgreSQL HA mode");
                    };
                    self.metric_singleflight_coalesced
                        .fetch_add(1, Ordering::Relaxed);
                    match pg
                        .await_remote_wake(sbx_id, std::time::Duration::from_secs(60))
                        .await
                    {
                        Ok(sbx) => {
                            if sbx.state != SandboxState::Running {
                                return Err(OrchError::conflict(format!(
                                    "sandbox '{}' finished remote wake in non-running state {:?}",
                                    sbx.id, sbx.state
                                )));
                            }
                            self.validate_running_constraints(&sbx, None, &req, exclude_node)
                                .await?;
                            return Ok((sbx, None));
                        }
                        Err(e)
                            if remote_attempt == 0
                                && (e.message.contains("remote controller crashed mid-wake")
                                    || e.message.contains(
                                        "owning controller crashed before Provisioning",
                                    )) =>
                        {
                            continue;
                        }
                        Err(e) => return Err(e),
                    }
                }
                PgWakeDecision::Leader(plan) => {
                    let PgWakeLeaderPlan {
                        sbx,
                        profile,
                        chosen_node,
                        new_epoch,
                        mounts,
                    } = *plan;

                    let kek_b64 = match self.resolve_kek_from_profile(&profile) {
                        Ok(k) => k,
                        Err(e) => {
                            let _ = self
                                .backend_complete_wake(
                                    sbx_id,
                                    new_epoch,
                                    &chosen_node.node_id,
                                    profile.updated_at,
                                    Err(e.clone()),
                                    target_warm_pool,
                                )
                                .await;
                            return Err(e);
                        }
                    };

                    let wake_req = WorkerWakeRequest {
                        sandbox_id: sbx.id.clone(),
                        rsandbox_id: sbx.rsandbox_id.clone(),
                        profile: profile.clone(),
                        lease_epoch: new_epoch,
                        mounts,
                        env: sbx.env.clone(),
                        kek_b64,
                    };

                    let rpc_res = async {
                        if let (Some(store), Some(rsbx_id)) =
                            (&self.store_backend, &wake_req.rsandbox_id)
                        {
                            let st_clone = Arc::clone(store);
                            let rid = rsbx_id.clone();
                            let nid = chosen_node.node_id.clone();
                            tokio::task::spawn_blocking(move || {
                                SyncEngine::write_fence(&rid, &nid, new_epoch, st_clone.as_ref())
                            })
                            .await
                            .map_err(|e| {
                                OrchError::internal(format!("fence write join error: {e}"))
                            })??;
                        }
                        let transport = self.transport_for_node(&chosen_node);
                        transport.wake(wake_req).await
                    }
                    .await;

                    match rpc_res {
                        Ok(resp) => {
                            let hydrated = resp.hydrated_from_remote;
                            let out = self
                                .backend_complete_wake(
                                    sbx_id,
                                    new_epoch,
                                    &chosen_node.node_id,
                                    profile.updated_at,
                                    Ok((resp.rsandbox_id, resp.sync_revision, resp.image_digest)),
                                    target_warm_pool,
                                )
                                .await?;
                            self.audit(
                                "sandbox.running",
                                Some(sbx_id),
                                Some(&chosen_node.node_id),
                                format!(
                                    "epoch={new_epoch}, profile={}, hydrated={hydrated}",
                                    profile.name
                                ),
                            );
                            return Ok((out, Some(chosen_node)));
                        }
                        Err(e) => {
                            let _ = self
                                .backend_complete_wake(
                                    sbx_id,
                                    new_epoch,
                                    &chosen_node.node_id,
                                    profile.updated_at,
                                    Err(e.clone()),
                                    target_warm_pool,
                                )
                                .await;
                            return Err(e);
                        }
                    }
                }
            }
        }
        Err(OrchError::worker_unavailable(
            "exhausted cross-replica wake takeover attempts",
        ))
    }

    pub async fn migrate_sandbox(
        self: &Arc<Self>,
        id_or_name: &str,
        req: MigrateSandboxRequest,
    ) -> Result<SandboxInstance> {
        if self.store_backend.is_none() {
            return Err(OrchError::bad_request(
                "cross-node migration requires a shared object store (--store-url)",
            ));
        }
        let sbx = self.get_sandbox(id_or_name).await?;
        let old_node = sbx.assigned_node.clone();
        if let (Some(old), Some(target)) = (old_node.as_deref(), req.target_node.as_deref())
            && old == target
        {
            return Ok(sbx);
        }

        // Pre-validate destination capacity (using authoritative live counts) and protocol
        // before interrupting the serving worker.
        let nodes_map: BTreeMap<String, NodeRecord> = if let Some(ref pg) = self.pg {
            pg.list_nodes_with_live_counts()
                .await?
                .into_iter()
                .map(|n| (n.node_id.clone(), n))
                .collect()
        } else {
            let st = self.state.read().await;
            let live_counts = st.live_node_counts(Some(&sbx.id));
            st.nodes
                .iter()
                .map(|(id, n)| {
                    let mut cloned = n.clone();
                    cloned.active_sandboxes = live_counts.get(id.as_str()).copied().unwrap_or(0);
                    (id.clone(), cloned)
                })
                .collect()
        };
        if let Some(node) = req.target_node.as_ref().and_then(|id| nodes_map.get(id))
            && !node.capabilities.supports_current_protocol()
        {
            return Err(OrchError::conflict(
                "migration target requires a worker upgrade",
            ));
        }
        let profile = self.get_profile(&sbx.profile).await?;
        let expected_digest = self
            .published_image_digest(&profile.image)
            .await
            .ok()
            .flatten();
        let req_cg_controllers = profile.limits.required_controllers();
        let require_cg_v2 = profile.limits.cgroup_mode == rsandbox::config::CgroupMode::Required;
        Scheduler::select_node(
            &nodes_map,
            &PlacementRequest {
                sandbox_id: &sbx.id,
                rsandbox_id: sbx.rsandbox_id.as_deref(),
                image: &profile.image,
                expected_image_digest: expected_digest
                    .as_deref()
                    .or(sbx.image_digest.as_deref()),
                node_selector: &sbx.node_selector,
                mounts: &sbx.mounts,
                require_linux_exec: false,
                require_cgroup_v2: require_cg_v2,
                required_cgroup_controllers: &req_cg_controllers,
                preferred_node: req.target_node.as_deref(),
                soft_preferred_node: None,
                exclude_node: old_node.as_deref(),
            },
        )?;

        // Run the Hibernate -> Migrating -> destination-wake state machine inside a detached
        // task so HTTP client disconnect never strands the sandbox in `SandboxState::Migrating`
        // and migration metrics/logs are always recorded upon completion.
        let ctrl_bg = Arc::clone(self);
        let sbx_id = sbx.id;
        let initial_state = sbx.state;
        let target_node = req.target_node;
        let grace_ms = req.grace_ms;
        let handle = crate::telemetry::spawn_traced(async move {
            let mig_res: Result<SandboxInstance> = async {
                let revert_state =
                    if matches!(initial_state, SandboxState::Running | SandboxState::Stopped) {
                        let _ = ctrl_bg
                            .shutdown_if_state(
                                &sbx_id,
                                ShutdownSandboxRequest {
                                    mode: ShutdownMode::Hibernate,
                                    grace_ms,
                                    keep_remote: false,
                                },
                                Some(initial_state),
                                false,
                                true,
                                false,
                            )
                            .await?;
                        SandboxState::Hibernated
                    } else {
                        ctrl_bg.backend_begin_migrate(&sbx_id).await?
                    };

                match ctrl_bg
                    .start_sandbox_with_target(
                        &sbx_id,
                        StartSandboxRequest {
                            mounts: None,
                            target_node,
                            require_linux_exec: false,
                        },
                        old_node.as_deref(),
                        true,
                    )
                    .await
                {
                    Ok((migrated, _)) => Ok(migrated),
                    Err(e) => {
                        // Revert Migrating -> revert_state if wake failed before entering Provisioning.
                        ctrl_bg.backend_abort_migrate(&sbx_id, revert_state).await;
                        Err(e)
                    }
                }
            }
            .await;

            match &mig_res {
                Ok(migrated) => {
                    crate::telemetry::record_migration("ok");
                    crate::telemetry::record_span_context(
                        Some(&migrated.id),
                        migrated.assigned_node.as_deref(),
                        Some(migrated.lease_epoch),
                    );
                    tracing::info!(
                        sandbox_id = %migrated.id,
                        from_node = old_node.as_deref().unwrap_or(""),
                        node_id = migrated.assigned_node.as_deref().unwrap_or(""),
                        lease_epoch = migrated.lease_epoch,
                        "sandbox migration succeeded"
                    );
                }
                Err(e) => {
                    crate::telemetry::record_migration("error");
                    tracing::warn!(
                        sandbox_id = %sbx_id,
                        from_node = old_node.as_deref().unwrap_or(""),
                        error = %e,
                        "sandbox migration failed"
                    );
                }
            }
            mig_res
        });

        handle
            .await
            .map_err(|e| OrchError::internal(format!("migrate task join error: {e}")))?
    }
}
