use super::ControllerEngine;
use crate::error::{OrchError, Result};
use crate::model::{
    NodeRecord, NodeState, SandboxInstance, SandboxProfile, SandboxState, ShutdownMode,
    ShutdownSandboxRequest, StartSandboxRequest,
};
use crate::pg_store::{
    DrainTarget, MAX_IDLE_TTL_SECS, PgCreateOutcome, PgMetricsCounts, PgShutdownDecision,
    PgWakeDecision, PgWakeLeaderPlan,
};
use crate::scheduler::{PlacementRequest, Scheduler};
use crate::state::{ClusterState, IdempotencyRecord, StateStore};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

impl ControllerEngine {
    /// Group-committed non-blocking snapshot persistence for local mode:
    /// never holds `self.state.write()` across disk I/O or `fsync`, coalesces concurrent
    /// writers waiting on `persist_lock`, and restores `state_dirty = true` if disk write fails.
    pub(super) async fn persist_snapshot(&self) -> Result<()> {
        let target_epoch = self.persist_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let _io_guard = self.persist_lock.lock().await;
        if self.persisted_epoch.load(Ordering::Acquire) >= target_epoch {
            return Ok(());
        }
        let snap_epoch = self.persist_epoch.load(Ordering::Acquire);
        let payload = {
            let st = self.state.read().await;
            self.state_dirty.store(false, Ordering::Release);
            serde_json::to_vec(&*st)?
        };
        let store = self.state_store.clone();
        let res = tokio::task::spawn_blocking(move || store.save_bytes(&payload))
            .await
            .map_err(|e| OrchError::internal(format!("state persist join error: {e}")))?;
        match res {
            Ok(()) => {
                self.persisted_epoch.store(snap_epoch, Ordering::Release);
                Ok(())
            }
            Err(e) => {
                self.state_dirty.store(true, Ordering::Release);
                Err(e)
            }
        }
    }

    pub(super) async fn backend_get_node(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        if let Some(ref pg) = self.pg {
            return pg.get_node(node_id).await;
        }
        Ok(self.state.read().await.nodes.get(node_id).cloned())
    }

    pub(super) async fn backend_set_node_draining_and_list_evictable(
        &self,
        node_id: &str,
        has_store: bool,
    ) -> Result<Vec<DrainTarget>> {
        if let Some(ref pg) = self.pg {
            return pg
                .set_node_draining_and_list_evictable(node_id, has_store)
                .await;
        }
        let out = {
            let mut st = self.state.write().await;
            let node = st
                .nodes
                .get_mut(node_id)
                .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
            node.state = NodeState::Draining;

            let now = Utc::now();
            let mut evict = Vec::new();
            for s in st.sandboxes.values_mut() {
                if s.assigned_node.as_deref() != Some(node_id)
                    || s.state == SandboxState::Terminated
                {
                    continue;
                }
                if matches!(s.state, SandboxState::Running | SandboxState::WarmPooled)
                    || (s.state == SandboxState::Failed && s.pending_shutdown.is_some())
                    || (has_store && s.state == SandboxState::Stopped)
                {
                    evict.push(DrainTarget {
                        sandbox_id: s.id.clone(),
                        is_warm: s.state == SandboxState::WarmPooled,
                        pending_shutdown: s.pending_shutdown.clone(),
                    });
                } else if s.state == SandboxState::Failed && s.pending_shutdown.is_none() {
                    if has_store && s.rsandbox_id.is_some() {
                        evict.push(DrainTarget {
                            sandbox_id: s.id.clone(),
                            is_warm: false,
                            pending_shutdown: None,
                        });
                    } else {
                        s.assigned_node = None;
                        s.updated_at = now;
                    }
                }
            }
            evict
        };
        self.persist_snapshot().await?;
        Ok(out)
    }

    pub(super) async fn backend_verify_drain_complete(
        &self,
        node_id: &str,
        has_store: bool,
    ) -> Result<NodeRecord> {
        if let Some(ref pg) = self.pg {
            return pg.verify_drain_complete(node_id, has_store).await;
        }
        let st = self.state.read().await;
        let still_assigned = if has_store {
            st.sandboxes.values().any(|s| {
                s.assigned_node.as_deref() == Some(node_id)
                    && !matches!(s.state, SandboxState::Terminated | SandboxState::Hibernated)
            })
        } else {
            st.sandboxes.values().any(|s| {
                s.assigned_node.as_deref() == Some(node_id)
                    && !matches!(s.state, SandboxState::Terminated | SandboxState::Stopped)
            })
        };
        if still_assigned {
            return Err(OrchError::conflict(
                "drain incomplete: assigned sandboxes still require shutdown acknowledgement",
            ));
        }
        st.nodes
            .get(node_id)
            .cloned()
            .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn backend_create_or_claim_sandbox(
        &self,
        candidate: SandboxInstance,
        auto_start: bool,
        can_claim_warm: bool,
        require_linux_exec: bool,
        published_image_digest: Option<String>,
        profile: &SandboxProfile,
        idempotency_key: Option<&str>,
        request_hash: &str,
    ) -> Result<PgCreateOutcome> {
        if let Some(ref pg) = self.pg {
            return pg
                .create_or_claim_sandbox_tx(
                    candidate,
                    auto_start,
                    can_claim_warm,
                    require_linux_exec,
                    published_image_digest,
                    profile,
                    idempotency_key,
                    request_hash,
                    self.cfg.max_running_sandboxes,
                )
                .await;
        }

        let (outcome, rollback_info) = {
            let mut st = self.state.write().await;

            // 1) Idempotency check (cleans up dangling idempotency records if prior sandbox was purged)
            if let Some(key) = idempotency_key
                && let Some(record) = st.idempotency.get(key).cloned()
            {
                if record
                    .request_hash
                    .as_deref()
                    .is_some_and(|h| h != request_hash)
                {
                    return Err(OrchError::conflict(
                        "idempotency key already used for a different request",
                    ));
                }
                if let Some(existing) = st.sandboxes.get(&record.sandbox_id).cloned() {
                    return Ok(PgCreateOutcome::Existing(existing));
                }
                st.idempotency.remove(key);
            }

            // 1b) Verify profile & sandbox_type still exist under write lock (closes delete TOCTOU races)
            let locked_prof = st.profiles.get(&profile.name).cloned().ok_or_else(|| {
                OrchError::not_found(format!("profile '{}' not found", profile.name))
            })?;
            super::validate_mount_security(&candidate.mounts, locked_prof.encrypted)?;
            if let Some(ref tname) = candidate.sandbox_type
                && !st.types.contains_key(tname)
            {
                return Err(OrchError::not_found(format!(
                    "sandbox type '{tname}' not found"
                )));
            }

            // 2) Active name uniqueness
            if let Some(ref alias) = candidate.name
                && st.resolve_sandbox_id(alias).is_some()
            {
                return Err(OrchError::conflict(format!(
                    "sandbox named '{alias}' already exists"
                )));
            }

            // 3) Global running limit check
            if auto_start {
                self.check_running_limit_locked(&st, None)?;
            }

            // 4) Try claiming a warm-pooled slot, otherwise insert the newly created record
            let warm_candidate_id = if can_claim_warm {
                st.sandboxes
                    .values()
                    .find(|s| {
                        s.state == SandboxState::WarmPooled
                            && s.profile == locked_prof.name
                            && s.profile_updated_at == Some(locked_prof.updated_at)
                            && s.assigned_node.as_ref().is_some_and(|nid| {
                                st.nodes.get(nid).is_some_and(|n| {
                                    n.state == NodeState::Ready
                                        && n.capabilities.supports_current_protocol()
                                        && published_image_digest
                                            .as_ref()
                                            .or_else(|| n.image_digests.get(&locked_prof.image))
                                            .is_some_and(|d| s.image_digest.as_ref() == Some(d))
                                        && (!require_linux_exec
                                            || n.capabilities.linux_namespaces)
                                })
                            })
                    })
                    .map(|s| s.id.clone())
            } else {
                None
            };

            if let Some(cid) = warm_candidate_id {
                let now = Utc::now();
                let sbx = st.sandboxes.get_mut(&cid).unwrap();
                let previous = sbx.clone();
                sbx.state = SandboxState::Running;
                sbx.is_warm_provisioning = false;
                sbx.name = candidate.name.clone();
                sbx.sandbox_type = candidate.sandbox_type.clone();
                sbx.idle_ttl_secs = candidate.idle_ttl_secs;
                sbx.updated_at = now;
                sbx.last_active_at = now;
                let cloned = sbx.clone();
                st.index_sandbox(&cloned.id, cloned.name.as_deref(), cloned.state);
                if let Some(key) = idempotency_key {
                    st.idempotency.insert(
                        key.to_string(),
                        IdempotencyRecord {
                            request_hash: Some(request_hash.to_string()),
                            sandbox_id: cloned.id.clone(),
                            created_at: now,
                        },
                    );
                }
                (PgCreateOutcome::ClaimedWarm(cloned), Some((cid, Some(previous), now)))
            } else {
                let cid = candidate.id.clone();
                let now = candidate.created_at;
                st.index_sandbox(&cid, candidate.name.as_deref(), candidate.state);
                st.sandboxes.insert(cid.clone(), candidate.clone());
                if let Some(key) = idempotency_key {
                    st.idempotency.insert(
                        key.to_string(),
                        IdempotencyRecord {
                            request_hash: Some(request_hash.to_string()),
                            sandbox_id: cid.clone(),
                            created_at: now,
                        },
                    );
                }
                (PgCreateOutcome::Inserted(candidate), Some((cid, None, now)))
            }
        };

        if let Err(e) = self.persist_snapshot().await {
            if let Some((cid, prev_opt, expected_updated)) = rollback_info {
                let mut st = self.state.write().await;
                if let Some(prev) = prev_opt {
                    if st.sandboxes.get(&cid).is_some_and(|cur| {
                        cur.state == SandboxState::Running && cur.updated_at == expected_updated
                    }) {
                        let cur_name = st.sandboxes.get(&cid).and_then(|s| s.name.clone());
                        st.index_sandbox(&cid, cur_name.as_deref(), SandboxState::Terminated);
                        st.index_sandbox(&cid, prev.name.as_deref(), prev.state);
                        st.sandboxes.insert(cid.clone(), prev);
                    }
                } else if st.sandboxes.get(&cid).is_some_and(|cur| {
                    cur.state == SandboxState::Created && cur.rsandbox_id.is_none()
                }) && let Some(removed) = st.sandboxes.remove(&cid)
                {
                    st.index_sandbox(&cid, removed.name.as_deref(), SandboxState::Terminated);
                }
                if let Some(key) = idempotency_key
                    && st.idempotency.get(key).is_some_and(|r| r.sandbox_id == cid)
                {
                    st.idempotency.remove(key);
                }
            }
            return Err(e);
        }

        Ok(outcome)
    }

    pub(super) async fn backend_rollback_created_sandbox(
        &self,
        sandbox_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<()> {
        if let Some(ref pg) = self.pg {
            return pg
                .rollback_created_sandbox(sandbox_id, idempotency_key)
                .await;
        }
        let changed = {
            let mut st = self.state.write().await;
            if st.sandboxes.get(sandbox_id).is_some_and(|s| {
                matches!(s.state, SandboxState::Created | SandboxState::Failed)
                    && s.rsandbox_id.is_none()
            }) {
                if let Some(removed) = st.sandboxes.remove(sandbox_id) {
                    st.index_sandbox(
                        sandbox_id,
                        removed.name.as_deref(),
                        SandboxState::Terminated,
                    );
                }
                if let Some(key) = idempotency_key {
                    st.idempotency.remove(key);
                }
                true
            } else {
                false
            }
        };
        if changed {
            let _ = self.persist_snapshot().await;
        }
        Ok(())
    }

    pub(super) async fn backend_begin_migrate(&self, sbx_id: &str) -> Result<SandboxState> {
        if let Some(ref pg) = self.pg {
            return pg.begin_migrate_tx(sbx_id).await;
        }
        let (prev_state, prev_updated_at) = {
            let mut st = self.state.write().await;
            let s = st
                .sandboxes
                .get_mut(sbx_id)
                .ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' not found")))?;
            if s.pending_shutdown.is_some() {
                return Err(OrchError::conflict("shutdown pending"));
            }
            if !matches!(
                s.state,
                SandboxState::Hibernated | SandboxState::Created | SandboxState::Failed
            ) {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is {:?} and cannot begin migration",
                    s.id, s.state
                )));
            }
            let prev = (s.state, s.updated_at);
            s.state = SandboxState::Migrating;
            s.updated_at = Utc::now();
            prev
        };
        if let Err(e) = self.persist_snapshot().await {
            let mut st = self.state.write().await;
            if let Some(s) = st.sandboxes.get_mut(sbx_id)
                && s.state == SandboxState::Migrating
            {
                s.state = prev_state;
                s.updated_at = prev_updated_at;
            }
            return Err(e);
        }
        Ok(prev_state)
    }

    pub(super) async fn backend_abort_migrate(&self, sbx_id: &str, revert_state: SandboxState) {
        if let Some(ref pg) = self.pg {
            pg.abort_migrate_tx(sbx_id, revert_state).await;
            return;
        }
        let changed = {
            let mut st = self.state.write().await;
            if let Some(s) = st.sandboxes.get_mut(sbx_id)
                && s.state == SandboxState::Migrating
            {
                s.state = revert_state;
                s.updated_at = Utc::now();
                true
            } else {
                false
            }
        };
        if changed {
            let _ = self.persist_snapshot().await;
        }
    }

    pub(super) async fn backend_begin_wake(
        &self,
        sbx_id: &str,
        req: &StartSandboxRequest,
        exclude_node: Option<&str>,
        enforce_running_limit: bool,
        allow_migrating: bool,
    ) -> Result<PgWakeDecision> {
        let has_store = self.store_backend.is_some();
        if let Some(ref pg) = self.pg {
            return pg
                .begin_wake_tx(
                    sbx_id,
                    req,
                    exclude_node,
                    enforce_running_limit,
                    self.cfg.max_running_sandboxes,
                    allow_migrating,
                    has_store,
                    None,
                )
                .await;
        }

        let plan = {
            let mut st = self.state.write().await;
            let sbx = st
                .sandboxes
                .get(sbx_id)
                .cloned()
                .ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' not found")))?;

            let migrating_allowed = allow_migrating && sbx.state == SandboxState::Migrating;
            if !migrating_allowed
                && matches!(
                    sbx.state,
                    SandboxState::Provisioning
                        | SandboxState::Hibernating
                        | SandboxState::Stopping
                        | SandboxState::Migrating
                        | SandboxState::Terminating
                        | SandboxState::Terminated
                        | SandboxState::WarmPooled
                )
            {
                return Err(OrchError::conflict(format!(
                    "sandbox '{sbx_id}' is {:?} and cannot be started",
                    sbx.state
                )));
            }
            if sbx.pending_shutdown.is_some() {
                return Err(OrchError::conflict("shutdown pending"));
            }
            if sbx.state == SandboxState::Running {
                if req.mounts.is_some() {
                    return Err(OrchError::conflict(
                        "cannot modify mounts while sandbox is Running; stop or hibernate it first",
                    ));
                }
                return Ok(PgWakeDecision::AlreadyRunning(Box::new(sbx)));
            }
            if enforce_running_limit {
                self.check_running_limit_locked(&st, Some(sbx_id))?;
            }
            if sbx
                .assigned_node
                .as_ref()
                .and_then(|id| st.nodes.get(id))
                .is_some_and(|n| !n.capabilities.supports_current_protocol())
            {
                return Err(OrchError::conflict(
                    "hibernate on the legacy worker before transferring its lease",
                ));
            }
            let profile = st.profiles.get(&sbx.profile).cloned().ok_or_else(|| {
                OrchError::not_found(format!("profile '{}' not found", sbx.profile))
            })?;
            let mounts = match &req.mounts {
                Some(m) => m.clone(),
                None => sbx.mounts.clone(),
            };

            // Compute authoritative live counts per node (excluding Stopped and `sbx_id` itself).
            let live_counts = st.live_node_counts(Some(sbx_id));

            let stopped_on_local_only =
                sbx.state == SandboxState::Stopped && (!has_store || sbx.rsandbox_id.is_none());
            let preferred = req.target_node.as_deref().or(stopped_on_local_only
                .then_some(sbx.assigned_node.as_deref())
                .flatten());
            let soft_preferred = if req.target_node.is_none()
                && sbx.state == SandboxState::Stopped
                && !stopped_on_local_only
            {
                sbx.assigned_node.as_deref()
            } else {
                None
            };
            let cached_digest = self.peek_cached_image_digest(&profile.image);
            let req_cg_controllers = profile.limits.required_controllers();
            let require_cg_v2 =
                profile.limits.cgroup_mode == rsandbox::config::CgroupMode::Required;
            let picked = Scheduler::select_node_with_active_counts(
                &st.nodes,
                &live_counts,
                &PlacementRequest {
                    sandbox_id: &sbx.id,
                    rsandbox_id: sbx.rsandbox_id.as_deref(),
                    image: &profile.image,
                    expected_image_digest: cached_digest
                        .as_deref()
                        .or(sbx.image_digest.as_deref()),
                    node_selector: &sbx.node_selector,
                    mounts: &mounts,
                    require_linux_exec: req.require_linux_exec,
                    require_cgroup_v2: require_cg_v2,
                    required_cgroup_controllers: &req_cg_controllers,
                    preferred_node: preferred,
                    soft_preferred_node: soft_preferred,
                    exclude_node,
                },
            )?
            .clone();
            let picked_live = live_counts
                .get(picked.node_id.as_str())
                .copied()
                .unwrap_or(0);
            drop(live_counts);

            let new_epoch = sbx.lease_epoch + 1;
            let now = Utc::now();
            let prev_node_active = st.nodes.get(&picked.node_id).map(|n| n.active_sandboxes);
            let sbx_mut = st.sandboxes.get_mut(sbx_id).unwrap();
            let prev_sbx = sbx_mut.clone();
            sbx_mut.state = SandboxState::Provisioning;
            sbx_mut.is_warm_provisioning = !enforce_running_limit;
            sbx_mut.mounts = mounts.clone();
            sbx_mut.lease_epoch = new_epoch;
            sbx_mut.assigned_node = Some(picked.node_id.clone());
            sbx_mut.updated_at = now;
            sbx_mut.last_error = None;
            let updated_sbx = sbx_mut.clone();
            if let Some(n) = st.nodes.get_mut(&picked.node_id) {
                n.active_sandboxes = picked_live.saturating_add(1);
            }

            (
                PgWakeLeaderPlan {
                    sbx: updated_sbx,
                    profile,
                    chosen_node: picked,
                    new_epoch,
                    mounts,
                },
                prev_sbx,
                prev_node_active,
            )
        };

        let (plan, prev_sbx, prev_node_active) = plan;
        if let Err(e) = self.persist_snapshot().await {
            let mut st = self.state.write().await;
            if let Some(cur) = st.sandboxes.get(sbx_id)
                && cur.lease_epoch == plan.new_epoch
                && cur.state == SandboxState::Provisioning
            {
                st.sandboxes.insert(sbx_id.to_string(), prev_sbx);
                if let Some(prev_cnt) = prev_node_active
                    && let Some(n) = st.nodes.get_mut(&plan.chosen_node.node_id)
                {
                    n.active_sandboxes = prev_cnt;
                }
            }
            return Err(e);
        }
        Ok(PgWakeDecision::Leader(Box::new(plan)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn backend_complete_wake(
        &self,
        sbx_id: &str,
        expected_epoch: u64,
        chosen_node_id: &str,
        profile_updated_at: DateTime<Utc>,
        wake_ok: std::result::Result<(String, Option<u64>, Option<String>), OrchError>,
        target_warm_pool: bool,
    ) -> Result<SandboxInstance> {
        if let Some(ref pg) = self.pg {
            return pg
                .complete_wake_tx(
                    sbx_id,
                    expected_epoch,
                    chosen_node_id,
                    profile_updated_at,
                    wake_ok,
                    target_warm_pool,
                )
                .await;
        }

        let res = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            match wake_ok {
                Ok((rsandbox_id, sync_rev, image_digest)) => {
                    let sbx = st.sandboxes.get_mut(sbx_id).ok_or_else(|| {
                        OrchError::not_found(format!("sandbox '{sbx_id}' disappeared during wake"))
                    })?;
                    if sbx.state != SandboxState::Provisioning || sbx.lease_epoch != expected_epoch {
                        return Err(OrchError::lease_fenced(format!(
                            "sandbox '{sbx_id}' wake ownership lost (state={:?}, epoch={} != expected {expected_epoch})",
                            sbx.state, sbx.lease_epoch
                        )));
                    }
                    sbx.state = if target_warm_pool {
                        SandboxState::WarmPooled
                    } else {
                        SandboxState::Running
                    };
                    sbx.is_warm_provisioning = false;
                    if image_digest.is_some() {
                        sbx.image_digest = image_digest;
                    }
                    sbx.profile_updated_at = Some(profile_updated_at);
                    sbx.rsandbox_id = Some(rsandbox_id);
                    sbx.sync_revision = sync_rev.or(sbx.sync_revision);
                    sbx.assigned_node = Some(chosen_node_id.to_string());
                    sbx.last_node = Some(chosen_node_id.to_string());
                    sbx.updated_at = now;
                    sbx.last_active_at = now;
                    sbx.last_error = None;
                    Ok(sbx.clone())
                }
                Err(err) => {
                    if let Some(n) = st.nodes.get_mut(chosen_node_id) {
                        n.active_sandboxes = n.active_sandboxes.saturating_sub(1);
                    }
                    if let Some(sbx) = st.sandboxes.get_mut(sbx_id)
                        && sbx.lease_epoch == expected_epoch
                    {
                        sbx.state = SandboxState::Failed;
                        sbx.is_warm_provisioning = false;
                        sbx.last_error = Some(err.message.clone());
                        sbx.updated_at = now;
                    }
                    Err(err)
                }
            }
        };

        match res {
            Ok(out) => {
                self.persist_snapshot().await?;
                Ok(out)
            }
            Err(e) => {
                let _ = self.persist_snapshot().await;
                Err(e)
            }
        }
    }

    pub(super) async fn backend_begin_shutdown(
        &self,
        id_or_name: &str,
        req: &ShutdownSandboxRequest,
        expected_state: Option<SandboxState>,
        idle_only: bool,
    ) -> Result<PgShutdownDecision> {
        if let Some(ref pg) = self.pg {
            return pg
                .begin_shutdown_tx(id_or_name, req, expected_state, idle_only)
                .await;
        }

        let decision = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            let id = st
                .resolve_sandbox_id(id_or_name)
                .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
            let cur = st
                .sandboxes
                .get(&id)
                .cloned()
                .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;

            if expected_state.is_some_and(|exp| exp != cur.state) {
                return Err(OrchError::conflict("sandbox state changed"));
            }
            if idle_only {
                let ttl = cur.idle_ttl_secs.min(MAX_IDLE_TTL_SECS) as i64;
                if cur.state != SandboxState::Running
                    || cur.idle_ttl_secs == 0
                    || now - cur.last_active_at < ChronoDuration::seconds(ttl)
                {
                    return Err(OrchError::conflict(
                        "sandbox became active before idle hibernation",
                    ));
                }
            }
            if let Some(pending) = &cur.pending_shutdown
                && (pending.mode != req.mode || pending.keep_remote != req.keep_remote)
            {
                let destroy_supersedes_failed =
                    req.mode == ShutdownMode::Destroy && cur.state == SandboxState::Failed;
                if !destroy_supersedes_failed {
                    return Err(OrchError::conflict(
                        "a different shutdown operation is pending",
                    ));
                }
            }
            if cur.state == SandboxState::Hibernated && req.mode == ShutdownMode::Hibernate {
                return Ok(PgShutdownDecision::AlreadyDone(cur));
            }
            if cur.state == SandboxState::Stopped && req.mode == ShutdownMode::Stop {
                return Ok(PgShutdownDecision::AlreadyDone(cur));
            }
            if cur.state == SandboxState::Terminated {
                return Ok(PgShutdownDecision::AlreadyDone(cur));
            }
            if req.mode == ShutdownMode::Hibernate && cur.rsandbox_id.is_none() {
                return Err(OrchError::conflict(
                    "sandbox has no checkpoint to hibernate",
                ));
            }
            if req.mode == ShutdownMode::Hibernate && cur.assigned_node.is_none() {
                return Err(OrchError::conflict(
                    "no assigned worker to acknowledge the checkpoint",
                ));
            }
            if matches!(
                cur.state,
                SandboxState::Hibernating
                    | SandboxState::Stopping
                    | SandboxState::Terminating
                    | SandboxState::Provisioning
                    | SandboxState::Migrating
            ) {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is already in transitional state {:?}",
                    cur.id, cur.state
                )));
            }

            let s = st.sandboxes.get_mut(&id).unwrap();
            let prev_sbx = s.clone();
            let target_state = match req.mode {
                ShutdownMode::Hibernate => SandboxState::Hibernating,
                ShutdownMode::Stop => SandboxState::Stopping,
                ShutdownMode::Destroy => SandboxState::Terminating,
            };
            s.pending_shutdown = Some(req.clone());
            s.state = target_state;
            s.updated_at = now;
            (PgShutdownDecision::Proceed(cur), Some((id, prev_sbx, target_state)))
        };

        let (decision, rollback_opt) = decision;
        if let Err(e) = self.persist_snapshot().await {
            if let Some((id, prev_sbx, target_state)) = rollback_opt {
                let mut st = self.state.write().await;
                if st.sandboxes.get(&id).is_some_and(|s| s.state == target_state) {
                    st.sandboxes.insert(id, prev_sbx);
                }
            }
            return Err(e);
        }
        Ok(decision)
    }

    pub(super) async fn backend_complete_shutdown(
        &self,
        sbx_id: &str,
        mode: ShutdownMode,
        target_node_id: Option<&str>,
        new_rev: Option<u64>,
        err_opt: Option<&OrchError>,
        into_migrating: bool,
    ) -> Result<SandboxInstance> {
        if let Some(ref pg) = self.pg {
            let _ = target_node_id;
            return pg
                .complete_shutdown_tx(sbx_id, mode, new_rev, err_opt, into_migrating)
                .await;
        }

        let expected_state = match mode {
            ShutdownMode::Hibernate => SandboxState::Hibernating,
            ShutdownMode::Stop => SandboxState::Stopping,
            ShutdownMode::Destroy => SandboxState::Terminating,
        };

        let out = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            let s = st.sandboxes.get_mut(sbx_id).ok_or_else(|| {
                OrchError::not_found(format!("sandbox '{sbx_id}' disappeared during shutdown"))
            })?;
            if s.state != expected_state {
                return Err(OrchError::lease_fenced(format!(
                    "shutdown transition ownership lost for sandbox '{sbx_id}' (state={:?})",
                    s.state
                )));
            }
            if let Some(err) = err_opt {
                s.state = SandboxState::Failed;
                s.last_error = Some(err.message.clone());
                s.updated_at = now;
                s.clone()
            } else {
                s.pending_shutdown = None;
                s.last_error = None;
                s.sync_revision = new_rev.or(s.sync_revision);
                s.updated_at = now;
                match mode {
                    ShutdownMode::Hibernate if into_migrating => {
                        s.state = SandboxState::Migrating;
                        s.assigned_node = None;
                    }
                    ShutdownMode::Hibernate => {
                        s.state = SandboxState::Hibernated;
                        s.assigned_node = None;
                    }
                    ShutdownMode::Stop => {
                        s.state = SandboxState::Stopped;
                    }
                    ShutdownMode::Destroy => {
                        s.state = SandboxState::Terminated;
                        s.assigned_node = None;
                    }
                }
                let final_sbx = s.clone();
                if mode == ShutdownMode::Destroy {
                    st.index_sandbox(sbx_id, final_sbx.name.as_deref(), SandboxState::Terminated);
                }
                if let Some(nid) = target_node_id
                    && matches!(mode, ShutdownMode::Hibernate | ShutdownMode::Destroy)
                    && let Some(n) = st.nodes.get_mut(nid)
                {
                    n.active_sandboxes = n.active_sandboxes.saturating_sub(1);
                }
                final_sbx
            }
        };

        self.persist_snapshot().await?;
        Ok(out)
    }

    pub(super) async fn backend_metrics_counts(&self) -> Result<PgMetricsCounts> {
        if let Some(ref pg) = self.pg {
            return pg.metrics_counts().await;
        }
        let st = self.state.read().await;
        let nodes_total = st.nodes.len();
        let nodes_ready = st
            .nodes
            .values()
            .filter(|n| n.state == NodeState::Ready)
            .count();
        let mut running = 0;
        let mut hibernated = 0;
        let mut warm = 0;
        let mut total = 0;
        for s in st.sandboxes.values() {
            if s.is_warm_provisioning {
                continue;
            }
            match s.state {
                SandboxState::WarmPooled => warm += 1,
                SandboxState::Terminated => {}
                SandboxState::Running => {
                    total += 1;
                    running += 1;
                }
                SandboxState::Hibernated => {
                    total += 1;
                    hibernated += 1;
                }
                _ => total += 1,
            }
        }
        Ok(PgMetricsCounts {
            nodes_total,
            nodes_ready,
            sandboxes_total: total,
            sandboxes_running: running,
            sandboxes_hibernated: hibernated,
            sandboxes_warm_pooled: warm,
            sandbox_types_total: st.types.len(),
            active_controllers: 1,
        })
    }

    pub(super) async fn backend_reconcile_housekeeping(&self) -> Result<()> {
        let embedded_id = self.local_worker.as_ref().map(|w| w.cfg.node_id.as_str());
        if let Some(ref pg) = self.pg {
            return pg
                .reconcile_housekeeping_tx(
                    self.cfg.node_timeout_secs,
                    self.store_backend.is_some(),
                    embedded_id,
                )
                .await;
        }

        let need_persist = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            let day_cutoff = now - ChronoDuration::seconds(24 * 3600);
            let mut dirty = self.state_dirty.swap(false, Ordering::AcqRel);

            let pruned_idem = StateStore::prune_expired_idempotency(&mut st, 24 * 3600);
            if pruned_idem > 0 {
                dirty = true;
            }
            let before_sbx = st.sandboxes.len();
            st.sandboxes
                .retain(|_, s| !(s.state == SandboxState::Terminated && s.updated_at < day_cutoff));
            if st.sandboxes.len() != before_sbx {
                dirty = true;
            }

            let timeout = ChronoDuration::seconds(
                self.cfg.node_timeout_secs.clamp(1, MAX_IDLE_TTL_SECS) as i64,
            );
            // Recover sandboxes stuck in transitional states (or warm-provisioning Created placeholders)
            // for >5 minutes (e.g. crashed/timed-out task).
            let stale_transition_cutoff = now - ChronoDuration::seconds(300);
            let mut stale_warm_ids: Vec<(String, Option<String>)> = Vec::new();
            for sbx in st.sandboxes.values_mut() {
                let stale_warm_created =
                    sbx.state == SandboxState::Created && sbx.is_warm_provisioning;
                if (stale_warm_created
                    || matches!(
                        sbx.state,
                        SandboxState::Provisioning
                            | SandboxState::Migrating
                            | SandboxState::Hibernating
                            | SandboxState::Stopping
                            | SandboxState::Terminating
                    ))
                    && sbx.updated_at < stale_transition_cutoff
                {
                    if sbx.is_warm_provisioning {
                        sbx.state = SandboxState::Terminated;
                        sbx.is_warm_provisioning = false;
                        sbx.assigned_node = None;
                        stale_warm_ids.push((sbx.id.clone(), sbx.name.clone()));
                    } else {
                        sbx.state = SandboxState::Failed;
                        sbx.is_warm_provisioning = false;
                        sbx.last_error = Some(
                            "transitional operation timed out during reconcile housekeeping"
                                .to_string(),
                        );
                    }
                    sbx.updated_at = now;
                    dirty = true;
                }
            }
            for (id, name) in stale_warm_ids {
                st.index_sandbox(&id, name.as_deref(), SandboxState::Terminated);
            }
            let mut offline_nodes: HashSet<String> = HashSet::new();
            for node in st.nodes.values_mut() {
                let is_embedded = embedded_id == Some(node.node_id.as_str());
                if is_embedded {
                    continue;
                }
                if node.state != NodeState::Offline && now - node.last_heartbeat_at > timeout {
                    node.state = NodeState::Offline;
                    node.active_sandboxes = 0;
                    dirty = true;
                }
                if node.state == NodeState::Offline && node.capabilities.supports_current_protocol()
                {
                    offline_nodes.insert(node.node_id.clone());
                }
            }
            if !offline_nodes.is_empty() {
                let has_store = self.store_backend.is_some();
                let mut terminated_indices: Vec<(String, Option<String>)> = Vec::new();
                for sbx in st.sandboxes.values_mut() {
                    if let Some(ref nid) = sbx.assigned_node
                        && offline_nodes.contains(nid)
                        && matches!(
                            sbx.state,
                            SandboxState::Running
                                | SandboxState::Stopped
                                | SandboxState::WarmPooled
                        )
                    {
                        sbx.state = if sbx.state == SandboxState::WarmPooled {
                            terminated_indices.push((sbx.id.clone(), sbx.name.clone()));
                            SandboxState::Terminated
                        } else if has_store && sbx.rsandbox_id.is_some() {
                            SandboxState::Hibernated
                        } else {
                            SandboxState::Failed
                        };
                        sbx.assigned_node = None;
                        sbx.updated_at = now;
                        dirty = true;
                    }
                }
                for (id, name) in terminated_indices {
                    st.index_sandbox(&id, name.as_deref(), SandboxState::Terminated);
                }
            }
            dirty
        };

        if need_persist {
            let _ = self.persist_snapshot().await;
        }
        Ok(())
    }

    pub(super) async fn backend_list_pending_shutdowns(
        &self,
    ) -> Result<Vec<(String, ShutdownSandboxRequest)>> {
        if let Some(ref pg) = self.pg {
            return pg.list_pending_shutdowns().await;
        }
        Ok(self
            .state
            .read()
            .await
            .sandboxes
            .values()
            .filter(|s| s.state == SandboxState::Failed)
            .filter_map(|s| s.pending_shutdown.clone().map(|req| (s.id.clone(), req)))
            .collect())
    }

    pub(super) async fn backend_list_idle_expired(&self) -> Result<Vec<String>> {
        if let Some(ref pg) = self.pg {
            return pg.list_idle_expired_sandboxes().await;
        }
        let now = Utc::now();
        Ok(self
            .state
            .read()
            .await
            .sandboxes
            .values()
            .filter(|s| {
                s.state == SandboxState::Running
                    && s.idle_ttl_secs > 0
                    && now - s.last_active_at
                        >= ChronoDuration::seconds(s.idle_ttl_secs.min(MAX_IDLE_TTL_SECS) as i64)
            })
            .map(|s| s.id.clone())
            .collect())
    }

    pub(super) async fn backend_list_warm_pooled(&self) -> Result<Vec<SandboxInstance>> {
        if let Some(ref pg) = self.pg {
            return pg.list_warm_pooled_sandboxes().await;
        }
        Ok(self
            .state
            .read()
            .await
            .sandboxes
            .values()
            .filter(|s| s.state == SandboxState::WarmPooled)
            .cloned()
            .collect())
    }

    pub(super) async fn backend_compute_warm_deficits(&self) -> Result<Vec<(SandboxProfile, usize)>> {
        if let Some(ref pg) = self.pg {
            return pg.compute_warm_deficits().await;
        }
        let st = self.state.read().await;
        let mut deficits = Vec::new();
        if !st.nodes.values().any(|n| n.state == NodeState::Ready) {
            return Ok(deficits);
        }
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for s in st.sandboxes.values() {
            if s.state == SandboxState::WarmPooled || s.is_warm_provisioning {
                *counts.entry(s.profile.as_str()).or_insert(0) += 1;
            }
        }
        for prof in st.profiles.values() {
            if prof.min_warm_pool == 0 {
                continue;
            }
            let current = counts.get(prof.name.as_str()).copied().unwrap_or(0);
            if current < prof.min_warm_pool {
                deficits.push((prof.clone(), prof.min_warm_pool - current));
            }
        }
        Ok(deficits)
    }

    pub(super) fn check_running_limit_locked(
        &self,
        st: &ClusterState,
        exclude_id: Option<&str>,
    ) -> Result<()> {
        let Some(limit) = self.cfg.max_running_sandboxes else {
            return Ok(());
        };
        let active = st
            .sandboxes
            .values()
            .filter(|s| {
                exclude_id != Some(s.id.as_str())
                    && !s.is_warm_provisioning
                    && matches!(
                        s.state,
                        SandboxState::Running
                            | SandboxState::Provisioning
                            | SandboxState::Migrating
                    )
            })
            .count();
        if active >= limit {
            return Err(OrchError::too_many_requests(format!(
                "controller max_running_sandboxes limit reached ({active}/{limit} active; hibernated sandboxes excluded)"
            )));
        }
        Ok(())
    }
}
