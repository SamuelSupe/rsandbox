use super::ControllerEngine;
use super::transitions::{
    apply_begin_shutdown, apply_complete_shutdown_ok, apply_offline_node_sandbox, apply_warm_claim,
    classify_drain_sandbox, is_offline_node_evacuatable, resolve_wake_node_preferences,
    shutdown_transitional_state, validate_begin_migrate, warm_candidate_matches,
};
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

fn record_idempotency(st: &mut ClusterState, key: Option<&str>, request_hash: &str, sandbox_id: &str, now: DateTime<Utc>) {
    if let Some(k) = key {
        st.idempotency.insert(k.to_string(), IdempotencyRecord {
            request_hash: Some(request_hash.to_string()), sandbox_id: sandbox_id.to_string(), created_at: now,
        });
    }
}

impl ControllerEngine {
    /// Group-committed non-blocking snapshot persistence for local mode: never holds `self.state.write()`
    /// across disk I/O or `fsync`, coalesces concurrent writers, and restores `state_dirty = true` on error.
    pub(super) async fn persist_snapshot(&self) -> Result<()> {
        let target_epoch = self.persist_epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let _io_guard = self.persist_lock.lock().await;
        if self.persisted_epoch.load(Ordering::Acquire) >= target_epoch { return Ok(()); }
        let snap_epoch = self.persist_epoch.load(Ordering::Acquire);
        let payload = {
            let st = self.state.read().await;
            self.state_dirty.store(false, Ordering::Release);
            serde_json::to_vec(&*st)?
        };
        let store = self.state_store.clone();
        match tokio::task::spawn_blocking(move || store.save_bytes(&payload))
            .await.map_err(|e| OrchError::internal(format!("state persist join error: {e}")))?
        {
            Ok(()) => { self.persisted_epoch.store(snap_epoch, Ordering::Release); Ok(()) }
            Err(e) => { self.state_dirty.store(true, Ordering::Release); Err(e) }
        }
    }

    pub(super) async fn backend_get_node(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        if let Some(ref pg) = self.pg { return pg.get_node(node_id).await; }
        Ok(self.state.read().await.nodes.get(node_id).cloned())
    }

    pub(super) async fn backend_set_node_draining_and_list_evictable(&self, node_id: &str, has_store: bool) -> Result<Vec<DrainTarget>> {
        if let Some(ref pg) = self.pg { return pg.set_node_draining_and_list_evictable(node_id, has_store).await; }
        let out = {
            let mut st = self.state.write().await;
            let node = st.nodes.get_mut(node_id).ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
            node.state = NodeState::Draining;
            node.cordoned = true;
            let (now, mut evict) = (Utc::now(), Vec::new());
            for s in st.sandboxes.values_mut().filter(|s| s.assigned_node.as_deref() == Some(node_id) && s.state != SandboxState::Terminated) {
                if let (Some(target), _) = classify_drain_sandbox(s, has_store, now) { evict.push(target); }
            }
            evict
        };
        self.persist_snapshot().await?;
        Ok(out)
    }

    pub(super) async fn backend_verify_drain_complete(&self, node_id: &str, has_store: bool) -> Result<NodeRecord> {
        if let Some(ref pg) = self.pg { return pg.verify_drain_complete(node_id, has_store).await; }
        let st = self.state.read().await;
        let ok_state = if has_store { SandboxState::Hibernated } else { SandboxState::Stopped };
        if st.sandboxes.values().any(|s| s.assigned_node.as_deref() == Some(node_id) && s.state != SandboxState::Terminated && s.state != ok_state) {
            return Err(OrchError::conflict("drain incomplete: assigned sandboxes still require shutdown acknowledgement"));
        }
        st.nodes.get(node_id).cloned().ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn backend_create_or_claim_sandbox(
        &self, candidate: SandboxInstance, auto_start: bool, can_claim_warm: bool,
        require_linux_exec: bool, published_image_digest: Option<String>, profile: &SandboxProfile,
        idempotency_key: Option<&str>, request_hash: &str,
    ) -> Result<PgCreateOutcome> {
        if let Some(ref pg) = self.pg {
            return pg.create_or_claim_sandbox_tx(
                candidate, auto_start, can_claim_warm, require_linux_exec, published_image_digest,
                profile, idempotency_key, request_hash, self.cfg.max_running_sandboxes,
            ).await;
        }

        let (outcome, rollback_info) = {
            let mut st = self.state.write().await;
            if let Some(key) = idempotency_key && let Some(record) = st.idempotency.get(key).cloned() {
                if record.request_hash.as_deref().is_some_and(|h| h != request_hash) {
                    return Err(OrchError::conflict("idempotency key already used for a different request"));
                }
                if let Some(existing) = st.sandboxes.get(&record.sandbox_id).cloned() { return Ok(PgCreateOutcome::Existing(existing)); }
                st.idempotency.remove(key);
            }
            let locked_prof = st.profiles.get(&profile.name).cloned()
                .ok_or_else(|| OrchError::not_found(format!("profile '{}' not found", profile.name)))?;
            super::validate_mount_security(&candidate.mounts, locked_prof.encrypted)?;
            if let Some(ref tname) = candidate.sandbox_type && !st.types.contains_key(tname) {
                return Err(OrchError::not_found(format!("sandbox type '{tname}' not found")));
            }
            if let Some(ref alias) = candidate.name && st.resolve_sandbox_id(alias).is_some() {
                return Err(OrchError::conflict(format!("sandbox named '{alias}' already exists")));
            }
            if auto_start {
                self.check_running_limit_locked(&st, None)?;
                super::check_rw_volume_conflicts(&candidate.mounts, st.sandboxes.values(), None)?;
            }

            let warm_id = can_claim_warm.then(|| {
                st.sandboxes.values().find(|s| {
                    s.assigned_node.as_ref().and_then(|nid| st.nodes.get(nid))
                        .is_some_and(|n| warm_candidate_matches(s, n, &locked_prof, published_image_digest.as_deref(), require_linux_exec))
                }).map(|s| s.id.clone())
            }).flatten();

            if let Some(cid) = warm_id {
                let now = Utc::now();
                let sbx = st.sandboxes.get_mut(&cid).unwrap();
                let previous = sbx.clone();
                apply_warm_claim(sbx, &candidate, now);
                let cloned = sbx.clone();
                st.index_sandbox(&cloned.id, cloned.name.as_deref(), cloned.state);
                record_idempotency(&mut st, idempotency_key, request_hash, &cloned.id, now);
                (PgCreateOutcome::ClaimedWarm(cloned), Some((cid, Some(previous), now)))
            } else {
                let (cid, now) = (candidate.id.clone(), candidate.created_at);
                st.index_sandbox(&cid, candidate.name.as_deref(), candidate.state);
                st.sandboxes.insert(cid.clone(), candidate.clone());
                record_idempotency(&mut st, idempotency_key, request_hash, &cid, now);
                (PgCreateOutcome::Inserted(candidate), Some((cid, None, now)))
            }
        };

        if let Err(e) = self.persist_snapshot().await {
            if let Some((cid, prev_opt, expected_updated)) = rollback_info {
                let mut st = self.state.write().await;
                if let Some(prev) = prev_opt {
                    if st.sandboxes.get(&cid).is_some_and(|cur| cur.state == SandboxState::Running && cur.updated_at == expected_updated) {
                        let cur_name = st.sandboxes.get(&cid).and_then(|s| s.name.clone());
                        st.index_sandbox(&cid, cur_name.as_deref(), SandboxState::Terminated);
                        st.index_sandbox(&cid, prev.name.as_deref(), prev.state);
                        st.sandboxes.insert(cid.clone(), prev);
                    }
                } else if st.sandboxes.get(&cid).is_some_and(|cur| cur.state == SandboxState::Created && cur.rsandbox_id.is_none())
                    && let Some(removed) = st.sandboxes.remove(&cid)
                {
                    st.index_sandbox(&cid, removed.name.as_deref(), SandboxState::Terminated);
                }
                if let Some(key) = idempotency_key && st.idempotency.get(key).is_some_and(|r| r.sandbox_id == cid) {
                    st.idempotency.remove(key);
                }
            }
            return Err(e);
        }
        Ok(outcome)
    }

    pub(super) async fn backend_rollback_created_sandbox(&self, sandbox_id: &str, idempotency_key: Option<&str>) -> Result<()> {
        if let Some(ref pg) = self.pg { return pg.rollback_created_sandbox(sandbox_id, idempotency_key).await; }
        let changed = {
            let mut st = self.state.write().await;
            if st.sandboxes.get(sandbox_id).is_some_and(|s| matches!(s.state, SandboxState::Created | SandboxState::Failed) && s.rsandbox_id.is_none()) {
                if let Some(removed) = st.sandboxes.remove(sandbox_id) { st.index_sandbox(sandbox_id, removed.name.as_deref(), SandboxState::Terminated); }
                if let Some(key) = idempotency_key && st.idempotency.get(key).is_some_and(|r| r.sandbox_id == sandbox_id) {
                    st.idempotency.remove(key);
                }
                true
            } else { false }
        };
        if changed { let _ = self.persist_snapshot().await; }
        Ok(())
    }

    pub(super) async fn backend_begin_migrate(&self, sbx_id: &str) -> Result<SandboxState> {
        if let Some(ref pg) = self.pg { return pg.begin_migrate_tx(sbx_id).await; }
        let (prev_state, prev_updated_at) = {
            let mut st = self.state.write().await;
            let s = st.sandboxes.get_mut(sbx_id).ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' not found")))?;
            validate_begin_migrate(s)?;
            let prev = (s.state, s.updated_at);
            (s.state, s.updated_at) = (SandboxState::Migrating, Utc::now());
            prev
        };
        if let Err(e) = self.persist_snapshot().await {
            let mut st = self.state.write().await;
            if let Some(s) = st.sandboxes.get_mut(sbx_id) && s.state == SandboxState::Migrating { (s.state, s.updated_at) = (prev_state, prev_updated_at); }
            return Err(e);
        }
        Ok(prev_state)
    }

    pub(super) async fn backend_abort_migrate(&self, sbx_id: &str, revert_state: SandboxState) {
        if let Some(ref pg) = self.pg { pg.abort_migrate_tx(sbx_id, revert_state).await; return; }
        let changed = {
            let mut st = self.state.write().await;
            if let Some(s) = st.sandboxes.get_mut(sbx_id)
                && (s.state == SandboxState::Migrating
                    || (s.state == SandboxState::Failed
                        && revert_state == SandboxState::Hibernated
                        && s.rsandbox_id.is_some()
                        && s.pending_shutdown.is_none()))
            {
                s.state = revert_state;
                if revert_state == SandboxState::Hibernated { s.assigned_node = None; }
                s.updated_at = Utc::now();
                true
            } else { false }
        };
        if changed { let _ = self.persist_snapshot().await; }
    }

    pub(super) async fn backend_begin_wake(
        &self, sbx_id: &str, req: &StartSandboxRequest, exclude_node: Option<&str>,
        enforce_running_limit: bool, allow_migrating: bool,
    ) -> Result<PgWakeDecision> {
        let has_store = self.store_backend.is_some();
        if let Some(ref pg) = self.pg {
            let expected_digest = if let Ok(sbx) = pg.get_sandbox(sbx_id).await && let Ok(prof) = pg.get_profile(&sbx.profile).await {
                self.peek_cached_image_digest(&prof.image)
            } else { None };
            return pg.begin_wake_tx(sbx_id, req, exclude_node, enforce_running_limit, self.cfg.max_running_sandboxes, allow_migrating, has_store, expected_digest.as_deref()).await;
        }

        let (plan, prev_sbx, prev_node_active) = {
            let mut st = self.state.write().await;
            let sbx = st.sandboxes.get(sbx_id).cloned().ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' not found")))?;
            if sbx.is_warm_provisioning && enforce_running_limit {
                return Err(OrchError::conflict(format!("sandbox '{sbx_id}' is an internal warm-pool placeholder and cannot be started")));
            }
            if !(allow_migrating && sbx.state == SandboxState::Migrating) && matches!(
                sbx.state,
                SandboxState::Provisioning | SandboxState::Hibernating | SandboxState::Stopping
                    | SandboxState::Migrating | SandboxState::Terminating | SandboxState::Terminated | SandboxState::WarmPooled
            ) {
                return Err(OrchError::conflict(format!("sandbox '{sbx_id}' is {:?} and cannot be started", sbx.state)));
            }
            if sbx.pending_shutdown.is_some() { return Err(OrchError::conflict("shutdown pending")); }
            if sbx.state == SandboxState::Running {
                if req.mounts.is_some() { return Err(OrchError::conflict("cannot modify mounts while sandbox is Running; stop or hibernate it first")); }
                return Ok(PgWakeDecision::AlreadyRunning(Box::new(sbx)));
            }
            if enforce_running_limit { self.check_running_limit_locked(&st, Some(sbx_id))?; }
            if sbx.assigned_node.as_ref().and_then(|id| st.nodes.get(id)).is_some_and(|n| !n.capabilities.supports_current_protocol()) {
                return Err(OrchError::conflict("hibernate on the legacy worker before transferring its lease"));
            }
            let profile = st.profiles.get(&sbx.profile).cloned().ok_or_else(|| OrchError::not_found(format!("profile '{}' not found", sbx.profile)))?;
            let mounts = req.mounts.clone().unwrap_or_else(|| sbx.mounts.clone());
            super::check_rw_volume_conflicts(&mounts, st.sandboxes.values(), Some(sbx_id))?;

            let live_counts = st.live_node_counts(Some(sbx_id));
            let (preferred, soft_preferred) = resolve_wake_node_preferences(&sbx, req, has_store)?;
            let cached_digest = self.peek_cached_image_digest(&profile.image);
            let req_cg = profile.limits.required_controllers();
            let require_versioned_blobs = sbx.requires_versioned_blobs
                || sbx.assigned_node.as_ref().or(sbx.last_node.as_ref())
                    .and_then(|id| st.nodes.get(id))
                    .is_some_and(|n| n.capabilities.versioned_object_blobs)
                || sbx.forked_from.as_deref()
                    .and_then(|pid| st.sandboxes.get(pid))
                    .is_some_and(|p| p.requires_versioned_blobs
                        || p.assigned_node.as_ref().or(p.last_node.as_ref())
                            .and_then(|id| st.nodes.get(id))
                            .is_some_and(|n| n.capabilities.versioned_object_blobs));
            let picked = Scheduler::select_node_with_active_counts(&st.nodes, &live_counts, &PlacementRequest {
                sandbox_id: &sbx.id, rsandbox_id: sbx.rsandbox_id.as_deref(), image: &profile.image,
                expected_image_digest: cached_digest.as_deref().or(sbx.image_digest.as_deref()),
                node_selector: &sbx.node_selector, mounts: &mounts, require_linux_exec: req.require_linux_exec,
                require_versioned_blobs,
                require_cgroup_v2: profile.limits.cgroup_mode == rsandbox::config::CgroupMode::Required,
                required_cgroup_controllers: &req_cg, preferred_node: preferred, soft_preferred_node: soft_preferred, exclude_node,
            })?.clone();
            let picked_live = live_counts.get(picked.node_id.as_str()).copied().unwrap_or(0);
            drop(live_counts);

            let new_epoch = sbx.lease_epoch + 1;
            let prev_node_active = st.nodes.get(&picked.node_id).map(|n| n.active_sandboxes);
            let sbx_mut = st.sandboxes.get_mut(sbx_id).unwrap();
            let prev_sbx = sbx_mut.clone();
            (sbx_mut.state, sbx_mut.is_warm_provisioning, sbx_mut.mounts, sbx_mut.lease_epoch) = (SandboxState::Provisioning, !enforce_running_limit, mounts.clone(), new_epoch);
            (sbx_mut.assigned_node, sbx_mut.updated_at, sbx_mut.last_error) = (Some(picked.node_id.clone()), Utc::now(), None);
            let updated_sbx = sbx_mut.clone();
            if let Some(n) = st.nodes.get_mut(&picked.node_id) { n.active_sandboxes = picked_live.saturating_add(1); }
            (PgWakeLeaderPlan { sbx: updated_sbx, profile, chosen_node: picked, new_epoch, mounts }, prev_sbx, prev_node_active)
        };

        if let Err(e) = self.persist_snapshot().await {
            let mut st = self.state.write().await;
            if st.sandboxes.get(sbx_id).is_some_and(|c| c.lease_epoch == plan.new_epoch && c.state == SandboxState::Provisioning) {
                st.sandboxes.insert(sbx_id.to_string(), prev_sbx);
                if let Some(cnt) = prev_node_active && let Some(n) = st.nodes.get_mut(&plan.chosen_node.node_id) { n.active_sandboxes = cnt; }
            }
            return Err(e);
        }
        Ok(PgWakeDecision::Leader(Box::new(plan)))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn backend_complete_wake(
        &self, sbx_id: &str, expected_epoch: u64, chosen_node_id: &str, profile_updated_at: DateTime<Utc>,
        wake_ok: std::result::Result<(String, Option<u64>, Option<String>, bool), OrchError>, target_warm_pool: bool,
    ) -> Result<SandboxInstance> {
        if let Some(ref pg) = self.pg {
            return pg.complete_wake_tx(sbx_id, expected_epoch, chosen_node_id, profile_updated_at, wake_ok, target_warm_pool).await;
        }
        let res = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            match wake_ok {
                Ok((rsandbox_id, sync_rev, image_digest, has_vault_keychain)) => {
                    let node_is_offline = st.nodes.get(chosen_node_id).is_none_or(|n| n.state == NodeState::Offline);
                    let node_uses_versioned = st.nodes.get(chosen_node_id).is_some_and(|n| n.capabilities.versioned_object_blobs);
                    let sbx = st.sandboxes.get_mut(sbx_id).ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' disappeared during wake")))?;
                    if sbx.state != SandboxState::Provisioning || sbx.lease_epoch != expected_epoch {
                        return Err(OrchError::lease_fenced(format!("sandbox '{sbx_id}' wake ownership lost (state={:?}, epoch={} != expected {expected_epoch})", sbx.state, sbx.lease_epoch)));
                    }
                    if node_uses_versioned { sbx.requires_versioned_blobs = true; }
                    if image_digest.is_some() { sbx.image_digest = image_digest; }
                    sbx.has_vault_keychain = has_vault_keychain;
                    sbx.profile_updated_at = Some(profile_updated_at);
                    sbx.rsandbox_id = Some(rsandbox_id);
                    sbx.sync_revision = sync_rev.or(sbx.sync_revision);
                    sbx.is_warm_provisioning = false;
                    sbx.updated_at = now;
                    if node_is_offline {
                        let msg = format!("worker node '{chosen_node_id}' went offline before wake completed");
                        sbx.state = if target_warm_pool { SandboxState::Terminated } else { SandboxState::Failed };
                        sbx.assigned_node = None;
                        sbx.last_error = Some(msg.clone());
                        if target_warm_pool {
                            let sbx_name = sbx.name.clone();
                            st.index_sandbox(sbx_id, sbx_name.as_deref(), SandboxState::Terminated);
                        }
                        Err(OrchError::worker_unavailable(msg))
                    } else {
                        sbx.state = if target_warm_pool { SandboxState::WarmPooled } else { SandboxState::Running };
                        (sbx.assigned_node, sbx.last_node) = (Some(chosen_node_id.to_string()), Some(chosen_node_id.to_string()));
                        (sbx.last_active_at, sbx.last_error) = (now, None);
                        Ok(sbx.clone())
                    }
                }
                Err(err) => {
                    let owned = if let Some(sbx) = st.sandboxes.get_mut(sbx_id)
                        && sbx.state == SandboxState::Provisioning
                        && sbx.lease_epoch == expected_epoch
                    {
                        (sbx.state, sbx.is_warm_provisioning, sbx.last_error, sbx.updated_at) = (SandboxState::Failed, false, Some(err.message.clone()), now);
                        true
                    } else {
                        false
                    };
                    if owned && let Some(n) = st.nodes.get_mut(chosen_node_id) {
                        n.active_sandboxes = n.active_sandboxes.saturating_sub(1);
                    }
                    Err(err)
                }
            }
        };
        match res {
            Ok(out) => { self.persist_snapshot().await?; Ok(out) }
            Err(e) => { let _ = self.persist_snapshot().await; Err(e) }
        }
    }

    pub(super) async fn backend_set_has_vault_keychain(&self, sbx_id: &str, has_vault_keychain: bool) -> Result<()> {
        if let Some(ref pg) = self.pg {
            return pg.set_sandbox_has_vault_keychain(sbx_id, has_vault_keychain).await;
        }
        let changed = {
            let mut st = self.state.write().await;
            if let Some(sbx) = st.sandboxes.get_mut(sbx_id) && sbx.has_vault_keychain != has_vault_keychain {
                sbx.has_vault_keychain = has_vault_keychain;
                true
            } else {
                false
            }
        };
        if changed { self.persist_snapshot().await?; }
        Ok(())
    }

    pub(super) async fn backend_begin_shutdown(
        &self, id_or_name: &str, req: &ShutdownSandboxRequest, expected_state: Option<SandboxState>, idle_only: bool,
    ) -> Result<PgShutdownDecision> {
        if let Some(ref pg) = self.pg { return pg.begin_shutdown_tx(id_or_name, req, expected_state, idle_only).await; }
        let (decision, rollback_opt) = {
            let mut st = self.state.write().await;
            let id = st.resolve_sandbox_id(id_or_name).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
            let s = st.sandboxes.get_mut(&id).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
            let prev = s.clone();
            let dec = apply_begin_shutdown(s, req, expected_state, idle_only, Utc::now())?;
            let rb = matches!(dec, PgShutdownDecision::Proceed(_)).then_some((id, prev, s.state));
            (dec, rb)
        };
        if let Some((id, prev_sbx, target_state)) = rollback_opt && let Err(e) = self.persist_snapshot().await {
            let mut st = self.state.write().await;
            if st.sandboxes.get(&id).is_some_and(|s| s.state == target_state) { st.sandboxes.insert(id, prev_sbx); }
            return Err(e);
        }
        Ok(decision)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn backend_complete_shutdown(
        &self, sbx_id: &str, mode: ShutdownMode, expected_epoch: u64, expected_shutdown_gen: u64,
        target_node_id: Option<&str>, new_rev: Option<u64>, err_opt: Option<&OrchError>, into_migrating: bool,
    ) -> Result<SandboxInstance> {
        if let Some(ref pg) = self.pg {
            return pg.complete_shutdown_tx(sbx_id, mode, expected_epoch, expected_shutdown_gen, new_rev, err_opt, into_migrating).await;
        }
        let expected_state = shutdown_transitional_state(mode);
        let out = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            let s = st.sandboxes.get_mut(sbx_id).ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' disappeared during shutdown")))?;
            if s.state != expected_state || s.lease_epoch != expected_epoch || s.shutdown_generation != expected_shutdown_gen {
                return Err(OrchError::lease_fenced(format!(
                    "shutdown transition ownership lost for sandbox '{sbx_id}' (state={:?}, epoch={}, expected_epoch={expected_epoch}, gen={}, expected_gen={expected_shutdown_gen})",
                    s.state, s.lease_epoch, s.shutdown_generation
                )));
            }
            if let Some(err) = err_opt {
                (s.state, s.last_error, s.updated_at) = (SandboxState::Failed, Some(err.message.clone()), now);
                s.clone()
            } else {
                apply_complete_shutdown_ok(s, mode, new_rev, into_migrating, now);
                let final_sbx = s.clone();
                if mode == ShutdownMode::Destroy { st.index_sandbox(sbx_id, final_sbx.name.as_deref(), SandboxState::Terminated); }
                if let Some(nid) = target_node_id && matches!(mode, ShutdownMode::Hibernate | ShutdownMode::Destroy)
                    && let Some(n) = st.nodes.get_mut(nid) { n.active_sandboxes = n.active_sandboxes.saturating_sub(1); }
                final_sbx
            }
        };
        self.persist_snapshot().await?;
        Ok(out)
    }

    pub(super) async fn backend_metrics_counts(&self) -> Result<PgMetricsCounts> {
        if let Some(ref pg) = self.pg { return pg.metrics_counts().await; }
        let st = self.state.read().await;
        let (mut running, mut hibernated, mut warm, mut total) = (0, 0, 0, 0);
        for s in st.sandboxes.values().filter(|s| !s.is_warm_provisioning) {
            match s.state {
                SandboxState::WarmPooled => warm += 1,
                SandboxState::Terminated => {}
                SandboxState::Running => { total += 1; running += 1; }
                SandboxState::Hibernated => { total += 1; hibernated += 1; }
                _ => total += 1,
            }
        }
        Ok(PgMetricsCounts {
            nodes_total: st.nodes.len(), nodes_ready: st.nodes.values().filter(|n| n.state == NodeState::Ready).count(),
            sandboxes_total: total, sandboxes_running: running, sandboxes_hibernated: hibernated,
            sandboxes_warm_pooled: warm, sandbox_types_total: st.types.len(), active_controllers: 1,
        })
    }

    pub(super) async fn backend_reconcile_housekeeping(&self) -> Result<()> {
        let embedded_id = self.local_worker.as_ref().map(|w| w.cfg.node_id.as_str());
        if let Some(ref pg) = self.pg {
            let fences = pg.reconcile_housekeeping_tx(self.cfg.node_timeout_secs, self.store_backend.is_some(), embedded_id).await?;
            self.write_remote_fences_best_effort(fences, "controller:housekeeping-fence").await;
            return Ok(());
        }
        let (need_persist, fences_to_write) = {
            let mut st = self.state.write().await;
            let now = Utc::now();
            let day_cutoff = now - ChronoDuration::seconds(24 * 3600);
            let mut dirty = self.state_dirty.swap(false, Ordering::AcqRel) || StateStore::prune_expired_idempotency(&mut st, 24 * 3600) > 0;
            let before_sbx = st.sandboxes.len();
            st.sandboxes.retain(|_, s| !(s.state == SandboxState::Terminated && s.updated_at < day_cutoff));
            dirty |= st.sandboxes.len() != before_sbx;

            let stale_cutoff = now - ChronoDuration::seconds(300);
            let mut terminated_indices: Vec<(String, Option<String>)> = Vec::new();
            let mut stale_warm_ids: Vec<String> = Vec::new();
            let mut fences_to_write: Vec<(String, u64)> = Vec::new();
            for sbx in st.sandboxes.values_mut() {
                let is_stale_trans = (sbx.state == SandboxState::Created && sbx.is_warm_provisioning)
                    || matches!(sbx.state, SandboxState::Provisioning | SandboxState::Migrating | SandboxState::Hibernating | SandboxState::Stopping | SandboxState::Terminating);
                if is_stale_trans && sbx.updated_at < stale_cutoff {
                    if sbx.is_warm_provisioning {
                        stale_warm_ids.push(sbx.id.clone());
                        terminated_indices.push((sbx.id.clone(), sbx.name.clone()));
                    } else {
                        if let Some(ref rid) = sbx.rsandbox_id {
                            sbx.lease_epoch = sbx.lease_epoch.saturating_add(1);
                            fences_to_write.push((rid.clone(), sbx.lease_epoch));
                        }
                        (sbx.state, sbx.last_error) = (SandboxState::Failed, Some("transitional operation timed out during reconcile housekeeping".into()));
                    }
                    (sbx.is_warm_provisioning, sbx.updated_at, dirty) = (false, now, true);
                }
            }
            for id in stale_warm_ids {
                st.sandboxes.remove(&id);
            }

            let timeout = ChronoDuration::seconds(self.cfg.node_timeout_secs.clamp(1, MAX_IDLE_TTL_SECS) as i64);
            let mut offline_nodes = HashSet::new();
            for node in st.nodes.values_mut() {
                if embedded_id == Some(node.node_id.as_str()) { continue; }
                if node.state != NodeState::Offline && now - node.last_heartbeat_at > timeout {
                    if node.state == NodeState::Draining {
                        node.cordoned = true;
                    }
                    (node.state, node.active_sandboxes, dirty) = (NodeState::Offline, 0, true);
                }
                if node.state == NodeState::Offline && node.capabilities.supports_current_protocol() { offline_nodes.insert(node.node_id.clone()); }
            }
            if !offline_nodes.is_empty() {
                let has_store = self.store_backend.is_some();
                for sbx in st.sandboxes.values_mut() {
                    if sbx.assigned_node.as_deref().is_some_and(|n| offline_nodes.contains(n))
                        && is_offline_node_evacuatable(sbx)
                    {
                        if apply_offline_node_sandbox(sbx, has_store, now) { terminated_indices.push((sbx.id.clone(), sbx.name.clone())); }
                        if let Some(ref rid) = sbx.rsandbox_id {
                            fences_to_write.push((rid.clone(), sbx.lease_epoch));
                        }
                        dirty = true;
                    }
                }
            }
            for (id, name) in terminated_indices { st.index_sandbox(&id, name.as_deref(), SandboxState::Terminated); }
            (dirty, fences_to_write)
        };
        if need_persist { let _ = self.persist_snapshot().await; }
        self.write_remote_fences_best_effort(fences_to_write, "controller:housekeeping-fence").await;
        Ok(())
    }

    pub(super) async fn backend_list_pending_shutdowns(&self) -> Result<Vec<(String, ShutdownSandboxRequest)>> {
        if let Some(ref pg) = self.pg { return pg.list_pending_shutdowns().await; }
        Ok(self.state.read().await.sandboxes.values()
            .filter(|s| s.state == SandboxState::Failed)
            .filter_map(|s| s.pending_shutdown.clone().map(|req| (s.id.clone(), req))).collect())
    }

    pub(super) async fn backend_list_idle_expired(&self) -> Result<Vec<String>> {
        if let Some(ref pg) = self.pg { return pg.list_idle_expired_sandboxes().await; }
        let now = Utc::now();
        Ok(self.state.read().await.sandboxes.values()
            .filter(|s| s.state == SandboxState::Running && s.idle_ttl_secs > 0 && now - s.last_active_at >= ChronoDuration::seconds(s.idle_ttl_secs.min(MAX_IDLE_TTL_SECS) as i64))
            .map(|s| s.id.clone()).collect())
    }

    pub(super) async fn backend_list_warm_pooled(&self) -> Result<Vec<SandboxInstance>> {
        if let Some(ref pg) = self.pg { return pg.list_warm_pooled_sandboxes().await; }
        Ok(self.state.read().await.sandboxes.values().filter(|s| s.state == SandboxState::WarmPooled).cloned().collect())
    }

    pub(super) async fn backend_compute_warm_deficits(&self) -> Result<Vec<(SandboxProfile, usize)>> {
        if let Some(ref pg) = self.pg { return pg.compute_warm_deficits().await; }
        let st = self.state.read().await;
        if !st.nodes.values().any(|n| n.state == NodeState::Ready) { return Ok(Vec::new()); }
        let mut counts: HashMap<&str, usize> = HashMap::new();
        for s in st.sandboxes.values().filter(|s| s.state == SandboxState::WarmPooled || s.is_warm_provisioning) {
            *counts.entry(s.profile.as_str()).or_insert(0) += 1;
        }
        Ok(st.profiles.values().filter_map(|p| {
            let cur = counts.get(p.name.as_str()).copied().unwrap_or(0);
            (p.min_warm_pool > cur).then(|| (p.clone(), p.min_warm_pool - cur))
        }).collect())
    }

    pub(super) fn check_running_limit_locked(&self, st: &ClusterState, exclude_id: Option<&str>) -> Result<()> {
        let Some(limit) = self.cfg.max_running_sandboxes else { return Ok(()) };
        let active = st.sandboxes.values().filter(|s| {
            exclude_id != Some(s.id.as_str()) && !s.is_warm_provisioning
                && matches!(s.state, SandboxState::Running | SandboxState::Provisioning | SandboxState::Migrating)
        }).count();
        if active >= limit {
            return Err(OrchError::too_many_requests(format!("controller max_running_sandboxes limit reached ({active}/{limit} active; hibernated sandboxes excluded)")));
        }
        Ok(())
    }
}
