use super::ControllerEngine;
use crate::error::{OrchError, Result};
use crate::model::{
    NodeRecord, NodeState, SandboxInstance, SandboxProfile, SandboxState, ShutdownMode,
    ShutdownSandboxRequest, StartSandboxRequest, WorkerShutdownRpcRequest, WorkerWakeRequest,
};
use crate::pg_store::PgShutdownDecision;
use chrono::Utc;
use futures_util::stream::{self, StreamExt};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const IMAGE_DIGEST_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_IMAGE_DIGEST_CACHE_ENTRIES: usize = 4096;
const HA_HEARTBEAT_DEBOUNCE: Duration = Duration::from_millis(400);
const MAX_WARM_PROVISIONS_PER_TICK: usize = 16;

async fn delete_remote_sandbox_async(store: &Arc<dyn ObjectStore>, rsbx_id: &str) -> Result<()> {
    let st_clone = Arc::clone(store);
    let rid = rsbx_id.to_string();
    tokio::task::spawn_blocking(move || {
        SyncEngine::delete_remote_sandbox(&rid, None, st_clone.as_ref())
    })
    .await
    .map_err(|e| OrchError::internal(format!("delete join: {e}")))??;
    Ok(())
}

impl ControllerEngine {
    pub async fn restore_standalone_slots(&self) -> Result<()> {
        let Some(worker) = &self.local_worker else {
            return Ok(());
        };
        let running = self.try_list_sandboxes().await?;
        let warm = self.backend_list_warm_pooled().await?;

        // Controller state survives the daemon; the embedded Worker's slots do not.
        // Reattach the existing lease before serving exec, checkpoint or direct tickets.
        stream::iter(running.into_iter().chain(warm).filter(|sandbox| {
            matches!(sandbox.state, SandboxState::Running | SandboxState::WarmPooled)
                && sandbox.assigned_node.as_deref() == Some(worker.cfg.node_id.as_str())
                && sandbox.rsandbox_id.is_some()
        }))
        .for_each_concurrent(8, |sandbox| async move {
            let result = async {
                let profile = self.get_profile(&sandbox.profile).await?;
                let kek_b64 = self.resolve_kek_from_profile(&profile)?;
                worker
                    .restore_slot(WorkerWakeRequest {
                        sandbox_id: sandbox.id.clone(),
                        rsandbox_id: sandbox.rsandbox_id,
                        profile,
                        lease_epoch: sandbox.lease_epoch,
                        mounts: sandbox.mounts,
                        env: sandbox.env,
                        kek_b64,
                    })
                    .await
            }
            .await;
            if let Err(error) = result {
                tracing::warn!(sandbox_id = %sandbox.id, %error, "standalone slot restore failed");
            }
        })
        .await;
        Ok(())
    }

    pub async fn shutdown_sandbox(
        self: &Arc<Self>,
        id_or_name: &str,
        req: ShutdownSandboxRequest,
    ) -> Result<SandboxInstance> {
        self.shutdown_if_state(id_or_name, req, None, false, false, true)
            .await
    }

    pub async fn delete_sandbox(
        self: &Arc<Self>,
        id_or_name: &str,
        keep_remote: bool,
    ) -> Result<SandboxInstance> {
        self.shutdown_sandbox(
            id_or_name,
            ShutdownSandboxRequest {
                mode: ShutdownMode::Destroy,
                grace_ms: 2_000,
                keep_remote,
            },
        )
        .await
    }

    /// Cancellation-safe shutdown transition: once state enters `Hibernating`/`Stopping`/`Terminating`,
    /// the worker RPC and final `backend_complete_shutdown` commit run inside a detached Tokio task so
    /// an HTTP client disconnect never strands the sandbox in a transitional state.
    pub(super) async fn shutdown_if_state(
        self: &Arc<Self>,
        id_or_name: &str,
        req: ShutdownSandboxRequest,
        expected_state: Option<SandboxState>,
        idle_only: bool,
        into_migrating: bool,
        emit_shutdown_metric: bool,
    ) -> Result<SandboxInstance> {
        let mode_label = match req.mode {
            ShutdownMode::Hibernate => "hibernate",
            ShutdownMode::Stop => "stop",
            ShutdownMode::Destroy => "destroy",
        };
        if req.mode == ShutdownMode::Hibernate && self.store_backend.is_none() {
            if emit_shutdown_metric {
                crate::telemetry::record_shutdown(mode_label, "error");
            }
            return Err(OrchError::bad_request(
                "hibernate requires a configured object store (--store-url); use mode='stop' instead",
            ));
        }

        let sbx = match self
            .backend_begin_shutdown(id_or_name, &req, expected_state, idle_only)
            .await
        {
            Ok(PgShutdownDecision::AlreadyDone(done)) => {
                crate::telemetry::record_span_context(
                    Some(&done.id),
                    done.assigned_node.as_deref(),
                    Some(done.lease_epoch),
                );
                if emit_shutdown_metric {
                    crate::telemetry::record_shutdown(mode_label, "ok");
                }
                return Ok(done);
            }
            Ok(PgShutdownDecision::Proceed(cur)) => cur,
            Err(e) => {
                if emit_shutdown_metric {
                    crate::telemetry::record_shutdown(mode_label, "error");
                }
                return Err(e);
            }
        };

        let ctrl = Arc::clone(self);
        let handle = crate::telemetry::spawn_traced(async move {
            crate::telemetry::record_span_context(
                Some(&sbx.id),
                sbx.assigned_node.as_deref(),
                Some(sbx.lease_epoch),
            );
            if let Some(ref pg) = ctrl.pg {
                let _ = pg.flush_touches().await;
            }
            let target_node_id = sbx.assigned_node.clone();
            let rsbx_id_opt = sbx.rsandbox_id.clone();

            let performed = async {
                let mut new_rev = sbx.sync_revision;
                if let (Some(nid), Some(rsbx_id)) =
                    (target_node_id.as_deref(), rsbx_id_opt.as_deref())
                {
                    let node_opt = ctrl.backend_get_node(nid).await?;
                    let destroy_offline = req.mode == ShutdownMode::Destroy
                        && node_opt
                            .as_ref()
                            .is_none_or(|n| n.state == NodeState::Offline);

                    if destroy_offline {
                        // Dead/unregistered worker during Destroy: avoid permanent `pending_shutdown`
                        // livelock by deleting remote state directly if `!keep_remote`.
                        if !req.keep_remote
                            && let Some(store) = &ctrl.store_backend
                        {
                            delete_remote_sandbox_async(store, rsbx_id).await?;
                        }
                    } else {
                        let node = node_opt.ok_or_else(|| {
                            OrchError::worker_unavailable("shutdown target has not registered")
                        })?;
                        let kek_b64 = ctrl.resolve_kek_for_profile(&sbx.profile).await?;
                        let transport = ctrl.transport_for_node(&node);
                        let resp = transport
                            .shutdown(WorkerShutdownRpcRequest {
                                mounts: sbx.mounts.clone(),
                                sandbox_id: sbx.id.clone(),
                                rsandbox_id: rsbx_id.to_string(),
                                lease_epoch: sbx.lease_epoch,
                                mode: req.mode,
                                grace_ms: req.grace_ms,
                                keep_remote: req.keep_remote,
                                kek_b64,
                            })
                            .await?;
                        new_rev = resp.sync_revision.or(new_rev);
                    }
                } else if req.mode == ShutdownMode::Destroy
                    && !req.keep_remote
                    && let (Some(store), Some(rsbx_id)) = (&ctrl.store_backend, &rsbx_id_opt)
                {
                    delete_remote_sandbox_async(store, rsbx_id).await?;
                } else if req.mode == ShutdownMode::Hibernate {
                    return Err(OrchError::conflict(
                        "no assigned worker to acknowledge the checkpoint",
                    ));
                }
                Ok::<_, OrchError>(new_rev)
            }
            .await;

            match performed {
                Ok(new_rev) => {
                    let final_res = ctrl
                        .backend_complete_shutdown(
                            &sbx.id,
                            req.mode,
                            target_node_id.as_deref(),
                            new_rev,
                            None,
                            into_migrating,
                        )
                        .await;
                    match final_res {
                        Ok(final_sbx) => {
                            if emit_shutdown_metric {
                                crate::telemetry::record_shutdown(mode_label, "ok");
                                tracing::info!(
                                    sandbox_id = %final_sbx.id,
                                    node_id = final_sbx.assigned_node.as_deref().unwrap_or(""),
                                    lease_epoch = final_sbx.lease_epoch,
                                    mode = mode_label,
                                    state = ?final_sbx.state,
                                    "sandbox shutdown completed"
                                );
                            }
                            ctrl.audit(
                                "sandbox.shutdown",
                                Some(&sbx.id),
                                target_node_id.as_deref(),
                                format!("mode={:?}, state={:?}", req.mode, final_sbx.state),
                            );
                            Ok(final_sbx)
                        }
                        Err(e) => {
                            if emit_shutdown_metric {
                                crate::telemetry::record_shutdown(mode_label, "error");
                            }
                            Err(e)
                        }
                    }
                }
                Err(e) => {
                    let _ = ctrl
                        .backend_complete_shutdown(
                            &sbx.id,
                            req.mode,
                            target_node_id.as_deref(),
                            None,
                            Some(&e),
                            false,
                        )
                        .await;
                    if emit_shutdown_metric {
                        crate::telemetry::record_shutdown(mode_label, "error");
                    }
                    Err(e)
                }
            }
        });

        handle
            .await
            .map_err(|e| OrchError::internal(format!("shutdown task join error: {e}")))?
    }

    // ---------------- Background Reconciler ----------------

    /// Lightweight heartbeat & HA leader-lease renewal tick (ZERO slow Worker/S3 RPCs).
    /// Run on its own fast background loop so slow reconciliation I/O can never starve HA leases.
    /// Debounces duplicate PG heartbeats within 400ms when leadership is already held.
    pub async fn run_ha_heartbeat_tick(self: &Arc<Self>) -> bool {
        if let Some(ref lw) = self.local_worker {
            let mut last_hb = self.last_local_hb.lock().await;
            if last_hb.is_none_or(|t| t.elapsed() >= HA_HEARTBEAT_DEBOUNCE) {
                let hb = lw.snapshot_heartbeat_request().await;
                let reported = hb.held_leases.clone();
                let sent_at = Instant::now();
                if let Ok(resp) = self.heartbeat_node(hb).await {
                    lw.record_controller_ack(sent_at, &reported, &resp.valid_leases)
                        .await;
                    *last_hb = Some(Instant::now());
                }
            }
        }
        if let Some(ref pg) = self.pg {
            let mut last = self.last_ha_tick.lock().await;
            if pg.is_reconcile_leader()
                && last.is_some_and(|t| t.elapsed() < HA_HEARTBEAT_DEBOUNCE)
            {
                return true;
            }
            let hb_ok = match pg.heartbeat_controller().await {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!(
                        controller_id = %pg.controller_id,
                        error = %e,
                        "PostgreSQL controller HA heartbeat failed"
                    );
                    false
                }
            };
            let (leader_ok, won) = match pg
                .try_acquire_or_renew_leader("reconciler", pg.lease_ttl_secs)
                .await
            {
                Ok(w) => (true, w),
                Err(e) => {
                    tracing::warn!(
                        controller_id = %pg.controller_id,
                        error = %e,
                        "PostgreSQL reconciler leader lease renewal failed"
                    );
                    (false, false)
                }
            };
            // Only advance debounce timestamp when both HA operations succeeded so transient PG
            // errors retry immediately on the next tick instead of sitting debounced.
            if hb_ok && leader_ok {
                *last = Some(Instant::now());
            }
            return won;
        }
        true
    }

    async fn reconcile_stale_warm_pool(self: &Arc<Self>, pool: Vec<SandboxInstance>) {
        if pool.is_empty() {
            return;
        }
        let mut profile_cache: HashMap<String, Option<SandboxProfile>> = HashMap::new();
        let mut remote_digest_cache: HashMap<String, Option<Option<String>>> = HashMap::new();
        let mut node_cache: HashMap<String, Option<NodeRecord>> = HashMap::new();
        let mut stale_ids = Vec::new();

        for slot in pool {
            let prof_opt = if let Some(cached) = profile_cache.get(&slot.profile) {
                cached.clone()
            } else {
                let fetched = self.get_profile(&slot.profile).await.ok();
                profile_cache.insert(slot.profile.clone(), fetched.clone());
                fetched
            };
            let Some(profile) = prof_opt else {
                continue;
            };
            // Treat transient object-store errors as unknown remote digest so stale-profile
            // warm slots are still evicted based on `profile.updated_at`.
            let remote_digest = if let Some(cached) = remote_digest_cache.get(&profile.image) {
                cached.clone().flatten()
            } else {
                let fetched = self.published_image_digest(&profile.image).await.ok();
                remote_digest_cache.insert(profile.image.clone(), fetched.clone());
                fetched.flatten()
            };
            let local_digest = match slot.assigned_node.as_deref() {
                Some(nid) => {
                    let node_opt = if let Some(cached) = node_cache.get(nid) {
                        cached.clone()
                    } else {
                        let fetched = self.backend_get_node(nid).await.ok().flatten();
                        node_cache.insert(nid.to_string(), fetched.clone());
                        fetched
                    };
                    node_opt.and_then(|n| n.image_digests.get(&profile.image).cloned())
                }
                None => None,
            };
            if slot.profile_updated_at != Some(profile.updated_at)
                || remote_digest
                    .or(local_digest)
                    .as_ref()
                    .is_some_and(|d| slot.image_digest.as_ref() != Some(d))
            {
                stale_ids.push(slot.id);
            }
        }

        if !stale_ids.is_empty() {
            let ctrl_ref = Arc::clone(self);
            stream::iter(stale_ids)
                .for_each_concurrent(4, move |slot_id| {
                    let ctrl = Arc::clone(&ctrl_ref);
                    async move {
                        let _ = ctrl
                            .shutdown_if_state(
                                &slot_id,
                                ShutdownSandboxRequest {
                                    mode: ShutdownMode::Destroy,
                                    keep_remote: false,
                                    grace_ms: 0,
                                },
                                Some(SandboxState::WarmPooled),
                                false,
                                false,
                                false,
                            )
                            .await;
                    }
                })
                .await;
        }
    }

    pub async fn run_reconcile_tick(self: &Arc<Self>) {
        if *self.shutdown_tx.borrow() {
            return;
        }
        let is_leader = self.run_ha_heartbeat_tick().await;
        if !is_leader || *self.shutdown_tx.borrow() {
            return;
        }

        if let Some(ref pg) = self.pg {
            let _ = pg.flush_touches().await;
        }

        let _ = self.backend_reconcile_housekeeping().await;
        if *self.shutdown_tx.borrow() {
            return;
        }

        // 1) Retry interrupted/failed pending shutdowns with bounded concurrency (suppressing
        //    duplicate error metrics/audit spam on background retries).
        if let Ok(interrupted) = self.backend_list_pending_shutdowns().await {
            let ctrl_ref = Arc::clone(self);
            stream::iter(interrupted)
                .for_each_concurrent(4, move |(id, intent)| {
                    let ctrl = Arc::clone(&ctrl_ref);
                    async move {
                        if *ctrl.shutdown_tx.borrow() {
                            return;
                        }
                        if let Err(e) = ctrl
                            .shutdown_if_state(&id, intent, None, false, false, false)
                            .await
                        {
                            tracing::debug!(
                                sandbox_id = %id,
                                error = %e,
                                "background pending-shutdown retry deferred"
                            );
                        }
                    }
                })
                .await;
        }
        if *self.shutdown_tx.borrow() {
            return;
        }

        // 2) Idle TTL auto-hibernation (or stop if no object store) with atomic in-lock re-check
        if let Ok(idle_candidates) = self.backend_list_idle_expired().await {
            let ctrl_ref = Arc::clone(self);
            stream::iter(idle_candidates)
                .for_each_concurrent(4, move |sbx_id| {
                    let ctrl = Arc::clone(&ctrl_ref);
                    async move {
                        let mode = if ctrl.store_backend.is_some() {
                            ShutdownMode::Hibernate
                        } else {
                            ShutdownMode::Stop
                        };
                        match ctrl
                            .shutdown_if_state(
                                &sbx_id,
                                ShutdownSandboxRequest {
                                    mode,
                                    grace_ms: 3_000,
                                    keep_remote: false,
                                },
                                Some(SandboxState::Running),
                                true,
                                false,
                                false,
                            )
                            .await
                        {
                            Ok(_) => {
                                ctrl.metric_auto_hibernations.fetch_add(1, Ordering::Relaxed);
                                crate::telemetry::record_auto_hibernate("ok");
                                tracing::info!(
                                    sandbox_id = %sbx_id,
                                    mode = ?mode,
                                    "auto-hibernated idle sandbox"
                                );
                            }
                            Err(e) if e.code != crate::error::OrchErrorCode::Conflict => {
                                crate::telemetry::record_auto_hibernate("error");
                                tracing::warn!(
                                    sandbox_id = %sbx_id,
                                    mode = ?mode,
                                    error = %e,
                                    "auto-hibernation failed"
                                );
                            }
                            Err(_) => {}
                        }
                    }
                })
                .await;
        }

        // 3) Reconcile stale warm-pool instances & replenish deficits with bounded concurrency
        if let Ok(pool) = self.backend_list_warm_pooled().await {
            self.reconcile_stale_warm_pool(pool).await;
        }
        if let Ok(warm_deficits) = self.backend_compute_warm_deficits().await {
            let mut budget = MAX_WARM_PROVISIONS_PER_TICK;
            for (prof, needed) in warm_deficits {
                if budget == 0 {
                    break;
                }
                let count = needed.min(budget);
                budget -= count;
                let prof_arc = Arc::new(prof);
                let exhausted = Arc::new(std::sync::atomic::AtomicBool::new(false));
                let ctrl_ref = Arc::clone(self);
                stream::iter(0..count)
                    .for_each_concurrent(4, |_| {
                        let ctrl = Arc::clone(&ctrl_ref);
                        let prof_c = Arc::clone(&prof_arc);
                        let exh = Arc::clone(&exhausted);
                        async move {
                            if exh.load(Ordering::Acquire) {
                                return;
                            }
                            if let Err(e) = ctrl.provision_warm_sandbox(&prof_c).await
                                && e.code == crate::error::OrchErrorCode::NoCapacity
                            {
                                exh.store(true, Ordering::Release);
                            }
                        }
                    })
                    .await;
            }
        }
    }

    pub(super) async fn published_image_digest(&self, name: &str) -> Result<Option<String>> {
        let Some(store) = self.store_backend.clone() else {
            return Ok(None);
        };
        if let Some((cached, fetched_at)) = self
            .image_digest_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
            && fetched_at.elapsed() < IMAGE_DIGEST_CACHE_TTL
        {
            return Ok(cached);
        }
        let key = format!("images/{name}/manifest.json");
        let digest = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok(store
                .get(&key)?
                .map(|raw| serde_json::from_slice::<rsandbox::image::ImageManifest>(&raw))
                .transpose()?
                .and_then(|m| m.digest))
        })
        .await
        .map_err(|e| OrchError::internal(format!("image lookup: {e}")))??;
        {
            let mut cache = self
                .image_digest_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.len() >= MAX_IMAGE_DIGEST_CACHE_ENTRIES {
                cache.retain(|_, (_, ts)| ts.elapsed() < IMAGE_DIGEST_CACHE_TTL);
                if cache.len() >= MAX_IMAGE_DIGEST_CACHE_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(name.to_string(), (digest.clone(), Instant::now()));
        }
        Ok(digest)
    }

    pub(super) fn peek_cached_image_digest(&self, name: &str) -> Option<String> {
        self.image_digest_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .and_then(|(cached, fetched_at)| {
                (fetched_at.elapsed() < IMAGE_DIGEST_CACHE_TTL)
                    .then(|| cached.clone())
                    .flatten()
            })
    }

    pub(super) fn invalidate_image_digest_cache(&self, name: &str) {
        self.image_digest_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }

    async fn provision_warm_sandbox(self: &Arc<Self>, prof: &SandboxProfile) -> Result<()> {
        let id = self.next_sandbox_id();
        let now = Utc::now();
        let inst = SandboxInstance {
            pending_shutdown: None,
            is_warm_provisioning: true,
            profile_updated_at: Some(prof.updated_at),
            image_digest: None,
            id: id.clone(),
            name: None,
            profile: prof.name.clone(),
            sandbox_type: None,
            state: SandboxState::Created,
            rsandbox_id: None,
            assigned_node: None,
            last_node: None,
            lease_epoch: 0,
            sync_revision: None,
            encrypted: prof.encrypted,
            sync_strategy: prof.sync_strategy,
            idle_ttl_secs: prof.idle_ttl_secs,
            mounts: prof.default_mounts.clone(),
            env: prof.env.clone(),
            node_selector: prof.node_selector.clone(),
            created_at: now,
            updated_at: now,
            last_active_at: now,
            last_error: None,
            forked_from: None,
            forked_from_snapshot: None,
        };

        if let Some(ref pg) = self.pg {
            pg.insert_warm_placeholder(&inst).await?;
        } else {
            {
                let mut st = self.state.write().await;
                st.sandboxes.insert(id.clone(), inst);
            }
            self.persist_snapshot().await?;
        }

        let wake_res = self
            .drive_wake_leader(
                &id,
                StartSandboxRequest {
                    mounts: None,
                    target_node: None,
                    require_linux_exec: false,
                },
                None,
                false,
                true,
                false,
            )
            .await;
        match wake_res {
            Ok(_) => Ok(()),
            Err(e) => {
                if let Some(ref pg) = self.pg {
                    pg.delete_sandbox_row(&id).await;
                } else {
                    {
                        let mut st = self.state.write().await;
                        st.sandboxes.remove(&id);
                    }
                    let _ = self.persist_snapshot().await;
                }
                Err(e)
            }
        }
    }
}
