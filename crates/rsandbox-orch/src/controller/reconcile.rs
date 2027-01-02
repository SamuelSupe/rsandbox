use super::{ControllerEngine, lock_sync};
use crate::error::{OrchError, Result};
use crate::model::{
    NodeRecord, NodeState, SandboxInstance, SandboxProfile, SandboxState, ShutdownMode,
    ShutdownSandboxRequest, StartSandboxRequest, WorkerShutdownRpcRequest, WorkerWakeRequest,
};
use crate::pg_store::PgShutdownDecision;
use futures_util::stream::{self, StreamExt};
use rsandbox::storage::object_store::ObjectStore;
use rsandbox::storage::object_store::sync::SyncEngine;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const IMAGE_DIGEST_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_IMAGE_DIGEST_CACHE_ENTRIES: usize = 4096;
const HA_HEARTBEAT_DEBOUNCE: Duration = Duration::from_millis(400);
const MAX_WARM_PROVISIONS_PER_TICK: usize = 16;

async fn delete_remote_sandbox_async(store: &Arc<dyn ObjectStore>, rsbx_id: &str) -> Result<()> {
    let (st_c, rid) = (Arc::clone(store), rsbx_id.to_string());
    tokio::task::spawn_blocking(move || SyncEngine::delete_remote_sandbox(&rid, None, st_c.as_ref()))
        .await.map_err(|e| OrchError::internal(format!("delete join: {e}")))??;
    Ok(())
}

async fn cached_fetch<K: Eq + Hash, V: Clone, Fut: std::future::Future<Output = V>>(
    cache: &mut HashMap<K, V>, key: K, fetch: impl FnOnce() -> Fut,
) -> V {
    if let Some(v) = cache.get(&key) { return v.clone(); }
    let v = fetch().await;
    cache.insert(key, v.clone());
    v
}

impl ControllerEngine {
    pub async fn restore_standalone_slots(&self) -> Result<()> {
        let Some(worker) = &self.local_worker else { return Ok(()) };
        let (running, warm) = (self.try_list_sandboxes().await?, self.backend_list_warm_pooled().await?);
        stream::iter(running.into_iter().chain(warm).filter(|sbx| {
            matches!(sbx.state, SandboxState::Running | SandboxState::WarmPooled)
                && sbx.assigned_node.as_deref() == Some(worker.cfg.node_id.as_str())
                && sbx.rsandbox_id.is_some()
        })).for_each_concurrent(8, |sbx| async move {
            let res = async {
                let profile = self.get_profile(&sbx.profile).await?;
                let kek_b64 = self.resolve_kek_from_profile(&profile).await?;
                worker.restore_slot(WorkerWakeRequest {
                    sandbox_id: sbx.id.clone(), rsandbox_id: sbx.rsandbox_id, profile,
                    lease_epoch: sbx.lease_epoch, mounts: sbx.mounts, env: sbx.env, kek_b64,
                }).await
            }.await;
            if let Err(error) = res { tracing::warn!(sandbox_id = %sbx.id, %error, "standalone slot restore failed"); }
        }).await;
        // Send initial standalone worker heartbeat AFTER restoring slots so surviving
        // Running/WarmPooled leases are never falsely reaped on startup.
        let hb = worker.snapshot_heartbeat_request().await;
        let (reported, sent_at) = (hb.held_leases.clone(), Instant::now());
        if let Ok(resp) = self.heartbeat_node(hb).await {
            worker.record_controller_ack(sent_at, &reported, &resp.valid_leases).await;
            *self.last_local_hb.lock().await = Some(Instant::now());
        }
        Ok(())
    }

    pub async fn shutdown_sandbox(self: &Arc<Self>, id_or_name: &str, req: ShutdownSandboxRequest) -> Result<SandboxInstance> {
        self.shutdown_if_state(id_or_name, req, None, false, false, true).await
    }

    pub async fn delete_sandbox(self: &Arc<Self>, id_or_name: &str, keep_remote: bool) -> Result<SandboxInstance> {
        self.shutdown_sandbox(id_or_name, ShutdownSandboxRequest { mode: ShutdownMode::Destroy, grace_ms: 2_000, keep_remote }).await
    }

    /// Cancellation-safe shutdown transition executed inside a detached task once transitional state is committed.
    pub(super) async fn shutdown_if_state(
        self: &Arc<Self>, id_or_name: &str, req: ShutdownSandboxRequest,
        expected_state: Option<SandboxState>, idle_only: bool, into_migrating: bool, emit_metric: bool,
    ) -> Result<SandboxInstance> {
        let mode_label = match req.mode { ShutdownMode::Hibernate => "hibernate", ShutdownMode::Stop => "stop", ShutdownMode::Destroy => "destroy" };
        let record_m = move |ok: bool| {
            if emit_metric { crate::telemetry::record_shutdown(mode_label, if ok { "ok" } else { "error" }); }
        };
        if req.mode == ShutdownMode::Hibernate && self.store_backend.is_none() {
            record_m(false);
            return Err(OrchError::bad_request("hibernate requires a configured object store (--store-url); use mode='stop' instead"));
        }

        let sbx = match self.backend_begin_shutdown(id_or_name, &req, expected_state, idle_only).await {
            Ok(PgShutdownDecision::AlreadyDone(done)) => {
                if matches!(req.mode, ShutdownMode::Hibernate | ShutdownMode::Destroy) {
                    self.redactor_cache.invalidate_sandbox(&done.id);
                }
                crate::telemetry::record_span_context(Some(&done.id), done.assigned_node.as_deref(), Some(done.lease_epoch));
                record_m(true);
                return Ok(done);
            }
            Ok(PgShutdownDecision::Proceed(cur)) => cur,
            Err(e) => { record_m(false); return Err(e); }
        };

        let ctrl = Arc::clone(self);
        let handle = crate::telemetry::spawn_traced(async move {
            crate::telemetry::record_span_context(Some(&sbx.id), sbx.assigned_node.as_deref(), Some(sbx.lease_epoch));
            if let Some(ref pg) = ctrl.pg { let _ = pg.flush_touches().await; }
            let (target_node_id, rsbx_id_opt) = (sbx.assigned_node.clone(), sbx.rsandbox_id.clone());

            let performed: Result<Option<u64>> = async {
                let mut new_rev = sbx.sync_revision;
                if let (Some(nid), Some(rsbx_id)) = (target_node_id.as_deref(), rsbx_id_opt.as_deref()) {
                    let node_opt = ctrl.backend_get_node(nid).await?;
                    let node_offline = node_opt.as_ref().is_none_or(|n| n.state == NodeState::Offline);
                    if req.mode == ShutdownMode::Destroy && node_offline {
                        if !req.keep_remote && let Some(store) = &ctrl.store_backend { delete_remote_sandbox_async(store, rsbx_id).await?; }
                    } else if node_offline {
                        if req.mode == ShutdownMode::Hibernate && ctrl.store_backend.is_some() {
                            if !node_opt.as_ref().is_some_and(|n| n.capabilities.supports_current_protocol()) {
                                return Err(OrchError::conflict(format!(
                                    "cannot evacuate sandbox '{}' from offline legacy worker '{nid}' without shutdown acknowledgement",
                                    sbx.id
                                )));
                            }
                            tracing::warn!(sandbox_id = %sbx.id, node_id = %nid, "evacuating hibernate shutdown on already-offline node without worker RPC");
                        } else {
                            return Err(OrchError::worker_unavailable(format!("shutdown target node '{nid}' is offline")));
                        }
                    } else {
                        let node = node_opt.ok_or_else(|| OrchError::worker_unavailable("shutdown target has not registered"))?;
                        let kek_b64 = ctrl.resolve_kek_for_profile(&sbx.profile).await?;
                        let resp = ctrl.transport_for_node(&node).shutdown(WorkerShutdownRpcRequest {
                            mounts: sbx.mounts.clone(), sandbox_id: sbx.id.clone(), rsandbox_id: rsbx_id.to_string(),
                            lease_epoch: sbx.lease_epoch, mode: req.mode, grace_ms: req.grace_ms, keep_remote: req.keep_remote, kek_b64,
                        }).await?;
                        new_rev = resp.sync_revision.or(new_rev);
                    }
                } else if req.mode == ShutdownMode::Destroy && !req.keep_remote && let (Some(store), Some(rsbx_id)) = (&ctrl.store_backend, &rsbx_id_opt) {
                    delete_remote_sandbox_async(store, rsbx_id).await?;
                } else if req.mode == ShutdownMode::Hibernate {
                    return Err(OrchError::conflict("no assigned worker to acknowledge the checkpoint"));
                }
                Ok(new_rev)
            }.await;

            match performed {
                Ok(new_rev) => match ctrl.backend_complete_shutdown(&sbx.id, req.mode, sbx.lease_epoch, sbx.shutdown_generation, target_node_id.as_deref(), new_rev, None, into_migrating).await {
                    Ok(final_sbx) => {
                        if matches!(req.mode, ShutdownMode::Hibernate | ShutdownMode::Destroy) {
                            ctrl.redactor_cache.invalidate_sandbox(&sbx.id);
                        }
                        if emit_metric {
                            crate::telemetry::record_shutdown(mode_label, "ok");
                            tracing::info!(
                                sandbox_id = %final_sbx.id, node_id = final_sbx.assigned_node.as_deref().unwrap_or(""),
                                lease_epoch = final_sbx.lease_epoch, mode = mode_label, state = ?final_sbx.state, "sandbox shutdown completed"
                            );
                        }
                        ctrl.audit("sandbox.shutdown", Some(&sbx.id), target_node_id.as_deref(), format!("mode={:?}, state={:?}", req.mode, final_sbx.state));
                        Ok(final_sbx)
                    }
                    Err(e) => { record_m(false); Err(e) }
                },
                Err(e) => {
                    let _ = ctrl.backend_complete_shutdown(&sbx.id, req.mode, sbx.lease_epoch, sbx.shutdown_generation, target_node_id.as_deref(), None, Some(&e), false).await;
                    record_m(false);
                    Err(e)
                }
            }
        });
        handle.await.map_err(|e| OrchError::internal(format!("shutdown task join error: {e}")))?
    }

    // ---------------- Background Reconciler ----------------

    /// Lightweight heartbeat & HA leader-lease renewal tick (debounced to 400ms).
    pub async fn run_ha_heartbeat_tick(self: &Arc<Self>) -> bool {
        if let Some(ref lw) = self.local_worker {
            let mut last_hb = self.last_local_hb.lock().await;
            if last_hb.is_none_or(|t| t.elapsed() >= HA_HEARTBEAT_DEBOUNCE) {
                let hb = lw.snapshot_heartbeat_request().await;
                let (reported, sent_at) = (hb.held_leases.clone(), Instant::now());
                if let Ok(resp) = self.heartbeat_node(hb).await {
                    lw.record_controller_ack(sent_at, &reported, &resp.valid_leases).await;
                    *last_hb = Some(Instant::now());
                }
            }
        }
        if let Some(ref pg) = self.pg {
            let mut last = self.last_ha_tick.lock().await;
            if pg.is_reconcile_leader() && last.is_some_and(|t| t.elapsed() < HA_HEARTBEAT_DEBOUNCE) { return true; }
            let hb_ok = pg.heartbeat_controller().await
                .inspect_err(|e| tracing::warn!(controller_id = %pg.controller_id, error = %e, "PostgreSQL controller HA heartbeat failed")).is_ok();
            let (leader_ok, won) = match pg.try_acquire_or_renew_leader("reconciler", pg.lease_ttl_secs).await {
                Ok(w) => (true, w),
                Err(e) => { tracing::warn!(controller_id = %pg.controller_id, error = %e, "PostgreSQL reconciler leader lease renewal failed"); (false, false) }
            };
            if hb_ok && leader_ok { *last = Some(Instant::now()); }
            return won;
        }
        true
    }

    async fn reconcile_stale_warm_pool(self: &Arc<Self>, pool: Vec<SandboxInstance>) {
        if pool.is_empty() { return; }
        let (mut prof_cache, mut remote_cache, mut node_cache, mut stale_ids) = (
            HashMap::<String, Option<SandboxProfile>>::new(), HashMap::<String, Option<String>>::new(),
            HashMap::<String, Option<NodeRecord>>::new(), Vec::new(),
        );
        for slot in pool {
            let Some(profile) = cached_fetch(&mut prof_cache, slot.profile.clone(), || async { self.get_profile(&slot.profile).await.ok() }).await else { continue };
            let remote_digest = cached_fetch(&mut remote_cache, profile.image.clone(), || async { self.published_image_digest(&profile.image).await.ok().flatten() }).await;
            let local_digest = match slot.assigned_node.as_deref() {
                Some(nid) => cached_fetch(&mut node_cache, nid.to_string(), || async { self.backend_get_node(nid).await.ok().flatten() }).await
                    .and_then(|n| n.image_digests.get(&profile.image).cloned()),
                None => None,
            };
            if slot.profile_updated_at != Some(profile.updated_at)
                || remote_digest.or(local_digest).as_ref().is_some_and(|d| slot.image_digest.as_ref() != Some(d))
            {
                stale_ids.push(slot.id);
            }
        }
        if !stale_ids.is_empty() {
            let ctrl_ref = Arc::clone(self);
            stream::iter(stale_ids).for_each_concurrent(4, move |slot_id| {
                let ctrl = Arc::clone(&ctrl_ref);
                async move {
                    let req = ShutdownSandboxRequest { mode: ShutdownMode::Destroy, keep_remote: false, grace_ms: 0 };
                    let _ = ctrl.shutdown_if_state(&slot_id, req, Some(SandboxState::WarmPooled), false, false, false).await;
                }
            }).await;
        }
    }

    pub async fn run_reconcile_tick(self: &Arc<Self>) {
        self.redactor_cache.prune_expired();
        if *self.shutdown_tx.borrow() || !self.run_ha_heartbeat_tick().await || *self.shutdown_tx.borrow() { return; }
        if let Some(ref pg) = self.pg { let _ = pg.flush_touches().await; }
        let _ = self.backend_reconcile_housekeeping().await;
        if *self.shutdown_tx.borrow() { return; }

        if let Ok(interrupted) = self.backend_list_pending_shutdowns().await {
            let ctrl_ref = Arc::clone(self);
            stream::iter(interrupted).for_each_concurrent(4, move |(id, intent)| {
                let ctrl = Arc::clone(&ctrl_ref);
                async move {
                    if *ctrl.shutdown_tx.borrow() { return; }
                    if let Err(e) = ctrl.shutdown_if_state(&id, intent, None, false, false, false).await {
                        tracing::debug!(sandbox_id = %id, error = %e, "background pending-shutdown retry deferred");
                    }
                }
            }).await;
        }
        if *self.shutdown_tx.borrow() { return; }

        if let Ok(idle_candidates) = self.backend_list_idle_expired().await {
            let ctrl_ref = Arc::clone(self);
            stream::iter(idle_candidates).for_each_concurrent(4, move |sbx_id| {
                let ctrl = Arc::clone(&ctrl_ref);
                async move {
                    let mode = if ctrl.store_backend.is_some() { ShutdownMode::Hibernate } else { ShutdownMode::Stop };
                    let req = ShutdownSandboxRequest { mode, grace_ms: 3_000, keep_remote: false };
                    match ctrl.shutdown_if_state(&sbx_id, req, Some(SandboxState::Running), true, false, false).await {
                        Ok(_) => {
                            ctrl.metric_auto_hibernations.fetch_add(1, Ordering::Relaxed);
                            crate::telemetry::record_auto_hibernate("ok");
                            tracing::info!(sandbox_id = %sbx_id, mode = ?mode, "auto-hibernated idle sandbox");
                        }
                        Err(e) if e.code != crate::error::OrchErrorCode::Conflict => {
                            crate::telemetry::record_auto_hibernate("error");
                            tracing::warn!(sandbox_id = %sbx_id, mode = ?mode, error = %e, "auto-hibernation failed");
                        }
                        Err(_) => {}
                    }
                }
            }).await;
        }

        if let Ok(pool) = self.backend_list_warm_pooled().await { self.reconcile_stale_warm_pool(pool).await; }
        if let Ok(warm_deficits) = self.backend_compute_warm_deficits().await {
            let mut budget = MAX_WARM_PROVISIONS_PER_TICK;
            for (prof, needed) in warm_deficits {
                if budget == 0 { break; }
                let count = needed.min(budget);
                budget -= count;
                let (prof_arc, exhausted, ctrl_ref) = (Arc::new(prof), Arc::new(AtomicBool::new(false)), Arc::clone(self));
                stream::iter(0..count).for_each_concurrent(4, |_| {
                    let (ctrl, prof_c, exh) = (Arc::clone(&ctrl_ref), Arc::clone(&prof_arc), Arc::clone(&exhausted));
                    async move {
                        if !exh.load(Ordering::Acquire) && let Err(e) = ctrl.provision_warm_sandbox(&prof_c).await
                            && e.code == crate::error::OrchErrorCode::NoCapacity { exh.store(true, Ordering::Release); }
                    }
                }).await;
            }
        }
    }

    pub(super) async fn published_image_digest(&self, name: &str) -> Result<Option<String>> {
        let Some(store) = self.store_backend.clone() else { return Ok(None) };
        if let Some((cached, ts)) = lock_sync(&self.image_digest_cache).get(name).cloned() && ts.elapsed() < IMAGE_DIGEST_CACHE_TTL {
            return Ok(cached);
        }
        let key = format!("images/{name}/manifest.json");
        let digest = tokio::task::spawn_blocking(move || -> Result<_> {
            Ok(store.get(&key)?.map(|raw| serde_json::from_slice::<rsandbox::image::ImageManifest>(&raw)).transpose()?.and_then(|m| m.digest))
        }).await.map_err(|e| OrchError::internal(format!("image lookup: {e}")))??;
        let mut cache = lock_sync(&self.image_digest_cache);
        if cache.len() >= MAX_IMAGE_DIGEST_CACHE_ENTRIES {
            cache.retain(|_, (_, ts)| ts.elapsed() < IMAGE_DIGEST_CACHE_TTL);
            if cache.len() >= MAX_IMAGE_DIGEST_CACHE_ENTRIES { cache.clear(); }
        }
        cache.insert(name.to_string(), (digest.clone(), Instant::now()));
        Ok(digest)
    }

    pub(super) fn peek_cached_image_digest(&self, name: &str) -> Option<String> {
        lock_sync(&self.image_digest_cache).get(name).and_then(|(c, ts)| (ts.elapsed() < IMAGE_DIGEST_CACHE_TTL).then(|| c.clone()).flatten())
    }

    pub(super) fn invalidate_image_digest_cache(&self, name: &str) {
        lock_sync(&self.image_digest_cache).remove(name);
    }

    async fn provision_warm_sandbox(self: &Arc<Self>, prof: &SandboxProfile) -> Result<()> {
        let id = self.next_sandbox_id();
        let (tx, rx) = tokio::sync::watch::channel(None);
        lock_sync(&self.in_flight_wakes).insert(id.clone(), rx);
        let wake_guard = super::singleflight::InFlightWakeGuard::new(
            Arc::clone(self), id.clone(), tx, "warm-pool provision task aborted unexpectedly",
        );

        let mut inst = Self::new_sandbox_instance(
            id.clone(), None, prof, None, prof.idle_ttl_secs,
            prof.default_mounts.clone(), prof.env.clone(), prof.node_selector.clone(),
        );
        inst.is_warm_provisioning = true;
        let insert_res = if let Some(ref pg) = self.pg {
            pg.insert_warm_placeholder(&inst).await
        } else {
            self.state.write().await.sandboxes.insert(id.clone(), inst);
            self.persist_snapshot().await
        };
        if let Err(e) = insert_res {
            wake_guard.finish(Err((e.code, e.message.clone())));
            return Err(e);
        }

        match self.drive_wake_leader(&id, StartSandboxRequest::default(), None, false, true, false).await {
            Ok((_, node_opt)) => {
                wake_guard.finish(Ok(node_opt));
                Ok(())
            }
            Err(e) => {
                if let Some(ref pg) = self.pg { pg.delete_sandbox_row(&id).await; }
                else {
                    let removed = {
                        let mut st = self.state.write().await;
                        let can_delete = st.sandboxes.get(&id).is_some_and(|s| {
                            s.is_warm_provisioning || matches!(s.state, SandboxState::Created | SandboxState::Failed)
                        });
                        if can_delete {
                            if let Some(old) = st.sandboxes.remove(&id) {
                                st.index_sandbox(&id, old.name.as_deref(), SandboxState::Terminated);
                            }
                            true
                        } else {
                            false
                        }
                    };
                    if removed { let _ = self.persist_snapshot().await; }
                }
                wake_guard.finish(Err((e.code, e.message.clone())));
                Err(e)
            }
        }
    }
}
