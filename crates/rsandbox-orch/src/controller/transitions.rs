//! Pure state-machine transitions shared by both `local_backend.rs` and `pg_store.rs`
//! so local-state and PostgreSQL HA backends stay 100% semantically identical.

use crate::error::{OrchError, Result};
use crate::model::{
    NodeRecord, NodeState, SandboxInstance, SandboxProfile, SandboxState, ShutdownMode,
    ShutdownSandboxRequest, StartSandboxRequest, WorkerHeartbeatRequest,
};
use crate::pg_store::{DrainTarget, MAX_IDLE_TTL_SECS, PgShutdownDecision};
use chrono::{DateTime, Duration as ChronoDuration, Utc};

pub(crate) fn shutdown_transitional_state(mode: ShutdownMode) -> SandboxState {
    match mode {
        ShutdownMode::Hibernate => SandboxState::Hibernating,
        ShutdownMode::Stop => SandboxState::Stopping,
        ShutdownMode::Destroy => SandboxState::Terminating,
    }
}

pub(crate) fn warm_candidate_matches(
    s: &SandboxInstance,
    node: &NodeRecord,
    profile: &SandboxProfile,
    published_image_digest: Option<&str>,
    require_linux_exec: bool,
) -> bool {
    let expected_digest = published_image_digest
        .or_else(|| node.image_digests.get(&profile.image).map(String::as_str));
    s.state == SandboxState::WarmPooled
        && s.profile == profile.name
        && s.profile_updated_at == Some(profile.updated_at)
        && node.state == NodeState::Ready
        && node.capabilities.supports_current_protocol()
        && s.image_digest.as_deref() == expected_digest
        && (!require_linux_exec || node.capabilities.linux_namespaces)
}

pub(crate) fn apply_warm_claim(
    warm_sbx: &mut SandboxInstance,
    candidate: &SandboxInstance,
    now: DateTime<Utc>,
) {
    warm_sbx.state = SandboxState::Running;
    warm_sbx.is_warm_provisioning = false;
    warm_sbx.name = candidate.name.clone();
    warm_sbx.sandbox_type = candidate.sandbox_type.clone();
    warm_sbx.idle_ttl_secs = candidate.idle_ttl_secs;
    warm_sbx.updated_at = now;
    warm_sbx.last_active_at = now;
}

/// Classifies an assigned sandbox during node drain.
/// Returns `(Option<DrainTarget>, mutated_in_place)`.
pub(crate) fn classify_drain_sandbox(
    s: &mut SandboxInstance,
    has_store: bool,
    now: DateTime<Utc>,
) -> (Option<DrainTarget>, bool) {
    if matches!(s.state, SandboxState::Running | SandboxState::WarmPooled)
        || (s.state == SandboxState::Failed && s.pending_shutdown.is_some())
        || (has_store && s.state == SandboxState::Stopped)
    {
        return (
            Some(DrainTarget {
                sandbox_id: s.id.clone(),
                is_warm: s.state == SandboxState::WarmPooled,
                pending_shutdown: s.pending_shutdown.clone(),
            }),
            false,
        );
    }
    if s.state == SandboxState::Failed && s.pending_shutdown.is_none() {
        if has_store && s.rsandbox_id.is_some() {
            return (
                Some(DrainTarget {
                    sandbox_id: s.id.clone(),
                    is_warm: false,
                    pending_shutdown: None,
                }),
                false,
            );
        }
        s.assigned_node = None;
        s.updated_at = now;
        return (None, true);
    }
    (None, false)
}

pub(crate) fn validate_begin_migrate(s: &SandboxInstance) -> Result<()> {
    if s.pending_shutdown.is_some() {
        return Err(OrchError::conflict("shutdown pending"));
    }
    if !matches!(s.state, SandboxState::Hibernated | SandboxState::Created | SandboxState::Failed) {
        return Err(OrchError::conflict(format!(
            "sandbox '{}' is {:?} and cannot begin migration",
            s.id, s.state
        )));
    }
    Ok(())
}

/// Computes `(preferred_node, soft_preferred_node)` for wake scheduling, enforcing local-only pin
/// for BOTH `Stopped` and `Failed` sandboxes that already have a materialized `rsandbox_id`.
pub(crate) fn resolve_wake_node_preferences<'a>(
    sbx: &'a SandboxInstance,
    req: &'a StartSandboxRequest,
    has_store: bool,
) -> Result<(Option<&'a str>, Option<&'a str>)> {
    let local_only_pinned = matches!(sbx.state, SandboxState::Stopped | SandboxState::Failed)
        && !has_store
        && sbx.rsandbox_id.is_some();
    let pinned_node = if local_only_pinned {
        sbx.assigned_node.as_deref().or(sbx.last_node.as_deref())
    } else {
        None
    };
    if let (Some(pinned), Some(req_target)) = (pinned_node, req.target_node.as_deref())
        && pinned != req_target
    {
        return Err(OrchError::conflict(format!(
            "local-only sandbox '{}' state resides on node '{pinned}' and cannot be started on '{req_target}' without object storage",
            sbx.id
        )));
    }
    let preferred = req.target_node.as_deref().or(pinned_node);
    let soft_preferred = if req.target_node.is_none() && sbx.state == SandboxState::Stopped && !local_only_pinned {
        sbx.assigned_node.as_deref()
    } else {
        None
    };
    Ok((preferred, soft_preferred))
}

pub(crate) fn apply_begin_shutdown(
    cur: &mut SandboxInstance,
    req: &ShutdownSandboxRequest,
    expected_state: Option<SandboxState>,
    idle_only: bool,
    now: DateTime<Utc>,
) -> Result<PgShutdownDecision> {
    if expected_state.is_some_and(|exp| exp != cur.state) {
        return Err(OrchError::conflict("sandbox state changed"));
    }
    if idle_only {
        let ttl = cur.idle_ttl_secs.min(MAX_IDLE_TTL_SECS) as i64;
        if cur.state != SandboxState::Running
            || cur.idle_ttl_secs == 0
            || now - cur.last_active_at < ChronoDuration::seconds(ttl)
        {
            return Err(OrchError::conflict("sandbox became active before idle hibernation"));
        }
    }
    if let Some(pending) = &cur.pending_shutdown
        && (pending.mode != req.mode || pending.keep_remote != req.keep_remote)
        && !(req.mode == ShutdownMode::Destroy && cur.state == SandboxState::Failed)
    {
        return Err(OrchError::conflict("a different shutdown operation is pending"));
    }
    if (cur.state == SandboxState::Hibernated && req.mode == ShutdownMode::Hibernate)
        || (cur.state == SandboxState::Stopped && req.mode == ShutdownMode::Stop)
        || cur.state == SandboxState::Terminated
    {
        return Ok(PgShutdownDecision::AlreadyDone(cur.clone()));
    }
    if req.mode == ShutdownMode::Hibernate && cur.rsandbox_id.is_none() {
        return Err(OrchError::conflict("sandbox has no checkpoint to hibernate"));
    }
    if req.mode == ShutdownMode::Hibernate && cur.assigned_node.is_none() {
        return Err(OrchError::conflict("no assigned worker to acknowledge the checkpoint"));
    }
    if matches!(
        cur.state,
        SandboxState::Hibernating | SandboxState::Stopping | SandboxState::Terminating
            | SandboxState::Provisioning | SandboxState::Migrating
    ) {
        return Err(OrchError::conflict(format!(
            "sandbox '{}' is already in transitional state {:?}",
            cur.id, cur.state
        )));
    }
    cur.shutdown_generation = cur.shutdown_generation.wrapping_add(1);
    let snapshot_before = cur.clone();
    cur.pending_shutdown = Some(req.clone());
    cur.state = shutdown_transitional_state(req.mode);
    cur.updated_at = now;
    Ok(PgShutdownDecision::Proceed(snapshot_before))
}

pub(crate) fn apply_complete_shutdown_ok(
    s: &mut SandboxInstance,
    mode: ShutdownMode,
    new_rev: Option<u64>,
    into_migrating: bool,
    now: DateTime<Utc>,
) {
    s.pending_shutdown = None;
    s.fork_pending_hibernate = false;
    s.last_error = None;
    s.sync_revision = new_rev.or(s.sync_revision);
    s.updated_at = now;
    match mode {
        ShutdownMode::Hibernate if into_migrating => { s.state = SandboxState::Migrating; s.assigned_node = None; }
        ShutdownMode::Hibernate => { s.state = SandboxState::Hibernated; s.assigned_node = None; }
        ShutdownMode::Stop => { s.state = SandboxState::Stopped; }
        ShutdownMode::Destroy => { s.state = SandboxState::Terminated; s.assigned_node = None; }
    }
}

/// Returns `true` if a sandbox assigned to an `Offline` node should be evacuated during
/// housekeeping. Includes `Failed` sandboxes whose `pending_shutdown` is `None` or
/// `Hibernate`/`Stop` (keeping `Failed + Destroy` intact so the reconciler still deletes remote state).
pub(crate) fn is_offline_node_evacuatable(sbx: &SandboxInstance) -> bool {
    matches!(sbx.state, SandboxState::Running | SandboxState::Stopped | SandboxState::WarmPooled)
        || (sbx.state == SandboxState::Failed
            && sbx.pending_shutdown.as_ref().is_none_or(|p| p.mode != ShutdownMode::Destroy))
}

/// Applies offline-node sandbox evacuation transition.
/// Increments `lease_epoch` whenever a remote sandbox exists so the departed worker's old epoch
/// can be fenced in object storage before any other sandbox mounts shared RW volumes.
/// Returns `true` if transitioned to `Terminated`.
pub(crate) fn apply_offline_node_sandbox(
    sbx: &mut SandboxInstance,
    has_store: bool,
    now: DateTime<Utc>,
) -> bool {
    let terminated = sbx.state == SandboxState::WarmPooled;
    if sbx.rsandbox_id.is_some() {
        sbx.lease_epoch = sbx.lease_epoch.saturating_add(1);
    }
    sbx.state = if terminated {
        sbx.fork_pending_hibernate = false;
        SandboxState::Terminated
    } else if has_store && sbx.rsandbox_id.is_some() {
        sbx.fork_pending_hibernate = false;
        SandboxState::Hibernated
    } else {
        SandboxState::Failed
    };
    sbx.pending_shutdown = None;
    sbx.assigned_node = None;
    sbx.updated_at = now;
    terminated
}

/// States for which a worker retains a valid lease across heartbeats (including `Terminating`!).
pub(crate) fn heartbeat_lease_valid_state(sbx: &SandboxInstance) -> bool {
    matches!(
        sbx.state,
        SandboxState::Running | SandboxState::WarmPooled | SandboxState::Provisioning
            | SandboxState::Hibernating | SandboxState::Stopping | SandboxState::Migrating
            | SandboxState::Terminating
    ) || (sbx.state == SandboxState::Failed && sbx.pending_shutdown.is_some())
}

/// Reaps a Running/WarmPooled sandbox missing from a non-skewed worker heartbeat snapshot.
/// Returns `true` if the sandbox was mutated/reaped.
pub(crate) fn maybe_reap_missing_heartbeat_lease(
    sbx: &mut SandboxInstance,
    req: &WorkerHeartbeatRequest,
    has_store: bool,
    now: DateTime<Utc>,
) -> bool {
    let missing_and_unskewed = matches!(sbx.state, SandboxState::Running | SandboxState::WarmPooled)
        && req.observed_at.is_some_and(|at| {
            at <= now + ChronoDuration::seconds(2)
                && at.min(now) - sbx.updated_at >= ChronoDuration::seconds(2)
        })
        && req.held_leases.get(&sbx.id) != Some(&sbx.lease_epoch);
    if !missing_and_unskewed {
        return false;
    }
    if sbx.state == SandboxState::WarmPooled {
        sbx.state = SandboxState::Terminated;
        sbx.assigned_node = None;
    } else if has_store && sbx.rsandbox_id.is_some() {
        sbx.state = SandboxState::Hibernated;
        sbx.assigned_node = None;
    } else {
        sbx.state = SandboxState::Stopped;
    }
    sbx.updated_at = now;
    true
}
