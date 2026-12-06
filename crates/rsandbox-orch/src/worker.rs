use crate::error::{OrchError, Result};
use crate::model::{
    ActiveExecInfo, ExecRequest, ExecResponse, ExecStreamEvent, NodeCapabilities, SandboxProfile,
    ServiceInfo, ServiceLogsResponse, ServiceStatus, SessionExecResponse, SessionInfo,
    SessionStatus, SessionStreamEvent, ShutdownMode, SyncStrategy, VolumeKind, VolumeMountRequest,
    WorkerCheckpointRpcRequest, WorkerCheckpointRpcResponse, WorkerDbRpcRequest,
    WorkerExecRpcRequest, WorkerForkRpcRequest, WorkerFsRpcRequest, WorkerHeartbeatRequest,
    WorkerKeychainRpcRequest, WorkerKillExecRpcRequest, WorkerNetEventsRpcRequest,
    WorkerServiceListRpcRequest, WorkerServiceLogsRpcRequest, WorkerServiceStartRpcRequest,
    WorkerServiceStopRpcRequest, WorkerSessionControlRpcRequest, WorkerSessionCreateRpcRequest,
    WorkerSessionExecRpcRequest, WorkerSessionListRpcRequest, WorkerShutdownRpcRequest,
    WorkerShutdownRpcResponse, WorkerSnapshotRpcRequest, WorkerWakeRequest, WorkerWakeResponse,
};
#[cfg(target_os = "linux")]
use crate::model::SessionKind;
use crate::session_mgr::{
    DEFAULT_SESSION_EVAL_TIMEOUT_MS, DEFAULT_SESSION_MAX_OUTPUT_BYTES,
    MAX_SESSION_EVAL_TIMEOUT_MS, MAX_SESSION_MAX_OUTPUT_BYTES, ManagedServiceHandle,
    PersistentSessionHandle, collect_attached_images,
};
#[cfg(target_os = "linux")]
use crate::session_mgr::{
    DEFAULT_SESSION_IDLE_TIMEOUT_SECS, MAX_SERVICES_PER_SANDBOX, MAX_SESSION_IDLE_TIMEOUT_SECS,
    MAX_SESSIONS_PER_SANDBOX, NODE_REPL_DRIVER, PYTHON_REPL_DRIVER, RingLogBuffer, ServiceState,
    SessionIo, SessionMeta, await_session_ready, compile_service_ready_regex, spawn_line_reader,
    spawn_managed_service_supervisor,
};
use crate::volume::{VolumeManager, is_nested_mount_target};
use base64::Engine;
use chrono::{DateTime, Utc};
use futures_util::stream::{self, StreamExt};
use rsandbox::cli::CreateArgs;
use rsandbox::config::{
    AppContext, CgroupMode, DataMountSpec, ExecResourceUsage, SyncMode, validate_data_mount_target,
};
use rsandbox::crypto::Kek;
use rsandbox::error::{ErrorCode as CoreErrorCode, SandboxError};
use rsandbox::runtime::SandboxManager;
use rsandbox::runtime::linux::cgroup::{WorkerCgroupManager, kill_cgroup_dir};
use rsandbox::storage::object_store::{ObjectStore, build_object_store, parse_object_store_config};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{Mutex, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock, mpsc};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone)]
pub struct WorkerStoreConfig {
    pub store_url: String,
    pub s3_endpoint: Option<String>,
    pub s3_region: String,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    pub s3_path_style: bool,
}

#[derive(Debug, Clone)]
pub struct WorkerConfig {
    pub node_id: String,
    pub rsandbox_bin: PathBuf,
    pub home_dir: PathBuf,
    pub store: Option<WorkerStoreConfig>,
    pub max_sandboxes: usize,
    pub cache_budget_bytes: u64,
    pub allowed_host_mount_roots: Vec<PathBuf>,
    pub labels: BTreeMap<String, String>,
    pub lease_ttl_secs: u64,
    pub cgroup_root: Option<PathBuf>,
    pub cgroup_mode: CgroupMode,
}

fn effective_cgroup_mode(worker_mode: CgroupMode, profile_mode: CgroupMode) -> CgroupMode {
    match worker_mode {
        // Host operator `--cgroup-mode required` cannot be weakened by a profile setting `off`/`auto`.
        CgroupMode::Required => CgroupMode::Required,
        CgroupMode::Off => match profile_mode {
            CgroupMode::Required => CgroupMode::Required,
            _ => CgroupMode::Off,
        },
        CgroupMode::Auto => profile_mode,
    }
}

fn cgroup_mode_cli_arg(mode: CgroupMode) -> &'static str {
    match mode {
        CgroupMode::Auto => "auto",
        CgroupMode::Required => "required",
        CgroupMode::Off => "off",
    }
}

struct RunningExec {
    info: ActiveExecInfo,
    pid: u32,
    cgroup_leaf: Option<PathBuf>,
}

struct LocalSandboxSlot {
    sandbox_id: String,
    rsandbox_id: String,
    lease_epoch: u64,
    mount_holder_key: String,
    profile: SandboxProfile,
    mount_requests: Vec<VolumeMountRequest>,
    pending_volumes: Vec<VolumeMountRequest>,
    resolved_mounts: Vec<DataMountSpec>,
    dirty: bool,
    closing: Arc<AtomicBool>,
    last_active_at: DateTime<Utc>,
    last_checkpoint_at: Instant,
    kek_b64: Option<Zeroizing<String>>,
    /// Per-sandbox concurrency gate: shared read for parallel unencrypted exec, exclusive write for encrypted exec / checkpoint / shutdown.
    op_lock: Arc<RwLock<()>>,
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    sessions: Arc<Mutex<HashMap<String, Arc<PersistentSessionHandle>>>>,
    services: Arc<Mutex<HashMap<String, Arc<ManagedServiceHandle>>>>,
}

impl LocalSandboxSlot {
    fn checkpoint_mounts(&self) -> Vec<VolumeMountRequest> {
        let mut mounts = self.mount_requests.clone();
        mounts.extend(self.pending_volumes.clone());
        mounts
    }
}

/// RAII guard ensuring an active exec entry and its child process group are always cleaned up
/// if a unary/streaming exec future is cancelled mid-flight (client disconnect / timeout).
struct ActiveExecGuard {
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    exec_id: String,
    pid: Option<u32>,
    cgroup_leaf: Option<PathBuf>,
    armed: bool,
}

impl ActiveExecGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ActiveExecGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Some(ref leaf) = self.cgroup_leaf {
                kill_cgroup_dir(leaf);
            }
            if let Some(pid) = self.pid {
                kill_process_group(pid, true);
            }
            let map = Arc::clone(&self.active_execs);
            let id = self.exec_id.clone();
            if let Ok(mut guard) = map.try_lock() {
                guard.remove(&id);
            } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    map.lock().await.remove(&id);
                });
            }
        }
    }
}

/// RAII guard ensuring a worker-owned per-exec cgroup leaf directory is always cleaned up on
/// early error or future cancellation, and returns collected telemetry on normal completion.
struct ExecLeafGuard {
    mgr: Option<WorkerCgroupManager>,
    leaf: Option<PathBuf>,
}

impl ExecLeafGuard {
    fn new(mgr: Option<WorkerCgroupManager>, leaf: Option<PathBuf>) -> Self {
        Self { mgr, leaf }
    }

    fn leaf_path(&self) -> Option<&Path> {
        self.leaf.as_deref()
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn into_parts(mut self) -> (Option<WorkerCgroupManager>, Option<PathBuf>) {
        (self.mgr.take(), self.leaf.take())
    }

    async fn finish_and_remove(mut self) -> Option<ExecResourceUsage> {
        let (Some(mgr), Some(leaf)) = (self.mgr.take(), self.leaf.take()) else {
            return None;
        };
        tokio::task::spawn_blocking(move || mgr.finish_and_remove_exec_leaf(&leaf))
            .await
            .ok()
    }
}

impl Drop for ExecLeafGuard {
    fn drop(&mut self) {
        if let (Some(mgr), Some(leaf)) = (self.mgr.take(), self.leaf.take()) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = mgr.finish_and_remove_exec_leaf(&leaf);
                });
            } else {
                let _ = mgr.finish_and_remove_exec_leaf(&leaf);
            }
        }
    }
}

/// Active Linux interactive PTY session handle owned by a WebSocket task.
/// Dropping this handle automatically kills any remaining child process group, removes it from
/// `active_execs`, and cleans up its cgroups v2 leaf.
#[cfg(target_os = "linux")]
pub struct PtySessionHandle {
    pub child: tokio::process::Child,
    slot_mtx: Arc<Mutex<LocalSandboxSlot>>,
    lease_epoch: u64,
    write_through: bool,
    sandbox_id: String,
    rsandbox_id: String,
    active_guard: ActiveExecGuard,
    _leaf_guard: ExecLeafGuard,
    _op_read: Option<OwnedRwLockReadGuard<()>>,
    _op_write: Option<OwnedRwLockWriteGuard<()>>,
}

#[cfg(target_os = "linux")]
impl PtySessionHandle {
    pub async fn terminate_and_finish(mut self, worker: &WorkerEngine) -> Option<i32> {
        let exit_code = match tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await
        {
            Ok(Ok(status)) => status.code(),
            _ => {
                if let Some(ref leaf) = self.active_guard.cgroup_leaf {
                    kill_cgroup_dir(leaf);
                }
                if let Some(pid) = self.active_guard.pid {
                    kill_process_group(pid, true);
                }
                let _ = self.child.kill().await;
                self.child.wait().await.ok().and_then(|s| s.code())
            }
        };

        self.active_guard.disarm();
        self.active_guard
            .active_execs
            .lock()
            .await
            .remove(&self.active_guard.exec_id);

        if self.write_through {
            let mounts = self.slot_mtx.lock().await.checkpoint_mounts();
            let _ = worker
                .volumes
                .sync_rw_volumes_inner(
                    &self.sandbox_id,
                    &mounts,
                    worker.store.clone(),
                    Some((&self.rsandbox_id, self.lease_epoch)),
                )
                .await;
        }
        {
            let mut slot = self.slot_mtx.lock().await;
            if slot.lease_epoch == self.lease_epoch {
                slot.last_active_at = Utc::now();
                if !self.write_through {
                    slot.dirty = true;
                }
            }
        }
        let _ = self._leaf_guard.finish_and_remove().await;
        exit_code
    }
}

type OpLockGuards = (
    Option<OwnedRwLockWriteGuard<()>>,
    Option<OwnedRwLockReadGuard<()>>,
);

/// RAII guard releasing RO dataset holders (and handling untouched or dirty per-exec RW
/// volume staging dirs) on early error or future cancellation. Optionally owns the slot's
/// `op_lock` guard so cancellation cleanup finishes BEFORE a subsequent `exec` or `shutdown`
/// can observe the slot.
struct MountsRollbackGuard {
    volumes: Arc<VolumeManager>,
    sandbox_id: String,
    holder_key: String,
    mounts: Vec<VolumeMountRequest>,
    evict_rw_on_drop: bool,
    dirty_slot: Option<Arc<Mutex<LocalSandboxSlot>>>,
    op_guards: Option<OpLockGuards>,
    armed: bool,
}

impl MountsRollbackGuard {
    fn new(
        volumes: Arc<VolumeManager>,
        sandbox_id: String,
        holder_key: String,
        mounts: Vec<VolumeMountRequest>,
        evict_rw_on_drop: bool,
    ) -> Self {
        let armed = !mounts.is_empty();
        Self {
            volumes,
            sandbox_id,
            holder_key,
            mounts,
            evict_rw_on_drop,
            dirty_slot: None,
            op_guards: None,
            armed,
        }
    }

    fn with_op_guards(mut self, guards: OpLockGuards) -> Self {
        self.op_guards = Some(guards);
        self
    }

    /// Transitions from pre-spawn cleanup (evict untouched staging dirs) to post-spawn
    /// cancellation recovery (record RW mounts as pending on the slot so the next
    /// checkpoint/shutdown flushes and evicts them without losing partial writes).
    fn mark_spawned(&mut self, slot_mtx: Arc<Mutex<LocalSandboxSlot>>) {
        self.evict_rw_on_drop = false;
        self.dirty_slot = Some(slot_mtx);
    }

    fn was_spawned(&self) -> bool {
        self.dirty_slot.is_some()
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for MountsRollbackGuard {
    fn drop(&mut self) {
        if self.armed && !self.mounts.is_empty() {
            let vols = Arc::clone(&self.volumes);
            let sbx_id = self.sandbox_id.clone();
            let holder = self.holder_key.clone();
            let mounts = std::mem::take(&mut self.mounts);
            let evict_rw = self.evict_rw_on_drop;
            let dirty_slot = self.dirty_slot.take();
            let op_guards = self.op_guards.take();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _hold_op_lock = op_guards;
                    vols.release_mounts_for_holder(&sbx_id, &holder, &mounts, false)
                        .await;
                    if evict_rw {
                        vols.evict_rw_volume_dirs(&sbx_id, &mounts).await;
                    } else if let Some(slot_mtx) = dirty_slot {
                        let rw_mounts: Vec<VolumeMountRequest> = mounts
                            .into_iter()
                            .filter(|m| m.kind == VolumeKind::ObjectStoreRw)
                            .collect();
                        if !rw_mounts.is_empty() {
                            let mut slot = slot_mtx.lock().await;
                            slot.dirty = true;
                            for m in rw_mounts {
                                if !slot.pending_volumes.contains(&m) {
                                    slot.pending_volumes.push(m);
                                }
                            }
                        }
                    }
                });
            }
        }
    }
}

struct PreparedExec {
    slot_mtx: Arc<Mutex<LocalSandboxSlot>>,
    slot_closing: Arc<AtomicBool>,
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    profile: SandboxProfile,
    all_mounts: Vec<DataMountSpec>,
    kek_owned: Option<Zeroizing<String>>,
    extra_holder_key: String,
    extra_guard: MountsRollbackGuard,
}

async fn drain_op_lock_write(
    op_lock: Arc<RwLock<()>>,
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    grace_ms: u64,
) -> OwnedRwLockWriteGuard<()> {
    let write_fut = op_lock.write_owned();
    tokio::pin!(write_fut);
    let deadline = Instant::now() + Duration::from_millis(grace_ms);
    let mut signaled: HashSet<u32> = HashSet::new();
    loop {
        let running: Vec<(u32, Option<PathBuf>)> = active_execs
            .lock()
            .await
            .values()
            .map(|r| (r.pid, r.cgroup_leaf.clone()))
            .collect();
        if Instant::now() >= deadline {
            for (pid, leaf) in running {
                if let Some(ref lp) = leaf {
                    kill_cgroup_dir(lp);
                }
                kill_process_group(pid, true);
            }
        } else {
            for (pid, _leaf) in running {
                if signaled.insert(pid) {
                    kill_process_group(pid, false);
                }
            }
        }
        tokio::select! {
            biased;
            g = &mut write_fut => return g,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

type TransitionMap = Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>;
type SlotMap = RwLock<HashMap<String, Arc<Mutex<LocalSandboxSlot>>>>;

/// Executes `rsandbox` subprocesses on a node with strict lease-epoch fencing,
/// `--key-fd` zero-disk KEK injection, process-group isolation, Write-Back session caching
/// + background checkpointing, streaming stdio, and LRU dataset caching.
pub struct WorkerEngine {
    pub cfg: WorkerConfig,
    pub capabilities: NodeCapabilities,
    cgroup_mgr: Option<WorkerCgroupManager>,
    store: Option<Arc<dyn ObjectStore>>,
    pub volumes: Arc<VolumeManager>,
    transitions: Arc<TransitionMap>,
    slots: Arc<SlotMap>,
    fenced: AtomicBool,
    last_controller_ack: Mutex<Instant>,
    exec_seq: AtomicU64,
    wake_seq: AtomicU64,
    metrics_enabled: AtomicBool,
}

impl WorkerEngine {
    pub fn new(cfg: WorkerConfig) -> Result<Self> {
        fs::create_dir_all(&cfg.home_dir)?;
        let cgroup_mgr = WorkerCgroupManager::init(
            &cfg.node_id,
            cfg.cgroup_root.as_deref(),
            cfg.cgroup_mode,
        )?;
        let mut capabilities =
            NodeCapabilities::detect_local_with_cgroup_root(cfg.cgroup_root.as_deref());
        if let Some(ref mgr) = cgroup_mgr {
            let cg = mgr.capabilities();
            capabilities.cgroup_v2 = cg.available;
            capabilities.cgroup_controllers = cg.controllers.clone();
        } else if cfg.cgroup_mode == CgroupMode::Off {
            capabilities.cgroup_v2 = false;
            capabilities.cgroup_controllers.clear();
        }

        let store: Option<Arc<dyn ObjectStore>> = if let Some(ref sc) = cfg.store {
            let parsed = parse_object_store_config(
                &sc.store_url,
                sc.s3_endpoint.clone(),
                sc.s3_region.clone(),
                sc.s3_access_key.clone(),
                sc.s3_secret_key.clone(),
                sc.s3_path_style,
            )?;
            let boxed = build_object_store(&parsed)?;
            Some(Arc::from(boxed))
        } else {
            None
        };

        let volumes = Arc::new(VolumeManager::new(
            &cfg.home_dir,
            cfg.allowed_host_mount_roots.clone(),
            cfg.cache_budget_bytes,
        )?);

        Ok(Self {
            cfg,
            capabilities,
            cgroup_mgr,
            store,
            volumes,
            transitions: Arc::new(Mutex::new(HashMap::new())),
            slots: Arc::new(RwLock::new(HashMap::new())),
            fenced: AtomicBool::new(false),
            last_controller_ack: Mutex::new(Instant::now()),
            exec_seq: AtomicU64::new(1),
            wake_seq: AtomicU64::new(1),
            metrics_enabled: AtomicBool::new(crate::telemetry::is_metrics_enabled()),
        })
    }

    pub fn set_metrics_enabled(&self, enabled: bool) {
        self.metrics_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled.load(Ordering::Relaxed)
    }

    pub async fn refresh_prometheus_gauges(&self) {
        let active = self.slots.read().await.len();
        let cache_bytes = self.volumes.cache_used_bytes().await;
        crate::telemetry::refresh_worker_gauges(
            &self.cfg.node_id,
            active,
            cache_bytes,
            self.is_fenced(),
        );
    }

    async fn transition(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        transition_lock(&self.transitions, id).await
    }

    pub fn is_fenced(&self) -> bool {
        self.fenced.load(Ordering::SeqCst)
    }

    /// Marks controller heartbeat success and reconciles authoritative leases,
    /// quarantining any stale local sandboxes BEFORE lifting the self-fence flag.
    ///
    /// `sent_at` must be captured BEFORE the heartbeat RPC is transmitted so a delayed HTTP
    /// response that arrives after `lease_ttl_secs` has already elapsed never falsely clears
    /// self-fencing.
    pub async fn record_controller_ack(
        &self,
        sent_at: Instant,
        reported: &BTreeMap<String, u64>,
        valid: &BTreeMap<String, u64>,
    ) {
        for (id, &epoch) in reported {
            if valid.get(id) != Some(&epoch) {
                self.quarantine_local_slot(id, epoch).await;
            }
        }
        // Update ack timestamp & clear fence atomically under `last_controller_ack` lock
        // so `check_self_fence` cannot race and overwrite a fresh ack!
        let mut ack = self.last_controller_ack.lock().await;
        if sent_at > *ack {
            *ack = sent_at;
        }
        if self.cfg.lease_ttl_secs == 0
            || ack.elapsed() < Duration::from_secs(self.cfg.lease_ttl_secs)
        {
            self.fenced.store(false, Ordering::SeqCst);
        }
    }

    /// Checks whether the worker has lost contact with Controller past `lease_ttl_secs`.
    /// When self-fenced, kills all in-flight exec process groups immediately to guarantee zero split-brain writes!
    pub async fn check_self_fence(&self) -> bool {
        if self.cfg.lease_ttl_secs == 0 {
            return false;
        }
        let newly_fenced = {
            let ack = self.last_controller_ack.lock().await;
            if ack.elapsed() >= Duration::from_secs(self.cfg.lease_ttl_secs) {
                !self.fenced.swap(true, Ordering::SeqCst)
            } else {
                return false;
            }
        };
        if newly_fenced {
            tracing::warn!(
                node_id = %self.cfg.node_id,
                lease_ttl_secs = self.cfg.lease_ttl_secs,
                "worker self-fenced after losing controller heartbeat; killing active execs"
            );
            self.kill_all_active_execs().await;
        }
        true
    }

    /// Unified checkpoint core invoked under exclusive `op_lock.write()`:
    /// ALWAYS re-reads `checkpoint_mounts()` and re-checks fencing AFTER acquiring `op_lock`
    /// so concurrent `pending_volumes` additions can never be missed and then cleared!
    async fn checkpoint_slot_under_lock(
        &self,
        slot_mtx: &Arc<Mutex<LocalSandboxSlot>>,
        expected_epoch: Option<u64>,
        kek_override: Option<&str>,
        nonblocking_lock: bool,
        only_if_dirty: bool,
    ) -> Result<Option<u64>> {
        let op_lock = Arc::clone(&slot_mtx.lock().await.op_lock);
        let _guard = if nonblocking_lock {
            let Ok(g) = op_lock.try_write() else {
                return Ok(None);
            };
            g
        } else {
            op_lock.write().await
        };

        self.ensure_not_fenced()?;

        // Re-snapshot authoritative mounts, epoch, and KEK *after* acquiring exclusive op_lock!
        let (sbx_id, rsbx_id, epoch, mounts, slot_kek, is_enc, slot_sessions, slot_services) = {
            let slot = slot_mtx.lock().await;
            if slot.closing.load(Ordering::Acquire) {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is shutting down on worker '{}'",
                    slot.sandbox_id, self.cfg.node_id
                )));
            }
            if let Some(exp) = expected_epoch
                && slot.lease_epoch != exp
            {
                return Err(OrchError::lease_fenced(format!(
                    "lease epoch mismatch during checkpoint: expected={exp}, worker={}",
                    slot.lease_epoch
                )));
            }
            if only_if_dirty && !slot.dirty {
                return Ok(None);
            }
            (
                slot.sandbox_id.clone(),
                slot.rsandbox_id.clone(),
                slot.lease_epoch,
                slot.checkpoint_mounts(),
                slot.kek_b64.clone(),
                slot.profile.encrypted,
                Arc::clone(&slot.sessions),
                Arc::clone(&slot.services),
            )
        };
        if is_enc {
            flush_slot_encrypted_sessions_and_services(&slot_sessions, &slot_services, None)
                .await?;
        }
        self.verify_same_slot(&sbx_id, slot_mtx, Some(&rsbx_id), epoch)
            .await?;

        let kek = kek_override.or_else(|| slot_kek.as_deref().map(String::as_str));

        self.volumes
            .sync_rw_volumes_inner(
                &sbx_id,
                &mounts,
                self.store.clone(),
                Some((&rsbx_id, epoch)),
            )
            .await?;

        let rev = if self.store.is_some() {
            Some(self.run_rsandbox_sync_push(&rsbx_id, epoch, kek).await?)
        } else {
            None
        };

        let cleared_ephemeral = {
            let mut slot = slot_mtx.lock().await;
            if slot.lease_epoch == epoch {
                let cleared = std::mem::take(&mut slot.pending_volumes);
                slot.dirty = false;
                slot.last_checkpoint_at = Instant::now();
                cleared
            } else {
                Vec::new()
            }
        };
        if !cleared_ephemeral.is_empty() {
            self.volumes
                .evict_rw_volume_dirs(&sbx_id, &cleared_ephemeral)
                .await;
        }
        Ok(rev)
    }

    /// Background Write-Back checkpoint tick: flushes dirty active sandboxes whose
    /// `checkpoint_interval_secs` has elapsed, validating storage-layer `lease_epoch`.
    pub async fn run_checkpoint_tick(&self) {
        if self.is_fenced() || self.store.is_none() {
            return;
        }
        let snapshot: Vec<Arc<Mutex<LocalSandboxSlot>>> = {
            let slots = self.slots.read().await;
            slots.values().cloned().collect()
        };

        stream::iter(snapshot)
            .for_each_concurrent(8, |slot_mtx| async move {
                if self.is_fenced() {
                    return;
                }
                let due = {
                    let slot = slot_mtx.lock().await;
                    let iv = slot.profile.checkpoint_interval_secs;
                    if !slot.closing.load(Ordering::Acquire)
                        && slot.dirty
                        && iv > 0
                        && slot.last_checkpoint_at.elapsed() >= Duration::from_secs(iv)
                    {
                        Some((slot.sandbox_id.clone(), slot.lease_epoch))
                    } else {
                        None
                    }
                };
                if let Some((sbx_id, epoch)) = due {
                    match self
                        .checkpoint_slot_under_lock(&slot_mtx, Some(epoch), None, true, true)
                        .await
                    {
                        Ok(_) => {}
                        Err(e) if e.code == crate::error::OrchErrorCode::LeaseFenced => {
                            // Never quarantine on transient local self-fencing (`self.is_fenced()`),
                            // which would drop uncheckpointed Write-Back state during a brief heartbeat
                            // hiccup; only quarantine when fenced by a newer remote lease epoch.
                            if !self.is_fenced() && !e.message.contains("is self-fenced") {
                                self.quarantine_local_slot(&sbx_id, epoch).await;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                sandbox_id = %sbx_id,
                                node_id = %self.cfg.node_id,
                                lease_epoch = epoch,
                                error = %e,
                                "periodic write-back checkpoint failed"
                            );
                        }
                    }
                }
            })
            .await;
    }

    /// Gracefully terminates active sessions/services and flushes all dirty Write-Back sandboxes
    /// (and their RW volumes) on daemon SIGTERM/SIGINT.
    pub async fn graceful_drain_all(&self) -> Result<()> {
        let snapshot: Vec<Arc<Mutex<LocalSandboxSlot>>> = {
            let slots = self.slots.read().await;
            slots.values().cloned().collect()
        };
        // Always close live sessions/services cleanly first so Stage 1 flushes encrypted tmpfs
        // and removes exec cgroup leaves even when no remote object store is configured.
        stream::iter(snapshot.iter().cloned())
            .for_each_concurrent(8, |slot_mtx| async move {
                let (sessions, services) = {
                    let slot = slot_mtx.lock().await;
                    (Arc::clone(&slot.sessions), Arc::clone(&slot.services))
                };
                close_all_slot_sessions_and_services(&sessions, &services).await;
            })
            .await;

        if self.is_fenced() || self.store.is_none() {
            return Ok(());
        }
        let failures: Vec<String> = stream::iter(snapshot)
            .map(|slot_mtx| async move {
                let (sbx_id, is_dirty) = {
                    let slot = slot_mtx.lock().await;
                    (
                        slot.sandbox_id.clone(),
                        slot.dirty && !slot.closing.load(Ordering::Acquire),
                    )
                };
                if is_dirty
                    && let Err(e) = self
                        .checkpoint_slot_under_lock(&slot_mtx, None, None, false, true)
                        .await
                {
                    return Some(format!("{sbx_id}: {e}"));
                }
                None
            })
            .buffer_unordered(8)
            .filter_map(|opt| async move { opt })
            .collect()
            .await;
        if failures.is_empty() {
            Ok(())
        } else {
            Err(OrchError::internal(failures.join(", ")))
        }
    }

    pub async fn snapshot_heartbeat_request(&self) -> WorkerHeartbeatRequest {
        let observed_at = Utc::now();
        let mut held = BTreeMap::new();
        let mut lease_activity = BTreeMap::new();
        let mut busy_sandboxes = Vec::new();
        let mut cached_set = HashSet::new();
        let mut cached_sandboxes = Vec::new();

        // Snapshot slot handles and immediately release `slots.read()` before locking individual slots.
        let slot_entries: Vec<(String, Arc<Mutex<LocalSandboxSlot>>)> = {
            let slots = self.slots.read().await;
            slots
                .iter()
                .map(|(id, mtx)| (id.clone(), Arc::clone(mtx)))
                .collect()
        };
        for (id, mtx) in slot_entries {
            let (
                epoch,
                last_active,
                rsbx_id,
                active_execs,
                sessions_map,
                services_map,
            ) = {
                let slot = mtx.lock().await;
                (
                    slot.lease_epoch,
                    slot.last_active_at,
                    slot.rsandbox_id.clone(),
                    Arc::clone(&slot.active_execs),
                    Arc::clone(&slot.sessions),
                    Arc::clone(&slot.services),
                )
            };
            held.insert(id.clone(), epoch);
            lease_activity.insert(id.clone(), last_active);
            if cached_set.insert(rsbx_id.clone()) {
                cached_sandboxes.push(rsbx_id);
            }
            // Opportunistically reap idle expired or terminal sessions atomically under one meta lock.
            let mut expired_sessions: Vec<Arc<PersistentSessionHandle>> = Vec::new();
            let mut has_busy_session = false;
            {
                let mut smap = sessions_map.lock().await;
                let mut to_remove = Vec::new();
                for (sid, h) in smap.iter() {
                    if h.try_claim_for_reap().await {
                        to_remove.push(sid.clone());
                    } else if h.meta.lock().await.status == SessionStatus::Busy {
                        has_busy_session = true;
                    }
                }
                for sid in to_remove {
                    if let Some(h) = smap.remove(&sid) {
                        expired_sessions.push(h);
                    }
                }
            }
            for h in expired_sessions {
                tokio::spawn(async move {
                    h.close_gracefully().await;
                });
            }
            let has_running_service = {
                let svcs = services_map.lock().await;
                let mut active_svc = false;
                for h in svcs.values() {
                    let st = h.state.lock().await.status;
                    if matches!(
                        st,
                        ServiceStatus::Starting | ServiceStatus::Ready | ServiceStatus::Running
                    ) {
                        active_svc = true;
                        break;
                    }
                }
                active_svc
            };
            if active_execs
                .try_lock()
                .map_or(true, |active| !active.is_empty())
                || has_busy_session
                || has_running_service
            {
                busy_sandboxes.push(id);
            }
        }

        // Offload filesystem directory scans (`sandboxes/` + single-pass `images/`) off the Tokio runtime.
        let home_dir = self.cfg.home_dir.clone();
        let (disk_sandboxes, images, image_digests) = tokio::task::spawn_blocking(move || {
            let mut disk_sbxs = Vec::new();
            let sb_dir = home_dir.join("sandboxes");
            if let Ok(rd) = fs::read_dir(&sb_dir) {
                for ent in rd.flatten() {
                    if ent.path().join("config.json").is_file()
                        && let Some(name) = ent.file_name().to_str()
                    {
                        disk_sbxs.push(name.to_string());
                    }
                }
            }
            let (imgs, digests) = scan_local_images_and_digests(&home_dir);
            (disk_sbxs, imgs, digests)
        })
        .await
        .unwrap_or_default();

        for name in disk_sandboxes {
            if cached_set.insert(name.clone()) {
                cached_sandboxes.push(name);
            }
        }

        let (cached_datasets, cache_used) = self.volumes.cached_datasets_and_bytes().await;
        let active = held.len();
        WorkerHeartbeatRequest {
            observed_at: Some(observed_at),
            image_digests,
            node_id: self.cfg.node_id.clone(),
            active_sandboxes: active,
            cache_used_bytes: cache_used,
            images,
            cached_sandboxes,
            cached_datasets,
            held_leases: held,
            lease_activity,
            busy_sandboxes,
        }
    }

    pub fn list_local_images(&self) -> Vec<String> {
        scan_local_images_and_digests(&self.cfg.home_dir).0
    }

    pub fn scan_local_images_sync(&self) -> (Vec<String>, BTreeMap<String, String>) {
        scan_local_images_and_digests(&self.cfg.home_dir)
    }

    pub async fn scan_local_images_async(&self) -> (Vec<String>, BTreeMap<String, String>) {
        let home_dir = self.cfg.home_dir.clone();
        tokio::task::spawn_blocking(move || scan_local_images_and_digests(&home_dir))
            .await
            .unwrap_or_default()
    }

    async fn verify_remote_fence(
        &self,
        rsandbox_id: &str,
        expected_epoch: u64,
        context: &'static str,
    ) -> Result<()> {
        let Some(store) = self.store.as_ref() else {
            return Ok(());
        };
        let st_clone = Arc::clone(store);
        let rid_clone = rsandbox_id.to_string();
        let node_id = self.cfg.node_id.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let owner = rsandbox::storage::object_store::sync::SyncEngine::read_fence(
                &rid_clone,
                st_clone.as_ref(),
            )?;
            if let Some(owner) = owner
                && (owner.lease_epoch != expected_epoch || owner.node_id != node_id)
            {
                return Err(OrchError::lease_fenced(format!(
                    "worker no longer owns lease for {context}: expected=({node_id}, {expected_epoch}), remote=({}, {})",
                    owner.node_id, owner.lease_epoch
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| OrchError::internal(format!("{context} fence join error: {e}")))?
    }

    /// Wakes or creates a sandbox on this Worker, hydrates `/workspace` from object storage
    /// if needed, prepares all mounted data volumes, and installs the active lease slot.
    pub async fn wake(&self, req: WorkerWakeRequest) -> Result<WorkerWakeResponse> {
        self.wake_inner(req, false).await
    }

    pub(crate) async fn restore_slot(&self, req: WorkerWakeRequest) -> Result<WorkerWakeResponse> {
        self.wake_inner(req, true).await
    }

    async fn wake_inner(
        &self,
        req: WorkerWakeRequest,
        restore_existing_lease: bool,
    ) -> Result<WorkerWakeResponse> {
        self.ensure_not_fenced()?;

        // Validate profile limits, cgroup policy, and identifier BEFORE touching any existing slot
        // so invalid/unsupported requests never drain or disrupt an already-running sandbox.
        req.profile.limits.validate()?;
        let eff_cg_mode = effective_cgroup_mode(self.cfg.cgroup_mode, req.profile.limits.cgroup_mode);
        if eff_cg_mode == CgroupMode::Required && self.cgroup_mgr.is_none() {
            return Err(OrchError::internal(format!(
                "worker '{}' cannot enforce cgroups v2 (required by policy) for sandbox '{}'",
                self.cfg.node_id, req.sandbox_id
            )));
        }
        if let Some(ref existing_rsbx) = req.rsandbox_id {
            rsandbox::image::validate_identifier(existing_rsbx, "rsandbox ID")?;
        }

        let _transition = self.transition(&req.sandbox_id).await;
        let mut supersede_slot: Option<Arc<Mutex<LocalSandboxSlot>>> = None;
        // Check existing slot epoch fence (drop `self.slots.read()` BEFORE awaiting slot lock or blocking I/O).
        let existing_opt = self.slots.read().await.get(&req.sandbox_id).cloned();
        if let Some(existing) = existing_opt {
            let slot = existing.lock().await;
            if req.lease_epoch < slot.lease_epoch {
                return Err(OrchError::lease_fenced(format!(
                    "stale wake epoch {} < local epoch {} for sandbox '{}'",
                    req.lease_epoch, slot.lease_epoch, req.sandbox_id
                )));
            }
            if req.lease_epoch == slot.lease_epoch {
                // Idempotent same-epoch retry: NEVER run `sync pull --force` over a live
                // Write-Back slot (which would wipe uncheckpointed local workspace edits!).
                if slot.closing.load(Ordering::Acquire) {
                    return Err(OrchError::conflict(format!(
                        "sandbox '{}' is closing on worker '{}'",
                        req.sandbox_id, self.cfg.node_id
                    )));
                }
                let rid_matches = req
                    .rsandbox_id
                    .as_deref()
                    .is_none_or(|rid| rid == slot.rsandbox_id);
                if !rid_matches {
                    return Err(OrchError::lease_fenced(format!(
                        "duplicate wake epoch {} with mismatched rsandbox_id for sandbox '{}'",
                        req.lease_epoch, req.sandbox_id
                    )));
                }
                if slot.mount_requests != req.mounts {
                    return Err(OrchError::conflict(format!(
                        "cannot modify mounts for already-loaded sandbox '{}' under same epoch {}",
                        req.sandbox_id, req.lease_epoch
                    )));
                }
                let rsandbox_id = slot.rsandbox_id.clone();
                drop(slot);
                let cfg_path = self
                    .cfg
                    .home_dir
                    .join("sandboxes")
                    .join(&rsandbox_id)
                    .join("config.json");
                let image_digest = tokio::task::spawn_blocking(move || {
                    fs::read(&cfg_path)
                        .ok()
                        .and_then(|raw| {
                            serde_json::from_slice::<rsandbox::config::SandboxConfig>(&raw).ok()
                        })
                        .and_then(|c| c.image_digest)
                })
                .await
                .unwrap_or(None);
                return Ok(WorkerWakeResponse {
                    image_digest,
                    rsandbox_id,
                    sync_revision: None,
                    hydrated_from_remote: false,
                });
            }
            supersede_slot = Some(Arc::clone(&existing));
        }

        // Verify remote storage fence BEFORE draining or removing any superseded local slot
        // so a delayed/stale wake RPC can never disrupt or strand the current slot.
        if let Some(ref existing_rsbx) = req.rsandbox_id {
            self.verify_remote_fence(existing_rsbx, req.lease_epoch, "wake")
                .await?;
        }

        // Strictly higher lease_epoch supersedes the old slot: stop admitting new ops, drain
        // active execs, detach the superseded slot immediately from `self.slots`, and release its
        // RO dataset pins so a later hydration failure never strands a `closing = true` zombie.
        if let Some(old_mtx) = supersede_slot {
            let (op_lock, active_execs, old_sessions, old_services, prev_holder, prev_mounts) = {
                let slot = old_mtx.lock().await;
                slot.closing.store(true, Ordering::SeqCst);
                (
                    Arc::clone(&slot.op_lock),
                    Arc::clone(&slot.active_execs),
                    Arc::clone(&slot.sessions),
                    Arc::clone(&slot.services),
                    slot.mount_holder_key.clone(),
                    slot.mount_requests.clone(),
                )
            };
            close_all_slot_sessions_and_services(&old_sessions, &old_services).await;
            let _exclusive = drain_op_lock_write(op_lock, active_execs, 150).await;
            {
                let mut slots = self.slots.write().await;
                if slots
                    .get(&req.sandbox_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &old_mtx))
                {
                    slots.remove(&req.sandbox_id);
                }
            }
            self.volumes
                .release_mounts_for_holder(&req.sandbox_id, &prev_holder, &prev_mounts, false)
                .await;
        }

        struct SandboxCgroupGuard {
            inner: Option<(WorkerCgroupManager, Arc<TransitionMap>, Arc<SlotMap>, String)>,
        }
        impl Drop for SandboxCgroupGuard {
            fn drop(&mut self) {
                if let Some((mgr, transitions, slots, sid)) = self.inner.take() {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(remove_sandbox_cgroup_if_unloaded(
                            mgr,
                            transitions,
                            slots,
                            sid,
                        ));
                    } else {
                        mgr.remove_sandbox(&sid);
                    }
                }
            }
        }
        let mut sbx_cg_guard = SandboxCgroupGuard { inner: None };
        if let Some(ref mgr) = self.cgroup_mgr
            && eff_cg_mode != CgroupMode::Off
        {
            let m = mgr.clone();
            let sid = req.sandbox_id.clone();
            let limits = req.profile.limits.clone();
            tokio::task::spawn_blocking(move || m.prepare_sandbox(&sid, &limits, eff_cg_mode))
                .await
                .map_err(|e| OrchError::internal(format!("cgroup prepare join error: {e}")))??;
            sbx_cg_guard.inner = Some((
                mgr.clone(),
                Arc::clone(&self.transitions),
                Arc::clone(&self.slots),
                req.sandbox_id.clone(),
            ));
        }

        let wake_res: Result<WorkerWakeResponse> = async {
            let wake_seq = self.wake_seq.fetch_add(1, Ordering::Relaxed);
            let mount_holder_key = format!("{}:ep:{}:{wake_seq}", req.sandbox_id, req.lease_epoch);
            let resolved_mounts = self
                .volumes
                .prepare_mounts_for_lease(
                    &req.sandbox_id,
                    &mount_holder_key,
                    req.profile.encrypted,
                    &req.mounts,
                    self.store.clone(),
                    restore_existing_lease,
                )
                .await?;
            let mut wake_mounts_guard = MountsRollbackGuard::new(
                Arc::clone(&self.volumes),
                req.sandbox_id.clone(),
                mount_holder_key.clone(),
                req.mounts.clone(),
                req.rsandbox_id.is_none(),
            );

            let mut fresh_sbx_guard = DirCleanupGuard(None);

            let (rsandbox_id, mut sync_rev, hydrated) = if let Some(ref existing_rsbx) = req.rsandbox_id
            {
                let local_cfg = self
                    .cfg
                    .home_dir
                    .join("sandboxes")
                    .join(existing_rsbx)
                    .join("config.json");
                if self.store.is_some() {
                    let rev = self
                        .run_rsandbox_sync_pull(
                            existing_rsbx,
                            !restore_existing_lease,
                            req.kek_b64.as_deref(),
                        )
                        .await?;
                    (existing_rsbx.clone(), rev, true)
                } else if tokio::task::spawn_blocking(move || local_cfg.is_file())
                    .await
                    .unwrap_or(false)
                {
                    (existing_rsbx.clone(), None, false)
                } else {
                    return Err(OrchError::not_found(format!(
                        "rsandbox '{existing_rsbx}' not present locally and no object store configured"
                    )));
                }
            } else {
                let (new_id, rev) = self
                    .run_rsandbox_create(&req.profile, &req.env, req.kek_b64.as_deref())
                    .await?;
                fresh_sbx_guard.0 = Some(self.cfg.home_dir.join("sandboxes").join(&new_id));
                let final_rev = if let Some(store) = &self.store {
                    let store = Arc::clone(store);
                    let rid = new_id.clone();
                    let nid = self.cfg.node_id.clone();
                    let epoch = req.lease_epoch;
                    tokio::task::spawn_blocking(move || {
                        rsandbox::storage::object_store::sync::SyncEngine::write_fence(
                            &rid,
                            &nid,
                            epoch,
                            store.as_ref(),
                        )
                    })
                    .await
                    .map_err(|e| OrchError::internal(format!("fence join: {e}")))??;
                    Some(
                        self.run_rsandbox_sync_push(
                            &new_id,
                            req.lease_epoch,
                            req.kek_b64.as_deref(),
                        )
                        .await?,
                    )
                } else {
                    rev
                };
                (new_id, final_rev, false)
            };

            let mut initialized_db = false;
            if req.rsandbox_id.is_some() {
                let id = rsandbox_id.clone();
                initialized_db = self
                    .run_in_process(
                        SyncMode::Manual,
                        req.kek_b64.as_deref(),
                        Some(req.lease_epoch),
                        move |mgr| mgr.init_default_db_on_wake(&id),
                    )
                    .await?;
                if initialized_db
                    && self.store.is_some()
                    && req.profile.sync_strategy == SyncStrategy::WriteThrough
                {
                    sync_rev = Some(
                        self.run_rsandbox_sync_push(
                            &rsandbox_id,
                            req.lease_epoch,
                            req.kek_b64.as_deref(),
                        )
                        .await?,
                    );
                }
            }

            // Read `config.json` via `spawn_blocking` BEFORE inserting into `self.slots` so a corrupt
            // config never leaves a broken slot installed or leaks RO dataset holders.
            let cfg_path = self
                .cfg
                .home_dir
                .join("sandboxes")
                .join(&rsandbox_id)
                .join("config.json");
            let config = tokio::task::spawn_blocking(
                move || -> Result<rsandbox::config::SandboxConfig> {
                    let raw = fs::read(&cfg_path)?;
                    Ok(serde_json::from_slice(&raw)?)
                },
            )
            .await
            .map_err(|e| OrchError::internal(format!("read config join error: {e}")))??;

            // Re-check self-fencing right before installing the slot so a worker that lost
            // controller contact during slow hydration does not install an active slot.
            self.ensure_not_fenced()?;

            let sbx_id = req.sandbox_id.clone();
            // Same-lease recovery can bring back acknowledged writes from before the last checkpoint.
            let dirty = self.store.is_some()
                && (restore_existing_lease
                    || (initialized_db && req.profile.sync_strategy == SyncStrategy::WriteBack));
            let slot = LocalSandboxSlot {
                sandbox_id: sbx_id.clone(),
                rsandbox_id: rsandbox_id.clone(),
                lease_epoch: req.lease_epoch,
                mount_holder_key,
                profile: req.profile,
                mount_requests: req.mounts,
                pending_volumes: Vec::new(),
                resolved_mounts,
                dirty,
                closing: Arc::new(AtomicBool::new(false)),
                last_active_at: Utc::now(),
                last_checkpoint_at: Instant::now(),
                kek_b64: req.kek_b64.map(Zeroizing::new),
                op_lock: Arc::new(RwLock::new(())),
                active_execs: Arc::new(Mutex::new(HashMap::new())),
                sessions: Arc::new(Mutex::new(HashMap::new())),
                services: Arc::new(Mutex::new(HashMap::new())),
            };

            {
                let mut slots = self.slots.write().await;
                slots.insert(sbx_id.clone(), Arc::new(Mutex::new(slot)));
            }
            fresh_sbx_guard.0 = None;
            wake_mounts_guard.disarm();
            sbx_cg_guard.inner = None;

            tracing::info!(
                sandbox_id = %sbx_id,
                node_id = %self.cfg.node_id,
                lease_epoch = req.lease_epoch,
                rsandbox_id = %rsandbox_id,
                hydrated,
                "worker woke sandbox slot"
            );
            Ok(WorkerWakeResponse {
                image_digest: config.image_digest,
                rsandbox_id,
                sync_revision: sync_rev,
                hydrated_from_remote: hydrated,
            })
        }
        .await;

        if wake_res.is_err()
            && let Some((mgr, _, _, sid)) = sbx_cg_guard.inner.take()
        {
            // Synchronously remove the prepared cgroup BEFORE releasing `_transition` so a
            // subsequent `wake` for the same sandbox can never race with background cleanup.
            let _ = tokio::task::spawn_blocking(move || mgr.remove_sandbox(&sid)).await;
        }
        wake_res
    }

    /// Forks a source sandbox (or named snapshot) into a new independent sandbox slot on this worker.
    /// Uses CoW reflink for plaintext sandboxes and generates a fresh independent DEK + stream
    /// re-encryption for encrypted sandboxes.
    pub async fn fork_sandbox(&self, req: WorkerForkRpcRequest) -> Result<WorkerWakeResponse> {
        self.ensure_not_fenced()?;
        req.profile
            .limits
            .validate()
            .map_err(|e| OrchError::bad_request(e.message))?;
        rsandbox::image::validate_identifier(&req.source_rsandbox_id, "source rsandbox id")?;

        let _trans_guard = self.transition(&req.sandbox_id).await;
        self.ensure_not_fenced()?;

        if req.profile.encrypted && req.kek_b64.is_none() {
            return Err(OrchError::forbidden(
                "forking an encrypted sandbox requires controller KEK material",
            ));
        }

        let eff_cg_mode =
            effective_cgroup_mode(self.cfg.cgroup_mode, req.profile.limits.cgroup_mode);
        if eff_cg_mode == CgroupMode::Required && self.cgroup_mgr.is_none() {
            return Err(OrchError::bad_request(
                "cgroup_mode=required is set, but worker cgroups v2 manager is unavailable",
            ));
        }
        let mut sbx_cg_guard: Option<(WorkerCgroupManager, String)> = None;
        if let Some(ref mgr) = self.cgroup_mgr
            && eff_cg_mode != CgroupMode::Off
        {
            let m = mgr.clone();
            let sid = req.sandbox_id.clone();
            let limits = req.profile.limits.clone();
            tokio::task::spawn_blocking(move || m.prepare_sandbox(&sid, &limits, eff_cg_mode))
                .await
                .map_err(|e| OrchError::internal(format!("cgroup prepare join error: {e}")))??;
            sbx_cg_guard = Some((mgr.clone(), req.sandbox_id.clone()));
        }

        let fork_res: Result<WorkerWakeResponse> = async {
            let wake_seq = self.wake_seq.fetch_add(1, Ordering::Relaxed);
            let mount_holder_key = format!("{}:ep:{}:{wake_seq}", req.sandbox_id, req.lease_epoch);
            let resolved_mounts = self
                .volumes
                .prepare_mounts_for_lease(
                    &req.sandbox_id,
                    &mount_holder_key,
                    req.profile.encrypted,
                    &req.mounts,
                    self.store.clone(),
                    false,
                )
                .await?;
            let mut wake_mounts_guard = MountsRollbackGuard::new(
                Arc::clone(&self.volumes),
                req.sandbox_id.clone(),
                mount_holder_key.clone(),
                req.mounts.clone(),
                true,
            );

            // If the source sandbox is loaded locally on this worker, verify its epoch & closing
            // state and hold `op_lock` (write for live fork to prevent torn plaintext reads and
            // concurrent writes, read for immutable snapshot fork).
            let parent_slot = {
                let slots = self.slots.read().await;
                slots.get(&req.source_sandbox_id).cloned()
            };
            let _parent_write;
            let _parent_read;
            if let Some(ref p_mtx) = parent_slot {
                let (p_lock, p_enc, p_sessions, p_services, p_epoch, p_closing) = {
                    let s = p_mtx.lock().await;
                    (
                        Arc::clone(&s.op_lock),
                        s.profile.encrypted,
                        Arc::clone(&s.sessions),
                        Arc::clone(&s.services),
                        s.lease_epoch,
                        s.closing.load(Ordering::Acquire),
                    )
                };
                if p_closing {
                    return Err(OrchError::conflict(format!(
                        "source sandbox '{}' is shutting down on worker '{}'",
                        req.source_sandbox_id, self.cfg.node_id
                    )));
                }
                if let Some(expected_ep) = req.source_lease_epoch
                    && p_epoch != expected_ep
                {
                    return Err(OrchError::lease_fenced(format!(
                        "source sandbox '{}' lease epoch mismatch (expected {expected_ep}, slot {p_epoch})",
                        req.source_sandbox_id
                    )));
                }
                if req.from_snapshot.is_none() || p_enc {
                    _parent_write = Some(p_lock.write_owned().await);
                    _parent_read = None;
                    if p_enc && req.from_snapshot.is_none() {
                        flush_slot_encrypted_sessions_and_services(&p_sessions, &p_services, None)
                            .await?;
                    }
                } else {
                    _parent_write = None;
                    _parent_read = Some(p_lock.read_owned().await);
                }
            } else {
                _parent_write = None;
                _parent_read = None;
            }

            // When parent is NOT loaded locally, ALWAYS pull from Object Storage if configured
            // (so stale local caches left over from an earlier Stop/quarantine are refreshed!).
            let mut hydrated_from_remote = false;
            if parent_slot.is_none() {
                let _src_trans = if req.source_sandbox_id != req.sandbox_id {
                    Some(self.transition(&req.source_sandbox_id).await)
                } else {
                    None
                };
                if self.store.is_some() {
                    let _ = self
                        .run_rsandbox_sync_pull(
                            &req.source_rsandbox_id,
                            false,
                            req.kek_b64.as_deref(),
                        )
                        .await?;
                    hydrated_from_remote = true;
                } else {
                    let src_cfg_path = self
                        .cfg
                        .home_dir
                        .join("sandboxes")
                        .join(&req.source_rsandbox_id)
                        .join("config.json");
                    let has_local_src = tokio::task::spawn_blocking(move || src_cfg_path.is_file())
                        .await
                        .unwrap_or(false);
                    if !has_local_src {
                        return Err(OrchError::not_found(format!(
                            "source rsandbox '{}' not found locally and no object store configured",
                            req.source_rsandbox_id
                        )));
                    }
                }
            }

            let source_rsbx_id = req.source_rsandbox_id.clone();
            let from_snapshot = req.from_snapshot.clone();
            let copy_keychain = req.copy_keychain;
            let target_profile = req.profile.clone();
            let extra_env = req.env.clone();

            let (child_cfg, _) = self
                .run_in_process(
                    SyncMode::Manual,
                    req.kek_b64.as_deref(),
                    Some(req.lease_epoch),
                    move |mgr| {
                        let opts = rsandbox::storage::fork::ForkOptions {
                            name: None,
                            from_snapshot,
                            copy_keychain,
                            quota_bytes_override: Some(target_profile.limits.storage_quota_bytes),
                        };
                        let (mut cfg, rev) = mgr.fork(&source_rsbx_id, &opts)?;
                        // Enforce full target profile security/network/resource policy on child!
                        cfg.limits = target_profile.limits.clone();
                        cfg.network_policy = target_profile.network_policy;
                        cfg.writable_rootfs = target_profile.writable_rootfs;
                        cfg.storage_driver = target_profile.storage_driver;
                        cfg.allow_cmds = target_profile.allow_cmds.clone();
                        cfg.env.extend(target_profile.env.clone());
                        cfg.env.extend(extra_env);
                        let layout = rsandbox::storage::SandboxLayout::new(&mgr.ctx, &cfg.id);
                        layout.save_config(&cfg)?;
                        Ok((cfg, rev))
                    },
                )
                .await?;

            drop(_parent_write);
            drop(_parent_read);

            let child_rsbx_id = child_cfg.id.clone();
            let mut fresh_guard =
                DirCleanupGuard(Some(self.cfg.home_dir.join("sandboxes").join(&child_rsbx_id)));

            let sync_rev = if let Some(store) = &self.store {
                let store = Arc::clone(store);
                let rid = child_rsbx_id.clone();
                let nid = self.cfg.node_id.clone();
                let epoch = req.lease_epoch;
                tokio::task::spawn_blocking(move || {
                    rsandbox::storage::object_store::sync::SyncEngine::write_fence(
                        &rid,
                        &nid,
                        epoch,
                        store.as_ref(),
                    )
                })
                .await
                .map_err(|e| OrchError::internal(format!("fork fence join: {e}")))??;
                Some(
                    self.run_rsandbox_sync_push(
                        &child_rsbx_id,
                        req.lease_epoch,
                        req.kek_b64.as_deref(),
                    )
                    .await?,
                )
            } else {
                None
            };

            self.ensure_not_fenced()?;

            let sbx_id = req.sandbox_id.clone();
            let slot = LocalSandboxSlot {
                sandbox_id: sbx_id.clone(),
                rsandbox_id: child_rsbx_id.clone(),
                lease_epoch: req.lease_epoch,
                mount_holder_key,
                profile: req.profile,
                mount_requests: req.mounts,
                pending_volumes: Vec::new(),
                resolved_mounts,
                dirty: false,
                closing: Arc::new(AtomicBool::new(false)),
                last_active_at: Utc::now(),
                last_checkpoint_at: Instant::now(),
                kek_b64: req.kek_b64.map(Zeroizing::new),
                op_lock: Arc::new(RwLock::new(())),
                active_execs: Arc::new(Mutex::new(HashMap::new())),
                sessions: Arc::new(Mutex::new(HashMap::new())),
                services: Arc::new(Mutex::new(HashMap::new())),
            };

            {
                let mut slots = self.slots.write().await;
                slots.insert(sbx_id.clone(), Arc::new(Mutex::new(slot)));
            }
            fresh_guard.0 = None;
            wake_mounts_guard.disarm();
            sbx_cg_guard = None;

            tracing::info!(
                sandbox_id = %sbx_id,
                source_sandbox_id = %req.source_sandbox_id,
                rsandbox_id = %child_rsbx_id,
                node_id = %self.cfg.node_id,
                lease_epoch = req.lease_epoch,
                "worker forked sandbox slot"
            );
            Ok(WorkerWakeResponse {
                image_digest: child_cfg.image_digest,
                rsandbox_id: child_rsbx_id,
                sync_revision: sync_rev,
                hydrated_from_remote,
            })
        }
        .await;

        if fork_res.is_err()
            && let Some((mgr, sid)) = sbx_cg_guard.take()
        {
            let _ = tokio::task::spawn_blocking(move || mgr.remove_sandbox(&sid)).await;
        }
        fork_res
    }

    async fn finish_exec_mounts(
        &self,
        req: &WorkerExecRpcRequest,
        extra_holder_key: &str,
        slot: &Mutex<LocalSandboxSlot>,
        extra_guard: &mut MountsRollbackGuard,
        write_through: bool,
    ) -> Result<()> {
        let mut mounts = req.exec.extra_mounts.clone();
        if write_through {
            mounts.extend(slot.lock().await.checkpoint_mounts());
        }
        let result = self
            .volumes
            .sync_rw_volumes_inner(
                &req.sandbox_id,
                &mounts,
                self.store.clone(),
                Some((&req.rsandbox_id, req.lease_epoch)),
            )
            .await;
        self.volumes
            .release_mounts_for_holder(
                &req.sandbox_id,
                extra_holder_key,
                &req.exec.extra_mounts,
                false,
            )
            .await;
        if result.is_err() {
            let mut slot = slot.lock().await;
            slot.dirty = true;
            for mount in req
                .exec
                .extra_mounts
                .iter()
                .filter(|m| m.kind == VolumeKind::ObjectStoreRw)
            {
                if !slot.pending_volumes.contains(mount) {
                    slot.pending_volumes.push(mount.clone());
                }
            }
            extra_guard.disarm();
        } else {
            // Disarm BEFORE evicting local staging dirs so cancellation mid-evict never
            // re-adds already-synced volumes to `pending_volumes` or double-releases holders.
            extra_guard.disarm();
            if !req.exec.extra_mounts.is_empty() {
                self.volumes
                    .evict_rw_volume_dirs(&req.sandbox_id, &req.exec.extra_mounts)
                    .await;
            }
            if write_through {
                let cleared = std::mem::take(&mut slot.lock().await.pending_volumes);
                if !cleared.is_empty() {
                    self.volumes
                        .evict_rw_volume_dirs(&req.sandbox_id, &cleared)
                        .await;
                }
            }
        }
        result.map(|_| ())
    }

    /// Shared preparation for both unary `exec` and streaming `exec_stream`:
    /// verifies fencing, acquires the right `op_lock` mode, checks mount conflicts,
    /// prepares ephemeral mounts under a unique holder key, and wraps KEK in `Zeroizing`.
    async fn prepare_exec_slot(
        &self,
        req: &WorkerExecRpcRequest,
        exec_id: &str,
    ) -> Result<PreparedExec> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch)
            .await?;

        let (op_lock, slot_closing, active_execs, profile, mut base_mounts, mount_requests, slot_kek) = {
            let slot = slot_mtx.lock().await;
            (
                Arc::clone(&slot.op_lock),
                Arc::clone(&slot.closing),
                Arc::clone(&slot.active_execs),
                slot.profile.clone(),
                slot.resolved_mounts.clone(),
                slot.mount_requests.clone(),
                slot.kek_b64.clone(),
            )
        };

        let exclusive = profile.encrypted
            || profile.writable_rootfs
            || profile.sync_strategy == SyncStrategy::WriteThrough
            || !req.exec.extra_mounts.is_empty()
            || base_mounts
                .iter()
                .any(|m| m.mode == rsandbox::config::MountAccessMode::Rw);
        let guards = if exclusive {
            (Some(op_lock.write_owned().await), None)
        } else {
            (None, Some(op_lock.read_owned().await))
        };

        self.verify_same_slot(
            &req.sandbox_id,
            &slot_mtx,
            Some(&req.rsandbox_id),
            req.lease_epoch,
        )
        .await?;

        if profile.encrypted {
            let (slot_sessions, slot_services) = {
                let s = slot_mtx.lock().await;
                (Arc::clone(&s.sessions), Arc::clone(&s.services))
            };
            flush_slot_encrypted_sessions_and_services(&slot_sessions, &slot_services, None)
                .await?;
        }

        // Re-validate HostPath mounts before every exec to defend against symlink replacement
        // or deletion inside allowed host roots after the sandbox was woken.
        for (req_m, resolved_m) in mount_requests.iter().zip(base_mounts.iter_mut()) {
            if req_m.kind == VolumeKind::HostPath {
                let canon = self.volumes.validate_host_path(&req_m.source).await?;
                resolved_m.host_source = canon;
            }
        }

        if !req.exec.extra_mounts.is_empty() {
            let existing_mounts = slot_mtx.lock().await.checkpoint_mounts();
            let existing_targets: Vec<(String, String, Option<String>)> = existing_mounts
                .iter()
                .map(|m| {
                    let norm = validate_data_mount_target(&m.resolved_target())
                        .unwrap_or_else(|_| m.resolved_target());
                    let rw_src = (m.kind == VolumeKind::ObjectStoreRw)
                        .then(|| m.source.trim().trim_matches('/').to_string());
                    (m.name.clone(), norm, rw_src)
                })
                .collect();
            for extra in &req.exec.extra_mounts {
                let extra_target = validate_data_mount_target(&extra.resolved_target())?;
                let extra_rw_src = (extra.kind == VolumeKind::ObjectStoreRw)
                    .then(|| extra.source.trim().trim_matches('/').to_string());
                if existing_targets.iter().any(|(ename, etarget, erw_src)| {
                    ename == &extra.name
                        || etarget == &extra_target
                        || is_nested_mount_target(etarget, &extra_target)
                        || matches!(
                            (erw_src.as_deref(), extra_rw_src.as_deref()),
                            (Some(a), Some(b)) if a == b || is_nested_mount_target(a, b)
                        )
                }) {
                    return Err(OrchError::conflict(
                        "per-exec volume conflicts with an existing mount or a pending volume sync",
                    ));
                }
            }
        }

        let extra_holder_key = format!("{}:exec:{exec_id}", req.sandbox_id);
        let extra_resolved = if !req.exec.extra_mounts.is_empty() {
            self.volumes
                .prepare_mounts_for_holder(
                    &req.sandbox_id,
                    &extra_holder_key,
                    profile.encrypted,
                    &req.exec.extra_mounts,
                    self.store.clone(),
                )
                .await?
        } else {
            Vec::new()
        };

        let extra_guard = MountsRollbackGuard::new(
            Arc::clone(&self.volumes),
            req.sandbox_id.clone(),
            extra_holder_key.clone(),
            req.exec.extra_mounts.clone(),
            true,
        )
        .with_op_guards(guards);

        let mut all_mounts = base_mounts;
        all_mounts.extend(extra_resolved);

        let kek_owned = req
            .kek_b64
            .as_ref()
            .map(|s| Zeroizing::new(s.clone()))
            .or(slot_kek);

        Ok(PreparedExec {
            slot_mtx,
            slot_closing,
            active_execs,
            profile,
            all_mounts,
            kek_owned,
            extra_holder_key,
            extra_guard,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_exec_command(
        &self,
        rsandbox_id: &str,
        lease_epoch: u64,
        req: &ExecRequest,
        mounts: &[DataMountSpec],
        sync_mode: SyncMode,
        kek_b64: Option<&str>,
        stream_stdio: bool,
        cgroup_leaf: Option<&Path>,
        cgroup_mode: CgroupMode,
    ) -> Result<(Command, Option<std::os::fd::OwnedFd>)> {
        let mut cmd = self.base_rsandbox_cmd(sync_mode);
        cmd.env("RSANDBOX_OWNER_EPOCH", lease_epoch.to_string());
        if let Some(req_id) = crate::telemetry::current_request_id() {
            cmd.env("RSANDBOX_REQUEST_ID", req_id);
        }
        for (k, v) in rsandbox::telemetry::current_trace_env_vars() {
            cmd.env(k, v);
        }
        if let Some(pairs) = rsandbox::telemetry::current_otlp_subprocess_env() {
            for (k, v) in pairs.iter() {
                cmd.env(k, v);
            }
        }
        if stream_stdio {
            cmd.arg("--log-enabled=false");
        } else {
            cmd.arg("--json");
        }

        let mut key_pipe_r: Option<std::os::fd::OwnedFd> = None;
        if let Some(kb64) = kek_b64 {
            key_pipe_r = Some(prepare_key_pipe(kb64)?);
            cmd.arg("--key-fd").arg("3");
        }

        cmd.arg("exec").arg(rsandbox_id);
        if stream_stdio {
            cmd.arg("--stream-stdio");
        }
        if let Some(leaf) = cgroup_leaf {
            cmd.arg("--cgroup-leaf").arg(leaf);
        } else if let Some(ref root) = self.cfg.cgroup_root {
            cmd.arg("--cgroup-root").arg(root);
        }
        cmd.arg("--cgroup-mode")
            .arg(cgroup_mode_cli_arg(cgroup_mode));
        cmd.arg("--workdir").arg(&req.workdir);
        if let Some(t) = req.timeout_ms {
            cmd.arg("--timeout-ms").arg(t.to_string());
        }
        if let Some(m) = req.max_output_bytes {
            cmd.arg("--max-output-bytes").arg(m.to_string());
        }
        if let Some(keys) = &req.keychain_keys {
            cmd.arg("--keychain-keys-json")
                .arg(serde_json::to_string(keys)?);
        }
        if req.stdin.is_some() {
            cmd.arg("--pass-stdin");
        }
        for (k, v) in &req.env {
            cmd.arg("--env").arg(format!("{k}={v}"));
        }
        for m in mounts {
            cmd.arg("--mount").arg(m.to_cli_arg());
        }
        cmd.arg("--");
        for c in &req.command {
            cmd.arg(c);
        }

        cmd.stdin(if req.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        apply_unix_pre_exec(&mut cmd, key_pipe_r.as_ref());
        Ok((cmd, key_pipe_r))
    }

    /// Unary synchronous command execution inside the sandbox.
    pub async fn exec(&self, req: WorkerExecRpcRequest) -> Result<ExecResponse> {
        let started = Instant::now();
        let exec_id = self.next_exec_id();
        let prep = self.prepare_exec_slot(&req, &exec_id).await?;

        self.verify_same_slot(
            &req.sandbox_id,
            &prep.slot_mtx,
            Some(&req.rsandbox_id),
            req.lease_epoch,
        )
        .await?;
        let sync_mode = match prep.profile.sync_strategy {
            SyncStrategy::WriteBack => SyncMode::Manual,
            SyncStrategy::WriteThrough => SyncMode::Auto,
        };

        let eff_cg_mode =
            effective_cgroup_mode(self.cfg.cgroup_mode, prep.profile.limits.cgroup_mode);
        let leaf_guard = self
            .prepare_exec_cgroup_leaf(&req.sandbox_id, &exec_id, &prep.profile.limits, eff_cg_mode)
            .await?;

        let mut extra_guard = Some(prep.extra_guard);
        let res = self
            .spawn_and_collect_exec(
                &req.sandbox_id,
                &req.rsandbox_id,
                &exec_id,
                req.lease_epoch,
                &req.exec,
                &prep.all_mounts,
                sync_mode,
                prep.kek_owned.as_deref().map(String::as_str),
                Arc::clone(&prep.active_execs),
                &prep.slot_closing,
                &prep.slot_mtx,
                &mut extra_guard,
                leaf_guard,
                eff_cg_mode,
            )
            .await;

        let mut extra_guard = extra_guard.expect("extra_guard restored on normal completion");
        if extra_guard.was_spawned() {
            if let Err(mount_err) = self
                .finish_exec_mounts(
                    &req,
                    &prep.extra_holder_key,
                    &prep.slot_mtx,
                    &mut extra_guard,
                    prep.profile.sync_strategy == SyncStrategy::WriteThrough,
                )
                .await
            {
                let usage = res.as_ref().ok().and_then(|r| r.resource_usage.as_ref());
                let oom = res.as_ref().is_ok_and(|r| r.oom_killed);
                record_exec_error(
                    "unary",
                    &req.sandbox_id,
                    &self.cfg.node_id,
                    req.lease_epoch,
                    &exec_id,
                    started.elapsed().as_secs_f64(),
                    oom,
                    usage,
                    &mount_err,
                );
                return Err(mount_err);
            }
        } else if !req.exec.extra_mounts.is_empty() {
            // Spawn failed before launching a child: clean up untouched staging dirs synchronously
            // while holding `op_lock`.
            extra_guard.disarm();
            self.volumes
                .release_mounts_for_holder(
                    &req.sandbox_id,
                    &prep.extra_holder_key,
                    &req.exec.extra_mounts,
                    false,
                )
                .await;
            self.volumes
                .evict_rw_volume_dirs(&req.sandbox_id, &req.exec.extra_mounts)
                .await;
        }

        if res.is_ok() {
            let mut slot = prep.slot_mtx.lock().await;
            if slot.lease_epoch == req.lease_epoch {
                slot.last_active_at = Utc::now();
                slot.dirty = prep.profile.sync_strategy == SyncStrategy::WriteBack;
            }
        }
        let elapsed = started.elapsed().as_secs_f64();
        match &res {
            Ok(resp) => {
                record_exec_outcome(
                    "unary",
                    &req.sandbox_id,
                    &self.cfg.node_id,
                    req.lease_epoch,
                    &exec_id,
                    elapsed,
                    resp.duration_ms,
                    resp.exit_code,
                    resp.timed_out,
                    resp.oom_killed,
                    resp.resource_usage.as_ref(),
                );
            }
            Err(e) => {
                record_exec_error(
                    "unary",
                    &req.sandbox_id,
                    &self.cfg.node_id,
                    req.lease_epoch,
                    &exec_id,
                    elapsed,
                    false,
                    None,
                    e,
                );
            }
        }
        res
    }

    /// Real-time streaming command execution emitting `ExecStreamEvent` over an mpsc channel.
    pub async fn exec_stream(
        self: &Arc<Self>,
        req: WorkerExecRpcRequest,
    ) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        let exec_id = self.next_exec_id();
        let prep = self.prepare_exec_slot(&req, &exec_id).await?;

        let (tx, rx) = mpsc::channel::<ExecStreamEvent>(64);
        let worker = Arc::clone(self);

        crate::telemetry::spawn_traced(async move {
            let started = Instant::now();
            let mut prep = prep;
            if let Err(e) = worker
                .verify_same_slot(
                    &req.sandbox_id,
                    &prep.slot_mtx,
                    Some(&req.rsandbox_id),
                    req.lease_epoch,
                )
                .await
            {
                record_exec_error(
                    "stream",
                    &req.sandbox_id,
                    &worker.cfg.node_id,
                    req.lease_epoch,
                    &exec_id,
                    started.elapsed().as_secs_f64(),
                    false,
                    None,
                    &e,
                );
                let _ = tx
                    .send(ExecStreamEvent::Error {
                        code: e.code.as_str().to_string(),
                        message: e.message,
                    })
                    .await;
                return;
            }
            let _ = tx
                .send(ExecStreamEvent::Started {
                    exec_id: exec_id.clone(),
                    sandbox_id: req.sandbox_id.clone(),
                    node_id: worker.cfg.node_id.clone(),
                    lease_epoch: req.lease_epoch,
                })
                .await;

            let sync_mode = match prep.profile.sync_strategy {
                SyncStrategy::WriteBack => SyncMode::Manual,
                SyncStrategy::WriteThrough => SyncMode::Auto,
            };

            let eff_cg_mode =
                effective_cgroup_mode(worker.cfg.cgroup_mode, prep.profile.limits.cgroup_mode);
            let leaf_guard = match worker
                .prepare_exec_cgroup_leaf(
                    &req.sandbox_id,
                    &exec_id,
                    &prep.profile.limits,
                    eff_cg_mode,
                )
                .await
            {
                Ok(g) => g,
                Err(e) => {
                    record_exec_error(
                        "stream",
                        &req.sandbox_id,
                        &worker.cfg.node_id,
                        req.lease_epoch,
                        &exec_id,
                        started.elapsed().as_secs_f64(),
                        false,
                        None,
                        &e,
                    );
                    let _ = tx
                        .send(ExecStreamEvent::Error {
                            code: e.code.as_str().to_string(),
                            message: e.message,
                        })
                        .await;
                    return;
                }
            };
            let leaf_for_cancel = leaf_guard.leaf_path().map(Path::to_path_buf);

            let (mut child, mut active_guard) = match worker
                .spawn_tracked_exec(
                    &req.sandbox_id,
                    &req.rsandbox_id,
                    &exec_id,
                    req.lease_epoch,
                    &req.exec,
                    &prep.all_mounts,
                    sync_mode,
                    prep.kek_owned.as_deref().map(String::as_str),
                    Arc::clone(&prep.active_execs),
                    &prep.slot_closing,
                    true,
                    leaf_guard.leaf_path(),
                    eff_cg_mode,
                )
                .await
            {
                Ok(pair) => pair,
                Err(e) => {
                    record_exec_error(
                        "stream",
                        &req.sandbox_id,
                        &worker.cfg.node_id,
                        req.lease_epoch,
                        &exec_id,
                        started.elapsed().as_secs_f64(),
                        false,
                        None,
                        &e,
                    );
                    let _ = tx
                        .send(ExecStreamEvent::Error {
                            code: e.code.as_str().to_string(),
                            message: e.message,
                        })
                        .await;
                    return;
                }
            };
            // Mark slot dirty and transition extra_guard to post-spawn recovery ONLY after the
            // child process actually spawned (failed spawns evict untouched staging dirs).
            prep.slot_mtx.lock().await.dirty = true;
            prep.extra_guard.mark_spawned(Arc::clone(&prep.slot_mtx));
            let child_pid = child.id();

            let stdout = child.stdout.take();
            let stderr = child.stderr.take();

            let tx_out = tx.clone();
            let out_task = tokio::spawn(async move {
                if let Some(s) = stdout {
                    pump_utf8_stream(s, tx_out, false).await;
                }
            });

            let tx_err = tx.clone();
            let err_task = tokio::spawn(async move {
                if let Some(s) = stderr {
                    pump_utf8_stream(s, tx_err, true).await;
                }
            });

            let status = tokio::select! {
                st = child.wait() => st,
                _ = tx.closed() => {
                    if let Some(ref lp) = leaf_for_cancel {
                        kill_cgroup_dir(lp);
                    }
                    if let Some(pid) = child_pid {
                        kill_process_group(pid, false);
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        kill_process_group(pid, true);
                    }
                    child.wait().await
                }
            };
            let _ = out_task.await;
            let _ = err_task.await;
            active_guard.disarm();
            prep.active_execs.lock().await.remove(&exec_id);
            let stream_usage = leaf_guard.finish_and_remove().await;
            let oom_killed = stream_usage.as_ref().is_some_and(|u| u.oom_killed);

            let finish_res = worker
                .finish_exec_mounts(
                    &req,
                    &prep.extra_holder_key,
                    &prep.slot_mtx,
                    &mut prep.extra_guard,
                    prep.profile.sync_strategy == SyncStrategy::WriteThrough,
                )
                .await;
            if let Err(e) = finish_res {
                record_exec_error(
                    "stream",
                    &req.sandbox_id,
                    &worker.cfg.node_id,
                    req.lease_epoch,
                    &exec_id,
                    started.elapsed().as_secs_f64(),
                    oom_killed,
                    stream_usage.as_ref(),
                    &e,
                );
                let _ = tx
                    .send(ExecStreamEvent::Error {
                        code: e.code.as_str().to_string(),
                        message: e.message,
                    })
                    .await;
                return;
            }

            {
                let mut slot = prep.slot_mtx.lock().await;
                if slot.lease_epoch == req.lease_epoch {
                    slot.last_active_at = Utc::now();
                    slot.dirty = prep.profile.sync_strategy == SyncStrategy::WriteBack
                        || !status.as_ref().is_ok_and(|s| s.success());
                }
            }

            let elapsed = started.elapsed().as_secs_f64();
            match status {
                Ok(st) => {
                    #[cfg(unix)]
                    let sig = std::os::unix::process::ExitStatusExt::signal(&st);
                    #[cfg(not(unix))]
                    let sig: Option<i32> = None;

                    let code = st.code();
                    let timed_out = code == Some(124);
                    let duration_ms = started.elapsed().as_millis() as u64;
                    record_exec_outcome(
                        "stream",
                        &req.sandbox_id,
                        &worker.cfg.node_id,
                        req.lease_epoch,
                        &exec_id,
                        elapsed,
                        duration_ms,
                        code,
                        timed_out,
                        oom_killed,
                        stream_usage.as_ref(),
                    );
                    let _ = tx
                        .send(ExecStreamEvent::Exit {
                            exec_id,
                            exit_code: code,
                            signal: sig,
                            timed_out,
                            oom_killed,
                            duration_ms,
                            sync_revision: None,
                            resource_usage: stream_usage,
                        })
                        .await;
                }
                Err(e) => {
                    record_exec_error(
                        "stream",
                        &req.sandbox_id,
                        &worker.cfg.node_id,
                        req.lease_epoch,
                        &exec_id,
                        elapsed,
                        oom_killed,
                        stream_usage.as_ref(),
                        &e,
                    );
                    let _ = tx
                        .send(ExecStreamEvent::Error {
                            code: "INTERNAL".to_string(),
                            message: format!("wait rsandbox failed: {e}"),
                        })
                        .await;
                }
            }
        });

        Ok(rx)
    }

    pub async fn list_active_execs(&self, sandbox_id: &str) -> Result<Vec<ActiveExecInfo>> {
        let slot_mtx = self.slots.read().await.get(sandbox_id).cloned();
        let Some(slot_mtx) = slot_mtx else {
            return Ok(Vec::new());
        };
        let active_arc = Arc::clone(&slot_mtx.lock().await.active_execs);
        let map = active_arc.lock().await;
        Ok(map.values().map(|r| r.info.clone()).collect())
    }

    /// Lease-fenced listing of active execs (used by direct LeaseTicket worker endpoints).
    pub async fn list_active_execs_fenced(
        &self,
        sandbox_id: &str,
        lease_epoch: u64,
    ) -> Result<Vec<ActiveExecInfo>> {
        let slot_mtx = self.get_fenced_slot(sandbox_id, lease_epoch).await?;
        let active_arc = Arc::clone(&slot_mtx.lock().await.active_execs);
        let map = active_arc.lock().await;
        Ok(map.values().map(|r| r.info.clone()).collect())
    }

    pub async fn kill_exec(&self, req: WorkerKillExecRpcRequest) -> Result<bool> {
        let slot_mtx = self.get_fenced_slot(&req.sandbox_id, req.lease_epoch).await?;
        let active_arc = Arc::clone(&slot_mtx.lock().await.active_execs);
        let found = active_arc
            .lock()
            .await
            .get(&req.exec_id)
            .map(|r| (r.pid, r.cgroup_leaf.clone()));
        let Some((pid, leaf)) = found else {
            return Ok(false);
        };
        if let Some(ref lp) = leaf {
            kill_cgroup_dir(lp);
        }
        kill_process_group(pid, false);
        tokio::time::sleep(Duration::from_millis(150)).await;
        if active_arc.lock().await.contains_key(&req.exec_id) {
            if let Some(ref lp) = leaf {
                kill_cgroup_dir(lp);
            }
            kill_process_group(pid, true);
        }
        Ok(true)
    }

    /// Executes a `SandboxManager` operation directly in-process inside `spawn_blocking`,
    /// reusing the Worker's pooled `Arc<dyn ObjectStore>` (zero OS fork/exec, zero S3 client teardown,
    /// zero CLI argv exposure).
    async fn run_in_process<T, F>(
        &self,
        sync_mode: SyncMode,
        kek_b64: Option<&str>,
        owner_epoch: Option<u64>,
        op: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&SandboxManager) -> rsandbox::error::Result<T> + Send + 'static,
    {
        let master_kek = decode_kek_b64(kek_b64)?;
        let home_dir = self.cfg.home_dir.clone();
        let store = self.store.clone();
        let parent_span = tracing::Span::current();
        tokio::task::spawn_blocking(move || {
            parent_span.in_scope(|| {
                let ctx = AppContext {
                    home_dir,
                    sync_mode,
                    object_store_cfg: None,
                    master_kek,
                };
                let mgr = SandboxManager::with_store(ctx, store).with_owner_epoch(owner_epoch);
                op(&mgr).map_err(OrchError::from)
            })
        })
        .await
        .map_err(|e| OrchError::internal(format!("in-process sandbox task join error: {e}")))?
    }

    /// Shared fenced in-process slot runner used by `fs_op`, `db_op`, and `keychain_op`:
    /// acquires `op_lock.read()` for read-only ops on plain sandboxes (allowing parallel reads)
    /// and `op_lock.write()` for mutating or encrypted ops.
    async fn run_slot_in_process_op<F>(
        &self,
        sandbox_id: &str,
        rsandbox_id: &str,
        lease_epoch: u64,
        kek_override: Option<&str>,
        is_write: bool,
        op: F,
    ) -> Result<Value>
    where
        F: FnOnce(&SandboxManager) -> rsandbox::error::Result<Value> + Send + 'static,
    {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(sandbox_id, Some(rsandbox_id), lease_epoch)
            .await?;
        let (op_lock, profile, slot_kek, slot_sessions, slot_services) = {
            let slot = slot_mtx.lock().await;
            (
                Arc::clone(&slot.op_lock),
                slot.profile.clone(),
                slot.kek_b64.clone(),
                Arc::clone(&slot.sessions),
                Arc::clone(&slot.services),
            )
        };
        let _write_guard;
        let _read_guard;
        if is_write || profile.encrypted {
            _write_guard = op_lock.write().await;
        } else {
            _read_guard = op_lock.read().await;
        }

        let kek = kek_override.or_else(|| slot_kek.as_deref().map(String::as_str));
        let sync_mode = match profile.sync_strategy {
            SyncStrategy::WriteBack => SyncMode::Manual,
            SyncStrategy::WriteThrough => SyncMode::Auto,
        };

        self.verify_same_slot(sandbox_id, &slot_mtx, Some(rsandbox_id), lease_epoch)
            .await?;
        if profile.encrypted {
            flush_slot_encrypted_sessions_and_services(&slot_sessions, &slot_services, None)
                .await?;
        }
        let was_dirty = {
            let mut slot = slot_mtx.lock().await;
            let old = slot.dirty;
            if is_write {
                slot.dirty = true;
            }
            old
        };
        let data = self
            .run_in_process(sync_mode, kek, Some(lease_epoch), op)
            .await?;

        if is_write && profile.encrypted {
            sync_in_slot_encrypted_sessions(&slot_sessions, &slot_services, None).await;
        }

        {
            let mut slot = slot_mtx.lock().await;
            if slot.lease_epoch == lease_epoch {
                slot.last_active_at = Utc::now();
                if is_write {
                    slot.dirty = was_dirty || profile.sync_strategy == SyncStrategy::WriteBack;
                }
            }
        }

        Ok(data)
    }

    /// Host-confined filesystem operation executed directly in-process via `SandboxManager`.
    pub async fn fs_op(&self, req: WorkerFsRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "read" | "list" | "glob" | "grep" => false,
            "patch" => !req.dry_run,
            "write" | "delete" | "mkdir" => true,
            other => {
                return Err(OrchError::bad_request(format!(
                    "unsupported fs op '{other}'"
                )));
            }
        };
        let WorkerFsRpcRequest {
            sandbox_id,
            rsandbox_id,
            lease_epoch,
            op,
            path,
            content,
            encoding,
            append,
            recursive,
            max_bytes,
            patch_spec,
            dry_run,
            glob_opts,
            grep_opts,
            kek_b64,
        } = req;
        let rid_check = rsandbox_id.clone();

        self.run_slot_in_process_op(
            &sandbox_id,
            &rid_check,
            lease_epoch,
            kek_b64.as_deref(),
            is_write,
            move |mgr| match op.as_str() {
                "read" => {
                    let (_, out, _) = mgr.fs_read(&rsandbox_id, &path, max_bytes, None, None)?;
                    Ok(serde_json::to_value(out)?)
                }
                "write" => {
                    let raw = content.unwrap_or_default();
                    let decoded: Vec<u8> = match encoding {
                        rsandbox::storage::patch::FsContentEncoding::Utf8 => raw.into_bytes(),
                        rsandbox::storage::patch::FsContentEncoding::Base64 => {
                            base64::engine::general_purpose::STANDARD
                                .decode(raw.trim())
                                .map_err(|e| {
                                    SandboxError::invalid_arg(format!(
                                        "invalid base64 content: {e}"
                                    ))
                                })?
                        }
                    };
                    let (_, out, _) =
                        mgr.fs_write(&rsandbox_id, &path, &decoded, append, true, None)?;
                    Ok(serde_json::to_value(out)?)
                }
                "list" => {
                    let (_, entries, _) = mgr.fs_ls(&rsandbox_id, &path)?;
                    Ok(serde_json::to_value(entries)?)
                }
                "delete" => {
                    let (_, removed, _) = mgr.fs_rm(&rsandbox_id, &path, recursive)?;
                    Ok(serde_json::json!({ "removed": removed }))
                }
                "mkdir" => {
                    let (_, created_dir, _) = mgr.fs_mkdir(&rsandbox_id, &path)?;
                    Ok(serde_json::json!({ "created_dir": created_dir }))
                }
                "patch" => {
                    let spec = patch_spec.ok_or_else(|| {
                        SandboxError::invalid_arg("fs patch requires patch_spec")
                    })?;
                    let (_, out, _) = mgr.fs_patch(&rsandbox_id, &path, &spec, dry_run)?;
                    Ok(serde_json::to_value(out)?)
                }
                "glob" => {
                    let opts = glob_opts.ok_or_else(|| {
                        SandboxError::invalid_arg("fs glob requires glob_opts")
                    })?;
                    let (_, out, _) = mgr.fs_glob(&rsandbox_id, &opts)?;
                    Ok(serde_json::to_value(out)?)
                }
                "grep" => {
                    let opts = grep_opts.ok_or_else(|| {
                        SandboxError::invalid_arg("fs grep requires grep_opts")
                    })?;
                    let (_, out, _) = mgr.fs_grep(&rsandbox_id, &opts)?;
                    Ok(serde_json::to_value(out)?)
                }
                _ => unreachable!(),
            },
        )
        .await
    }

    /// Built-in SQLite operation executed directly in-process via `SandboxManager`.
    pub async fn db_op(&self, req: WorkerDbRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "query" | "schema" => false,
            "exec" => true,
            other => {
                return Err(OrchError::bad_request(format!(
                    "unsupported db op '{other}'"
                )));
            }
        };
        let WorkerDbRpcRequest {
            sandbox_id,
            rsandbox_id,
            lease_epoch,
            op,
            payload,
            kek_b64,
        } = req;
        let rid_check = rsandbox_id.clone();

        self.run_slot_in_process_op(
            &sandbox_id,
            &rid_check,
            lease_epoch,
            kek_b64.as_deref(),
            is_write,
            move |mgr| match op.as_str() {
                "query" => {
                    let q = payload.sql.ok_or_else(|| {
                        SandboxError::invalid_arg("db query payload requires 'sql'")
                    })?;
                    let (_, out, _) = mgr.db_query(
                        &rsandbox_id,
                        &payload.db_path,
                        &q,
                        &payload.params,
                        payload.max_rows,
                        payload.timeout_ms,
                    )?;
                    Ok(serde_json::to_value(out)?)
                }
                "exec" => {
                    let (_, out, _) = mgr.db_exec(
                        &rsandbox_id,
                        &payload.db_path,
                        payload.sql.as_deref(),
                        &payload.params,
                        &payload.statements,
                        payload.timeout_ms,
                    )?;
                    Ok(serde_json::to_value(out)?)
                }
                "schema" => {
                    let (_, out, _) = mgr.db_schema(&rsandbox_id, &payload.db_path)?;
                    Ok(serde_json::to_value(out)?)
                }
                _ => unreachable!(),
            },
        )
        .await
    }

    /// Encrypted per-sandbox Keychain operation executed directly in-process via `SandboxManager`
    /// (zero subprocess spawn, zero argv/pipe exposure).
    pub async fn keychain_op(&self, req: WorkerKeychainRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "set" => {
                if req.key.is_none() {
                    return Err(OrchError::bad_request("keychain set requires 'key'"));
                }
                if req.value.is_none() {
                    return Err(OrchError::bad_request("keychain set requires 'value'"));
                }
                true
            }
            "get" => {
                if req.key.is_none() {
                    return Err(OrchError::bad_request("keychain get requires 'key'"));
                }
                false
            }
            "get_many" => {
                if req.keys.is_empty() {
                    self.get_fenced_slot_checked(
                        &req.sandbox_id,
                        Some(&req.rsandbox_id),
                        req.lease_epoch,
                    )
                    .await?;
                    return Ok(serde_json::json!({ "entries": {} }));
                }
                false
            }
            "list" => false,
            "delete" => {
                if req.key.is_none() {
                    return Err(OrchError::bad_request("keychain delete requires 'key'"));
                }
                true
            }
            other => {
                return Err(OrchError::bad_request(format!(
                    "unsupported keychain op '{other}'"
                )));
            }
        };

        let WorkerKeychainRpcRequest {
            sandbox_id,
            rsandbox_id,
            lease_epoch,
            op,
            db_path,
            key,
            keys,
            value,
            kek_b64,
        } = req;
        let value = value.map(Zeroizing::new);
        let rid_check = rsandbox_id.clone();

        self.run_slot_in_process_op(
            &sandbox_id,
            &rid_check,
            lease_epoch,
            kek_b64.as_deref(),
            is_write,
            move |mgr| match op.as_str() {
                "set" => {
                    let k = key.as_deref().unwrap_or_default();
                    let v = value.as_deref().map(String::as_str).unwrap_or_default();
                    let (_, meta, _) = mgr.keychain_set(&rsandbox_id, &db_path, k, v)?;
                    Ok(serde_json::to_value(meta)?)
                }
                "get" => {
                    let k = key.as_deref().unwrap_or_default();
                    let (_, maybe_entry, _) = mgr.keychain_get(&rsandbox_id, &db_path, k)?;
                    let entry = maybe_entry.ok_or_else(|| {
                        SandboxError::new(
                            CoreErrorCode::FileNotFound,
                            format!("keychain key '{k}' not found"),
                        )
                    })?;
                    Ok(serde_json::to_value(entry)?)
                }
                "get_many" => {
                    let (_, entries, _) = mgr.keychain_get_many(&rsandbox_id, &db_path, &keys)?;
                    Ok(serde_json::json!({ "entries": entries }))
                }
                "list" => {
                    let (_, list, _) = mgr.keychain_list(&rsandbox_id, &db_path)?;
                    Ok(serde_json::json!({ "keys": list }))
                }
                "delete" => {
                    let k = key.as_deref().unwrap_or_default();
                    let (_, deleted, _) = mgr.keychain_delete(&rsandbox_id, &db_path, k)?;
                    Ok(serde_json::json!({ "key": k, "deleted": deleted }))
                }
                _ => unreachable!(),
            },
        )
        .await
    }

    /// Point-in-time snapshot management executed directly in-process via `SandboxManager`.
    pub async fn snapshot_op(&self, req: WorkerSnapshotRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "list" => false,
            "create" | "restore" | "delete" => {
                if req
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                {
                    return Err(OrchError::bad_request(format!(
                        "snapshot {} requires 'name'",
                        req.op
                    )));
                }
                true
            }
            other => {
                return Err(OrchError::bad_request(format!(
                    "unsupported snapshot op '{other}'"
                )));
            }
        };
        let WorkerSnapshotRpcRequest {
            sandbox_id,
            rsandbox_id,
            lease_epoch,
            op,
            name,
            kek_b64,
        } = req;
        let rid_check = rsandbox_id.clone();

        self.run_slot_in_process_op(
            &sandbox_id,
            &rid_check,
            lease_epoch,
            kek_b64.as_deref(),
            is_write,
            move |mgr| match op.as_str() {
                "list" => {
                    let (_, snapshots) = mgr.snapshot_list(&rsandbox_id)?;
                    Ok(serde_json::json!({ "snapshots": snapshots }))
                }
                "create" => {
                    let snap_name = name.as_deref().unwrap_or_default();
                    let (_, meta, _) = mgr.snapshot_create(&rsandbox_id, snap_name)?;
                    Ok(serde_json::to_value(meta)?)
                }
                "restore" => {
                    let snap_name = name.as_deref().unwrap_or_default();
                    let (_, meta, _) = mgr.snapshot_restore(&rsandbox_id, snap_name)?;
                    Ok(serde_json::to_value(meta)?)
                }
                "delete" => {
                    let snap_name = name.as_deref().unwrap_or_default();
                    mgr.snapshot_rm(&rsandbox_id, snap_name)?;
                    Ok(serde_json::json!({ "ok": true, "deleted": snap_name }))
                }
                _ => unreachable!(),
            },
        )
        .await
    }

    /// Reads persisted Per-CLI NetGateway allow/block audit events for a sandbox.
    pub async fn net_events_list(&self, req: WorkerNetEventsRpcRequest) -> Result<Value> {
        let WorkerNetEventsRpcRequest {
            sandbox_id,
            rsandbox_id,
            lease_epoch,
            limit,
            action,
            kek_b64,
        } = req;
        let rid_check = rsandbox_id.clone();
        self.run_slot_in_process_op(
            &sandbox_id,
            &rid_check,
            lease_epoch,
            kek_b64.as_deref(),
            false,
            move |mgr| {
                let (_, events) =
                    mgr.net_events_list(&rsandbox_id, limit, action.as_deref())?;
                Ok(serde_json::json!({ "events": events }))
            },
        )
        .await
    }

    /// Spawns a live Linux interactive PTY session (`rsandbox exec --tty`) attached to the given
    /// PTY slave FD while holding full slot lease fencing, cgroups v2 leaf, active-exec tracking,
    /// and encrypted-sandbox KEK handoff.
    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_pty_session(
        &self,
        sandbox_id: &str,
        rsandbox_id: &str,
        lease_epoch: u64,
        shell: &str,
        workdir: &str,
        slave_fd: std::os::fd::OwnedFd,
    ) -> Result<PtySessionHandle> {
        use std::os::fd::AsRawFd;

        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(sandbox_id, Some(rsandbox_id), lease_epoch)
            .await?;

        let (op_lock, profile, resolved_mounts, kek_owned, active_execs, slot_closing) = {
            let slot = slot_mtx.lock().await;
            (
                Arc::clone(&slot.op_lock),
                slot.profile.clone(),
                slot.resolved_mounts.clone(),
                slot.kek_b64.clone(),
                Arc::clone(&slot.active_execs),
                Arc::clone(&slot.closing),
            )
        };

        let mut _op_read: Option<OwnedRwLockReadGuard<()>> = None;
        let mut _op_write: Option<OwnedRwLockWriteGuard<()>> = None;
        if profile.encrypted
            || profile.writable_rootfs
            || profile.sync_strategy == SyncStrategy::WriteThrough
            || resolved_mounts
                .iter()
                .any(|m| m.mode == rsandbox::config::MountAccessMode::Rw)
        {
            _op_write = Some(op_lock.write_owned().await);
        } else {
            _op_read = Some(op_lock.read_owned().await);
        }

        self.verify_same_slot(sandbox_id, &slot_mtx, Some(rsandbox_id), lease_epoch)
            .await?;

        let exec_id = self.next_exec_id();
        let sync_mode = match profile.sync_strategy {
            SyncStrategy::WriteBack => SyncMode::Manual,
            SyncStrategy::WriteThrough => SyncMode::Auto,
        };
        let eff_cg_mode =
            effective_cgroup_mode(self.cfg.cgroup_mode, profile.limits.cgroup_mode);
        let leaf_guard = self
            .prepare_exec_cgroup_leaf(sandbox_id, &exec_id, &profile.limits, eff_cg_mode)
            .await?;

        let mut cmd = self.base_rsandbox_cmd(sync_mode);
        cmd.env("RSANDBOX_OWNER_EPOCH", lease_epoch.to_string());
        if let Some(req_id) = crate::telemetry::current_request_id() {
            cmd.env("RSANDBOX_REQUEST_ID", req_id);
        }
        cmd.arg("--log-enabled=false");

        let mut key_pipe_r: Option<std::os::fd::OwnedFd> = None;
        if let Some(kb64) = kek_owned.as_deref() {
            key_pipe_r = Some(prepare_key_pipe(kb64)?);
            cmd.arg("--key-fd").arg("3");
        }

        cmd.arg("exec")
            .arg(rsandbox_id)
            .arg("--tty")
            .arg("--cgroup-mode")
            .arg(cgroup_mode_cli_arg(eff_cg_mode))
            .arg("--workdir")
            .arg(workdir)
            .arg("--timeout-ms")
            .arg("3600000");
        if let Some(leaf) = leaf_guard.leaf_path() {
            cmd.arg("--cgroup-leaf").arg(leaf);
        } else if let Some(ref root) = self.cfg.cgroup_root {
            cmd.arg("--cgroup-root").arg(root);
        }
        for m in &resolved_mounts {
            cmd.arg("--mount").arg(m.to_cli_arg());
        }
        cmd.arg("--").arg(shell);

        // Duplicate slave FD cleanly for stdin, stdout, and stderr.
        let dup_fd = |fd: i32| -> Result<std::os::fd::OwnedFd> {
            use std::os::fd::FromRawFd;
            let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if new_fd < 0 {
                return Err(OrchError::internal(format!(
                    "failed to dup PTY slave fd: {}",
                    std::io::Error::last_os_error()
                )));
            }
            Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(new_fd) })
        };
        let slave_out = dup_fd(slave_fd.as_raw_fd())?;
        let slave_err = dup_fd(slave_fd.as_raw_fd())?;
        cmd.stdin(Stdio::from(slave_fd));
        cmd.stdout(Stdio::from(slave_out));
        cmd.stderr(Stdio::from(slave_err));
        apply_unix_pre_exec(&mut cmd, key_pipe_r.as_ref());

        let mut active_guard = ActiveExecGuard {
            active_execs: Arc::clone(&active_execs),
            exec_id: exec_id.clone(),
            pid: None,
            cgroup_leaf: leaf_guard.leaf_path().map(Path::to_path_buf),
            armed: true,
        };

        let child = {
            let mut active = active_execs.lock().await;
            if slot_closing.load(Ordering::Acquire) {
                return Err(OrchError::conflict(format!(
                    "sandbox '{sandbox_id}' is shutting down"
                )));
            }
            let child = cmd
                .spawn()
                .map_err(|e| OrchError::internal(format!("failed to spawn PTY rsandbox: {e}")))?;
            drop(key_pipe_r);
            if let Some(pid) = child.id() {
                active_guard.pid = Some(pid);
                active.insert(
                    exec_id.clone(),
                    RunningExec {
                        info: ActiveExecInfo {
                            exec_id: exec_id.clone(),
                            sandbox_id: sandbox_id.to_string(),
                            command: vec![shell.to_string()],
                            started_at: Utc::now(),
                        },
                        pid,
                        cgroup_leaf: leaf_guard.leaf_path().map(Path::to_path_buf),
                    },
                );
            }
            child
        };

        Ok(PtySessionHandle {
            child,
            slot_mtx,
            lease_epoch,
            write_through: profile.sync_strategy == SyncStrategy::WriteThrough,
            sandbox_id: sandbox_id.to_string(),
            rsandbox_id: rsandbox_id.to_string(),
            active_guard,
            _leaf_guard: leaf_guard,
            _op_read,
            _op_write,
        })
    }

    // ---------------- Stateful Persistent Sessions & Managed Background Services ----------------

    /// Creates a new stateful persistent execution session (`shell`, `python`, or `node`)
    /// inside the sandbox's full Linux isolation stack (Namespaces, Seccomp, Landlock, NetGW, cgroups v2).
    pub async fn session_create(&self, req: WorkerSessionCreateRpcRequest) -> Result<SessionInfo> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req;
            Err(OrchError::bad_request(
                "persistent execution sessions require a Linux execution worker node",
            ))
        }

        #[cfg(target_os = "linux")]
        {
            self.ensure_not_fenced()?;
            let slot_mtx = self
                .get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch)
                .await?;

            let (
                op_lock,
                profile,
                mut resolved_mounts,
                mount_requests,
                slot_kek,
                sessions_map,
                services_map,
                slot_closing,
            ) = {
                let slot = slot_mtx.lock().await;
                (
                    Arc::clone(&slot.op_lock),
                    slot.profile.clone(),
                    slot.resolved_mounts.clone(),
                    slot.mount_requests.clone(),
                    slot.kek_b64.clone(),
                    Arc::clone(&slot.sessions),
                    Arc::clone(&slot.services),
                    Arc::clone(&slot.closing),
                )
            };

            // Validate env map defensively (covers direct 1-Hop worker calls too).
            crate::controller::validate_env_map(&req.req.env)?;

            // Re-validate HostPath mounts against post-wake symlink swaps.
            for (req_m, resolved_m) in mount_requests.iter().zip(resolved_mounts.iter_mut()) {
                if req_m.kind == VolumeKind::HostPath {
                    let canon = self.volumes.validate_host_path(&req_m.source).await?;
                    resolved_m.host_source = canon;
                }
            }

            // Serialize encrypted session creation under op_lock and flush existing encrypted
            // sessions/services first so the new Stage 1 hydrates up-to-date ciphertext.
            let _op_write = if profile.encrypted {
                let g = op_lock.write_owned().await;
                self.verify_same_slot(
                    &req.sandbox_id,
                    &slot_mtx,
                    Some(&req.rsandbox_id),
                    req.lease_epoch,
                )
                .await?;
                flush_slot_encrypted_sessions_and_services(&sessions_map, &services_map, None)
                    .await?;
                Some(g)
            } else {
                None
            };

            // Enforce per-sandbox session cap (pruning already-exited/failed/expired entries first).
            {
                let mut smap = sessions_map.lock().await;
                let mut dead = Vec::new();
                for (id, h) in smap.iter() {
                    if h.try_claim_for_reap().await {
                        dead.push(id.clone());
                    }
                }
                for id in dead {
                    if let Some(h) = smap.remove(&id) {
                        tokio::spawn(async move { h.close_gracefully().await });
                    }
                }
                if smap.len() >= MAX_SESSIONS_PER_SANDBOX {
                    return Err(OrchError::too_many_requests(format!(
                        "sandbox '{}' reached maximum active persistent sessions ({MAX_SESSIONS_PER_SANDBOX})",
                        req.sandbox_id
                    )));
                }
            }

            let session_id = format!(
                "sess_{}_{}",
                req.req.kind.as_str(),
                rsandbox::crypto::random_token_hex(6)
                    .map_err(|e| OrchError::internal(format!("session id gen: {e}")))?
            );
            let idle_timeout_secs = req
                .req
                .idle_timeout_secs
                .unwrap_or(DEFAULT_SESSION_IDLE_TIMEOUT_SECS)
                .clamp(30, MAX_SESSION_IDLE_TIMEOUT_SECS);
            let workdir = rsandbox::config::normalize_sandbox_abs_path(&req.req.workdir)
                .map_err(|e| OrchError::bad_request(e.message))?;

            let eff_cg_mode =
                effective_cgroup_mode(self.cfg.cgroup_mode, profile.limits.cgroup_mode);
            let leaf_guard = self
                .prepare_exec_cgroup_leaf(&req.sandbox_id, &session_id, &profile.limits, eff_cg_mode)
                .await?;
            let leaf_path = leaf_guard.leaf_path().map(Path::to_path_buf);

            let (sync_ctrl, ctrl_child_fd) = crate::session_mgr::create_sync_ctrl_socketpair()?;
            let mut cmd = self.base_rsandbox_cmd(SyncMode::Manual);
            cmd.env("RSANDBOX_OWNER_EPOCH", req.lease_epoch.to_string());
            if let Some(req_id) = crate::telemetry::current_request_id() {
                cmd.env("RSANDBOX_REQUEST_ID", req_id);
            }
            cmd.arg("--log-enabled=false");

            let eff_kek = req
                .kek_b64
                .as_deref()
                .or_else(|| slot_kek.as_deref().map(String::as_str));
            let mut key_pipe_r: Option<std::os::fd::OwnedFd> = None;
            if let Some(kb64) = eff_kek {
                key_pipe_r = Some(prepare_key_pipe(kb64)?);
                cmd.arg("--key-fd").arg("3");
            }

            cmd.arg("exec")
                .arg(&req.rsandbox_id)
                .arg("--interactive")
                .arg("--sync-ctrl-fd")
                .arg("4")
                .arg("--cgroup-mode")
                .arg(cgroup_mode_cli_arg(eff_cg_mode))
                .arg("--workdir")
                .arg(&workdir)
                .arg("--timeout-ms")
                .arg("0");
            if let Some(ref kc_keys) = req.req.keychain_keys {
                let kc_json = serde_json::to_string(kc_keys)?;
                cmd.arg("--keychain-keys-json").arg(kc_json);
            }
            if let Some(ref leaf) = leaf_path {
                cmd.arg("--cgroup-leaf").arg(leaf);
            } else if let Some(ref root) = self.cfg.cgroup_root {
                cmd.arg("--cgroup-root").arg(root);
            }
            for (k, v) in &req.req.env {
                cmd.arg("--env").arg(format!("{k}={v}"));
            }
            for m in &resolved_mounts {
                cmd.arg("--mount").arg(m.to_cli_arg());
            }
            cmd.arg("--");
            match req.req.kind {
                SessionKind::Shell => {
                    cmd.arg("/bin/sh");
                }
                SessionKind::Python => {
                    cmd.arg("python3")
                        .arg("-u")
                        .arg("-c")
                        .arg(PYTHON_REPL_DRIVER);
                }
                SessionKind::Node => {
                    cmd.arg("node").arg("-e").arg(NODE_REPL_DRIVER);
                }
            }

            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            apply_unix_pre_exec_with_ctrl(&mut cmd, key_pipe_r.as_ref(), Some(&ctrl_child_fd));

            if slot_closing.load(Ordering::Acquire) || self.is_fenced() {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is shutting down or worker fenced",
                    req.sandbox_id
                )));
            }

            let mut child = cmd.spawn().map_err(|e| {
                OrchError::internal(format!("failed to spawn persistent session: {e}"))
            })?;
            drop(key_pipe_r);
            drop(ctrl_child_fd);

            let pid = child.id();
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| OrchError::internal("session child missing stdin"))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| OrchError::internal("session child missing stdout"))?;
            let stderr = child
                .stderr
                .take()
                .ok_or_else(|| OrchError::internal("session child missing stderr"))?;
            let mut io = SessionIo {
                kind: req.req.kind,
                stdin,
                stdout_rx: spawn_line_reader(stdout),
                stderr_rx: spawn_line_reader(stderr),
                child,
            };

            let ready_cwd = match await_session_ready(&mut io, Duration::from_secs(10)).await {
                Ok(cwd) => cwd,
                Err(e) => {
                    let _ = sync_ctrl.send_cmd(b'K', Duration::from_secs(1)).await;
                    let _ = io.child.kill().await;
                    let _ = io.child.wait().await;
                    let _ = leaf_guard.finish_and_remove().await;
                    return Err(e);
                }
            };

            // Disarm ExecLeafGuard and hand cgroup cleanup ownership to PersistentSessionHandle.
            let (cg_mgr, cg_leaf) = leaf_guard.into_parts();
            let now = Utc::now();
            let meta = Arc::new(Mutex::new(SessionMeta {
                session_id: session_id.clone(),
                sandbox_id: req.sandbox_id.clone(),
                kind: req.req.kind,
                status: SessionStatus::Running,
                cwd: ready_cwd,
                exec_count: 0,
                idle_timeout_secs,
                created_at: now,
                last_active_at: now,
                exit_code: None,
                error: None,
            }));
            let info = meta.lock().await.to_info();
            let handle = Arc::new(PersistentSessionHandle {
                meta,
                io: Arc::new(Mutex::new(Some(io))),
                sync_ctrl,
                pid,
                cgroup_mgr: cg_mgr,
                cgroup_leaf: cg_leaf,
                encrypted: profile.encrypted,
            });

            // Re-check cap, closing, slot identity, and self-fence Dekker barrier before publishing!
            let reject_reason: Option<OrchError> = {
                let mut smap = sessions_map.lock().await;
                if slot_closing.load(Ordering::Acquire) || self.is_fenced() {
                    Some(OrchError::conflict(format!(
                        "sandbox '{}' closed or worker fenced while starting session",
                        req.sandbox_id
                    )))
                } else if smap.len() >= MAX_SESSIONS_PER_SANDBOX {
                    Some(OrchError::too_many_requests(format!(
                        "sandbox '{}' reached maximum active persistent sessions ({MAX_SESSIONS_PER_SANDBOX})",
                        req.sandbox_id
                    )))
                } else {
                    smap.insert(session_id.clone(), Arc::clone(&handle));
                    None
                }
            };
            if let Some(err) = reject_reason {
                handle.close_gracefully().await;
                return Err(err);
            }
            if let Err(err) = self
                .verify_same_slot(
                    &req.sandbox_id,
                    &slot_mtx,
                    Some(&req.rsandbox_id),
                    req.lease_epoch,
                )
                .await
            {
                sessions_map.lock().await.remove(&session_id);
                handle.close_gracefully().await;
                return Err(err);
            }
            {
                let mut slot = slot_mtx.lock().await;
                if slot.lease_epoch == req.lease_epoch {
                    slot.last_active_at = Utc::now();
                }
            }
            drop(_op_write);
            Ok(info)
        }
    }

    pub async fn session_list(&self, req: WorkerSessionListRpcRequest) -> Result<Vec<SessionInfo>> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch)
            .await?;
        let sessions_map = Arc::clone(&slot_mtx.lock().await.sessions);
        let handles: Vec<Arc<PersistentSessionHandle>> =
            sessions_map.lock().await.values().cloned().collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(h.info().await);
        }
        out.sort_by_key(|s| s.created_at);
        Ok(out)
    }

    pub async fn session_exec(
        &self,
        req: WorkerSessionExecRpcRequest,
    ) -> Result<SessionExecResponse> {
        self.session_exec_inner(req, None).await
    }

    pub async fn session_exec_stream(
        self: &Arc<Self>,
        req: WorkerSessionExecRpcRequest,
    ) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        self.ensure_not_fenced()?;
        // Pre-validate slot & session existence synchronously before opening stream.
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch)
            .await?;
        let sessions_map = Arc::clone(&slot_mtx.lock().await.sessions);
        if !sessions_map.lock().await.contains_key(&req.session_id) {
            return Err(OrchError::not_found(format!(
                "session '{}' not found in sandbox '{}'",
                req.session_id, req.sandbox_id
            )));
        }

        let (tx, rx) = mpsc::channel::<SessionStreamEvent>(64);
        let worker = Arc::clone(self);
        crate::telemetry::spawn_traced(async move {
            match worker.session_exec_inner(req, Some(tx.clone())).await {
                Ok(resp) => {
                    let _ = tx
                        .send(SessionStreamEvent::Exit {
                            session_id: resp.session_id,
                            exit_code: resp.exit_code,
                            timed_out: resp.timed_out,
                            cwd: resp.cwd,
                            duration_ms: resp.duration_ms,
                            attached_images: resp.attached_images,
                        })
                        .await;
                }
                Err(err) => {
                    let _ = tx
                        .send(SessionStreamEvent::Error {
                            code: err.code.as_str().to_string(),
                            message: err.message,
                        })
                        .await;
                }
            }
        });
        Ok(rx)
    }

    async fn session_exec_inner(
        &self,
        req: WorkerSessionExecRpcRequest,
        stream_tx: Option<mpsc::Sender<SessionStreamEvent>>,
    ) -> Result<SessionExecResponse> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch)
            .await?;
        let (op_lock, profile, slot_kek, sessions_map, services_map, ckpt_mounts) = {
            let slot = slot_mtx.lock().await;
            (
                Arc::clone(&slot.op_lock),
                slot.profile.clone(),
                slot.kek_b64.clone(),
                Arc::clone(&slot.sessions),
                Arc::clone(&slot.services),
                slot.checkpoint_mounts(),
            )
        };

        // Serialize against exec / fs_op / db_op / checkpoint / fork / shutdown via `op_lock`!
        let needs_write = profile.encrypted
            || profile.writable_rootfs
            || profile.sync_strategy == SyncStrategy::WriteThrough;
        let (_op_write, _op_read) = if needs_write {
            (Some(op_lock.write_owned().await), None)
        } else {
            (None, Some(op_lock.read_owned().await))
        };
        self.verify_same_slot(
            &req.sandbox_id,
            &slot_mtx,
            Some(&req.rsandbox_id),
            req.lease_epoch,
        )
        .await?;

        if profile.encrypted {
            let (slot_sessions, slot_services) = {
                let s = slot_mtx.lock().await;
                (Arc::clone(&s.sessions), Arc::clone(&s.services))
            };
            flush_slot_encrypted_sessions_and_services(&slot_sessions, &slot_services, None)
                .await?;
        }

        let handle = sessions_map
            .lock()
            .await
            .get(&req.session_id)
            .cloned()
            .ok_or_else(|| {
                OrchError::not_found(format!(
                    "session '{}' not found in sandbox '{}'",
                    req.session_id, req.sandbox_id
                ))
            })?;

        // For encrypted sandboxes, flush any sibling sessions/services first and sync-in fresh
        // host ciphertext into the target session before evaluating so all sessions see one view.
        if profile.encrypted {
            flush_slot_encrypted_sessions_and_services(
                &sessions_map,
                &services_map,
                Some(&req.session_id),
            )
            .await?;
            handle.sync_in_encrypted().await?;
        }

        let eff_kek: Option<Zeroizing<String>> = req
            .kek_b64
            .as_ref()
            .map(|s| Zeroizing::new(s.clone()))
            .or(slot_kek);

        // Capture pre-eval workspace image inventory if auto_attach_images is requested.
        let before_images: HashMap<String, u64> = if req.req.auto_attach_images {
            let rid = req.rsandbox_id.clone();
            self.run_in_process(
                SyncMode::Manual,
                eff_kek.as_deref().map(String::as_str),
                Some(req.lease_epoch),
                move |mgr| {
                    let mut map = HashMap::new();
                    if let Ok((_, g, _)) = mgr.fs_glob(
                        &rid,
                        &rsandbox::storage::patch::FsGlobOptions {
                            pattern: "**/*.{png,jpg,jpeg,webp,gif}".to_string(),
                            base_path: None,
                            include_dirs: false,
                            max_results: 64,
                        },
                    ) {
                        for e in g.entries {
                            if e.kind == "file" {
                                map.insert(e.path, e.size);
                            }
                        }
                    }
                    Ok(map)
                },
            )
            .await
            .unwrap_or_default()
        } else {
            HashMap::new()
        };

        let timeout_ms = req
            .req
            .timeout_ms
            .unwrap_or(DEFAULT_SESSION_EVAL_TIMEOUT_MS)
            .clamp(100, MAX_SESSION_EVAL_TIMEOUT_MS);
        let max_output = req
            .req
            .max_output_bytes
            .unwrap_or(DEFAULT_SESSION_MAX_OUTPUT_BYTES)
            .clamp(1024, MAX_SESSION_MAX_OUTPUT_BYTES);

        let mut resp = handle
            .eval(&req.req.code, timeout_ms, max_output, stream_tx)
            .await?;

        // Propagate freshly flushed ciphertext into sibling encrypted sessions/services.
        if profile.encrypted {
            sync_in_slot_encrypted_sessions(
                &sessions_map,
                &services_map,
                Some(&req.session_id),
            )
            .await;
        }

        if req.req.auto_attach_images {
            let rid = req.rsandbox_id.clone();
            let attached = self
                .run_in_process(
                    SyncMode::Manual,
                    eff_kek.as_deref().map(String::as_str),
                    Some(req.lease_epoch),
                    move |mgr| Ok(collect_attached_images(mgr, &rid, &before_images)),
                )
                .await
                .unwrap_or_default();
            resp.attached_images = attached;
        }

        // Write-through sync (propagating errors and marking dirty on failure!), otherwise mark
        // slot dirty for background WriteBack checkpoint.
        if profile.sync_strategy == SyncStrategy::WriteThrough && self.store.is_some() {
            let rw_res = self
                .volumes
                .sync_rw_volumes_inner(
                    &req.sandbox_id,
                    &ckpt_mounts,
                    self.store.clone(),
                    Some((&req.rsandbox_id, req.lease_epoch)),
                )
                .await;
            let ws_res = self
                .run_rsandbox_sync_push(
                    &req.rsandbox_id,
                    req.lease_epoch,
                    eff_kek.as_deref().map(String::as_str),
                )
                .await;
            if let Err(err) = rw_res.and(ws_res.map(|_| ())) {
                let mut slot = slot_mtx.lock().await;
                if slot.lease_epoch == req.lease_epoch {
                    slot.dirty = true;
                    slot.last_active_at = Utc::now();
                }
                return Err(err);
            }
        }
        {
            let mut slot = slot_mtx.lock().await;
            if slot.lease_epoch == req.lease_epoch {
                slot.last_active_at = Utc::now();
                if profile.sync_strategy == SyncStrategy::WriteBack {
                    slot.dirty = true;
                }
            }
        }
        Ok(resp)
    }

    pub async fn session_interrupt(&self, req: WorkerSessionControlRpcRequest) -> Result<bool> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch)
            .await?;
        let sessions_map = Arc::clone(&slot_mtx.lock().await.sessions);
        let handle = sessions_map
            .lock()
            .await
            .get(&req.session_id)
            .cloned()
            .ok_or_else(|| {
                OrchError::not_found(format!(
                    "session '{}' not found in sandbox '{}'",
                    req.session_id, req.sandbox_id
                ))
            })?;
        handle.interrupt().await
    }

    pub async fn session_close(&self, req: WorkerSessionControlRpcRequest) -> Result<bool> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch)
            .await?;
        let sessions_map = Arc::clone(&slot_mtx.lock().await.sessions);
        let removed = sessions_map.lock().await.remove(&req.session_id);
        if let Some(handle) = removed {
            handle.close_gracefully().await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Starts a named managed background service inside the sandbox's Linux isolation stack
    /// with bounded ring-buffer log capture and optional readiness regex matching.
    pub async fn service_start(&self, req: WorkerServiceStartRpcRequest) -> Result<ServiceInfo> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req;
            Err(OrchError::bad_request(
                "managed background services require a Linux execution worker node",
            ))
        }

        #[cfg(target_os = "linux")]
        {
            self.ensure_not_fenced()?;
            rsandbox::image::validate_identifier(&req.req.name, "service name")?;
            if req.req.command.is_empty() {
                return Err(OrchError::bad_request(
                    "service start requires a non-empty command array",
                ));
            }
            // Validate env & compile ready_regex BEFORE allocating cgroup leaf or spawning child!
            crate::controller::validate_env_map(&req.req.env)?;
            let compiled_re = compile_service_ready_regex(req.req.ready_regex.as_deref())?;

            let slot_mtx = self
                .get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch)
                .await?;
            let (
                op_lock,
                profile,
                mut resolved_mounts,
                mount_requests,
                slot_kek,
                sessions_map,
                services_map,
                slot_closing,
            ) = {
                let slot = slot_mtx.lock().await;
                (
                    Arc::clone(&slot.op_lock),
                    slot.profile.clone(),
                    slot.resolved_mounts.clone(),
                    slot.mount_requests.clone(),
                    slot.kek_b64.clone(),
                    Arc::clone(&slot.sessions),
                    Arc::clone(&slot.services),
                    Arc::clone(&slot.closing),
                )
            };

            for (req_m, resolved_m) in mount_requests.iter().zip(resolved_mounts.iter_mut()) {
                if req_m.kind == VolumeKind::HostPath {
                    let canon = self.volumes.validate_host_path(&req_m.source).await?;
                    resolved_m.host_source = canon;
                }
            }

            let _op_write = if profile.encrypted {
                let g = op_lock.write_owned().await;
                self.verify_same_slot(
                    &req.sandbox_id,
                    &slot_mtx,
                    Some(&req.rsandbox_id),
                    req.lease_epoch,
                )
                .await?;
                flush_slot_encrypted_sessions_and_services(&sessions_map, &services_map, None)
                    .await?;
                Some(g)
            } else {
                None
            };

            // Reject duplicate running service with the same name; allow replacing an exited/failed one.
            {
                let mut svcs = services_map.lock().await;
                if let Some(existing) = svcs.get(&req.req.name) {
                    let st = existing.state.lock().await.status;
                    if matches!(
                        st,
                        ServiceStatus::Starting | ServiceStatus::Ready | ServiceStatus::Running
                    ) {
                        return Err(OrchError::conflict(format!(
                            "service '{}' is already running in sandbox '{}'",
                            req.req.name, req.sandbox_id
                        )));
                    }
                    if let Some(old) = svcs.remove(&req.req.name) {
                        tokio::spawn(async move { old.stop_gracefully().await });
                    }
                }
                let mut running_count = 0usize;
                for h in svcs.values() {
                    let st = h.state.lock().await.status;
                    if matches!(
                        st,
                        ServiceStatus::Starting | ServiceStatus::Ready | ServiceStatus::Running
                    ) {
                        running_count += 1;
                    }
                }
                if running_count >= MAX_SERVICES_PER_SANDBOX {
                    return Err(OrchError::too_many_requests(format!(
                        "sandbox '{}' reached maximum running background services ({MAX_SERVICES_PER_SANDBOX})",
                        req.sandbox_id
                    )));
                }
            }

            let workdir = rsandbox::config::normalize_sandbox_abs_path(&req.req.workdir)
                .map_err(|e| OrchError::bad_request(e.message))?;
            let eff_cg_mode =
                effective_cgroup_mode(self.cfg.cgroup_mode, profile.limits.cgroup_mode);
            let leaf_id = format!(
                "svc_{}_{}",
                req.req.name,
                rsandbox::crypto::random_token_hex(4)
                    .map_err(|e| OrchError::internal(format!("svc id gen: {e}")))?
            );
            let leaf_guard = self
                .prepare_exec_cgroup_leaf(&req.sandbox_id, &leaf_id, &profile.limits, eff_cg_mode)
                .await?;
            let leaf_path = leaf_guard.leaf_path().map(Path::to_path_buf);

            let (sync_ctrl, ctrl_child_fd) = crate::session_mgr::create_sync_ctrl_socketpair()?;
            let mut cmd = self.base_rsandbox_cmd(SyncMode::Manual);
            cmd.env("RSANDBOX_OWNER_EPOCH", req.lease_epoch.to_string());
            if let Some(req_id) = crate::telemetry::current_request_id() {
                cmd.env("RSANDBOX_REQUEST_ID", req_id);
            }
            cmd.arg("--log-enabled=false");

            let eff_kek = req
                .kek_b64
                .as_deref()
                .or_else(|| slot_kek.as_deref().map(String::as_str));
            let mut key_pipe_r: Option<std::os::fd::OwnedFd> = None;
            if let Some(kb64) = eff_kek {
                key_pipe_r = Some(prepare_key_pipe(kb64)?);
                cmd.arg("--key-fd").arg("3");
            }

            cmd.arg("exec")
                .arg(&req.rsandbox_id)
                .arg("--interactive")
                .arg("--sync-ctrl-fd")
                .arg("4")
                .arg("--cgroup-mode")
                .arg(cgroup_mode_cli_arg(eff_cg_mode))
                .arg("--workdir")
                .arg(&workdir)
                .arg("--timeout-ms")
                .arg("0");
            if let Some(ref kc_keys) = req.req.keychain_keys {
                let kc_json = serde_json::to_string(kc_keys)?;
                cmd.arg("--keychain-keys-json").arg(kc_json);
            }
            if let Some(ref leaf) = leaf_path {
                cmd.arg("--cgroup-leaf").arg(leaf);
            } else if let Some(ref root) = self.cfg.cgroup_root {
                cmd.arg("--cgroup-root").arg(root);
            }
            for (k, v) in &req.req.env {
                cmd.arg("--env").arg(format!("{k}={v}"));
            }
            for m in &resolved_mounts {
                cmd.arg("--mount").arg(m.to_cli_arg());
            }
            cmd.arg("--");
            for arg in &req.req.command {
                cmd.arg(arg);
            }

            cmd.stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            apply_unix_pre_exec_with_ctrl(&mut cmd, key_pipe_r.as_ref(), Some(&ctrl_child_fd));

            if slot_closing.load(Ordering::Acquire) || self.is_fenced() {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is shutting down or worker fenced",
                    req.sandbox_id
                )));
            }

            let child = cmd.spawn().map_err(|e| {
                OrchError::internal(format!("failed to spawn background service: {e}"))
            })?;
            drop(key_pipe_r);
            drop(ctrl_child_fd);

            let has_ready_re = compiled_re.is_some();
            let initial_status = if has_ready_re {
                ServiceStatus::Starting
            } else {
                ServiceStatus::Running
            };
            let now = Utc::now();
            let state = Arc::new(Mutex::new(ServiceState {
                name: req.req.name.clone(),
                sandbox_id: req.sandbox_id.clone(),
                command: req.req.command.clone(),
                workdir,
                status: initial_status,
                started_at: now,
                updated_at: now,
                exit_code: None,
                ready_matched: !has_ready_re,
                error: None,
                logs: RingLogBuffer::default(),
            }));
            let (cg_mgr, cg_leaf) = leaf_guard.into_parts();
            let handle = Arc::new(spawn_managed_service_supervisor(
                child,
                state,
                initial_status,
                compiled_re,
                sync_ctrl,
                cg_mgr,
                cg_leaf,
                profile.encrypted,
            ));

            // Re-verify closing/fence/duplicate/cap atomically before registering!
            let reject_reason: Option<OrchError> = {
                let mut svcs = services_map.lock().await;
                if slot_closing.load(Ordering::Acquire) || self.is_fenced() {
                    Some(OrchError::conflict(format!(
                        "sandbox '{}' closed or worker fenced while starting service",
                        req.sandbox_id
                    )))
                } else if let Some(existing) = svcs.get(&req.req.name)
                    && matches!(
                        existing.state.lock().await.status,
                        ServiceStatus::Starting | ServiceStatus::Ready | ServiceStatus::Running
                    )
                {
                    Some(OrchError::conflict(format!(
                        "service '{}' is already running in sandbox '{}'",
                        req.req.name, req.sandbox_id
                    )))
                } else {
                    svcs.insert(req.req.name.clone(), Arc::clone(&handle));
                    None
                }
            };
            if let Some(err) = reject_reason {
                handle.stop_gracefully().await;
                return Err(err);
            }
            if let Err(err) = self
                .verify_same_slot(
                    &req.sandbox_id,
                    &slot_mtx,
                    Some(&req.rsandbox_id),
                    req.lease_epoch,
                )
                .await
            {
                services_map.lock().await.remove(&req.req.name);
                handle.stop_gracefully().await;
                return Err(err);
            }
            drop(_op_write);

            // Wait for readiness using `watch::Receiver<ServiceStatus>` (lossless, zero lost-wakeup!).
            if let Some(wait_ms) = req.req.wait_ready_ms.filter(|&ms| ms > 0) {
                let cap = Duration::from_millis(wait_ms.min(30_000));
                let deadline = tokio::time::Instant::now() + cap;
                let mut status_rx = handle.status_rx.clone();
                loop {
                    let st = *status_rx.borrow_and_update();
                    if matches!(
                        st,
                        ServiceStatus::Ready
                            | ServiceStatus::Running
                            | ServiceStatus::Exited
                            | ServiceStatus::Failed
                    ) {
                        break;
                    }
                    match tokio::time::timeout_at(deadline, status_rx.changed()).await {
                        Ok(Ok(())) => continue,
                        _ => break,
                    }
                }
            }

            {
                let mut slot = slot_mtx.lock().await;
                if slot.lease_epoch == req.lease_epoch {
                    slot.last_active_at = Utc::now();
                    // Background services may write workspace artifacts while running.
                    slot.dirty = true;
                }
            }
            Ok(handle.info().await)
        }
    }

    pub async fn service_list(&self, req: WorkerServiceListRpcRequest) -> Result<Vec<ServiceInfo>> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch)
            .await?;
        let services_map = Arc::clone(&slot_mtx.lock().await.services);
        let handles: Vec<Arc<ManagedServiceHandle>> =
            services_map.lock().await.values().cloned().collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles {
            out.push(h.info().await);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn service_logs(
        &self,
        req: WorkerServiceLogsRpcRequest,
    ) -> Result<ServiceLogsResponse> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch)
            .await?;
        let services_map = Arc::clone(&slot_mtx.lock().await.services);
        let handle = services_map
            .lock()
            .await
            .get(&req.name)
            .cloned()
            .ok_or_else(|| {
                OrchError::not_found(format!(
                    "service '{}' not found in sandbox '{}'",
                    req.name, req.sandbox_id
                ))
            })?;
        Ok(handle.logs(req.tail, req.since_seq).await)
    }

    pub async fn service_stop(&self, req: WorkerServiceStopRpcRequest) -> Result<bool> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch)
            .await?;
        let services_map = Arc::clone(&slot_mtx.lock().await.services);
        let removed = services_map.lock().await.remove(&req.name);
        if let Some(handle) = removed {
            handle.stop_gracefully().await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Explicit checkpoint: flushes RW data volumes and pushes `/workspace` to Object Storage
    /// verifying storage-layer `lease_epoch`.
    pub async fn checkpoint(
        &self,
        req: WorkerCheckpointRpcRequest,
    ) -> Result<WorkerCheckpointRpcResponse> {
        self.ensure_not_fenced()?;
        let slot_mtx = self
            .get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch)
            .await?;
        let rev = self
            .checkpoint_slot_under_lock(
                &slot_mtx,
                Some(req.lease_epoch),
                req.kek_b64.as_deref(),
                false,
                false,
            )
            .await?;
        Ok(WorkerCheckpointRpcResponse { sync_revision: rev })
    }

    /// Gracefully shuts down a sandbox on this Worker according to `Hibernate | Stop | Destroy`.
    pub async fn shutdown(
        &self,
        req: WorkerShutdownRpcRequest,
    ) -> Result<WorkerShutdownRpcResponse> {
        let _transition = self.transition(&req.sandbox_id).await;
        let slot_opt = self.slots.read().await.get(&req.sandbox_id).cloned();
        rsandbox::image::validate_identifier(&req.rsandbox_id, "sandbox ID")?;
        let receipt = self
            .cfg
            .home_dir
            .join("checkpoints")
            .join(format!("{}.{}.json", req.rsandbox_id, req.lease_epoch));

        // Collapse remote fence check + hibernate receipt fast-path into a single spawn_blocking hop.
        if let Some(store) = self.store.as_ref() {
            let st_clone = Arc::clone(store);
            let rid_clone = req.rsandbox_id.clone();
            let node_id = self.cfg.node_id.clone();
            let expected_epoch = req.lease_epoch;
            let is_hibernate = req.mode == ShutdownMode::Hibernate;
            let cfg_path = self
                .cfg
                .home_dir
                .join("sandboxes")
                .join(&req.rsandbox_id)
                .join("config.json");
            let receipt_clone = receipt.clone();
            let already_evicted_rev = tokio::task::spawn_blocking(move || -> Result<Option<u64>> {
                let owner = rsandbox::storage::object_store::sync::SyncEngine::read_fence(
                    &rid_clone,
                    st_clone.as_ref(),
                )?;
                if let Some(owner) = owner
                    && (owner.lease_epoch != expected_epoch || owner.node_id != node_id)
                {
                    return Err(OrchError::lease_fenced(
                        "worker no longer owns this shutdown",
                    ));
                }
                if is_hibernate && !cfg_path.exists() {
                    let bytes = fs::read(&receipt_clone)?;
                    let rev: u64 = serde_json::from_slice(&bytes)?;
                    let manifest =
                        rsandbox::storage::object_store::sync::SyncEngine::fetch_remote_manifest(
                            &rid_clone,
                            st_clone.as_ref(),
                        )?;
                    if manifest.is_none_or(|m| m.revision != rev) {
                        return Err(OrchError::conflict(
                            "checkpoint receipt does not match remote revision",
                        ));
                    }
                    return Ok(Some(rev));
                }
                Ok(None)
            })
            .await
            .map_err(|e| OrchError::internal(format!("shutdown precheck join error: {e}")))??;

            if let Some(rev) = already_evicted_rev {
                let removed = self.slots.write().await.remove(&req.sandbox_id);
                let holder = if let Some(ref mtx) = removed {
                    mtx.lock().await.mount_holder_key.clone()
                } else {
                    format!("{}:ep:{}", req.sandbox_id, req.lease_epoch)
                };
                self.volumes
                    .release_mounts_for_holder(&req.sandbox_id, &holder, &req.mounts, true)
                    .await;
                if let Some(ref mgr) = self.cgroup_mgr {
                    let m = mgr.clone();
                    let sid = req.sandbox_id.clone();
                    let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
                }
                return Ok(WorkerShutdownRpcResponse {
                    sync_revision: Some(rev),
                    evicted: true,
                });
            }
        }

        struct ClosingResetGuard(Option<Arc<AtomicBool>>);
        impl Drop for ClosingResetGuard {
            fn drop(&mut self) {
                if let Some(flag) = self.0.take() {
                    flag.store(false, Ordering::SeqCst);
                }
            }
        }
        let mut closing_guard = ClosingResetGuard(None);

        let (op_lock, active_execs, slot_sessions, slot_services) = if let Some(ref mtx) = slot_opt
        {
            let slot = mtx.lock().await;
            if req.lease_epoch < slot.lease_epoch {
                return Err(OrchError::lease_fenced(format!(
                    "stale shutdown epoch {} < local epoch {}",
                    req.lease_epoch, slot.lease_epoch
                )));
            }
            // Reject new exec/fs/db/keychain/checkpoint requests immediately while draining!
            slot.closing.store(true, Ordering::SeqCst);
            closing_guard.0 = Some(Arc::clone(&slot.closing));
            (
                Arc::clone(&slot.op_lock),
                Arc::clone(&slot.active_execs),
                Arc::clone(&slot.sessions),
                Arc::clone(&slot.services),
            )
        } else {
            (
                Arc::new(RwLock::new(())),
                Arc::new(Mutex::new(HashMap::new())),
                Arc::new(Mutex::new(HashMap::new())),
                Arc::new(Mutex::new(HashMap::new())),
            )
        };

        // Gracefully stop all persistent sessions & background services BEFORE acquiring the
        // final checkpoint/shutdown write lock so Stage 1 completes final encrypted flushes cleanly.
        close_all_slot_sessions_and_services(&slot_sessions, &slot_services).await;

        // Race exclusive `op_lock.write_owned()` directly against the grace-period signal loop so
        // shutdown neither breaks prematurely while an op still holds `op_lock` nor misses a child
        // spawned concurrently with `closing = true`.
        let _guard = drain_op_lock_write(op_lock, active_execs, req.grace_ms).await;
        // Re-read authoritative `checkpoint_mounts()`, holder key, and KEK *after* acquiring `op_lock.write()`
        // so any `pending_volumes` added by an exec that just exited are included!
        let (mounts, slot_kek, holder_key) = if let Some(ref mtx) = slot_opt {
            let slot = mtx.lock().await;
            (
                slot.checkpoint_mounts(),
                slot.kek_b64.clone(),
                slot.mount_holder_key.clone(),
            )
        } else {
            (
                req.mounts.clone(),
                None,
                format!("{}:ep:{}", req.sandbox_id, req.lease_epoch),
            )
        };
        let kek = req
            .kek_b64
            .as_deref()
            .or_else(|| slot_kek.as_deref().map(String::as_str));

        let mut sync_revision = None;
        let evicted = false;

        match req.mode {
            ShutdownMode::Hibernate => {
                self.volumes
                    .sync_rw_volumes_inner(
                        &req.sandbox_id,
                        &mounts,
                        self.store.clone(),
                        Some((&req.rsandbox_id, req.lease_epoch)),
                    )
                    .await?;
                if self.store.is_some() {
                    let rev = self
                        .run_rsandbox_sync_push(&req.rsandbox_id, req.lease_epoch, kek)
                        .await?;
                    sync_revision = Some(rev);
                    let receipt_clone = receipt.clone();
                    let rid_prune = req.rsandbox_id.clone();
                    let ep_keep = req.lease_epoch;
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let parent = receipt_clone.parent().unwrap();
                        fs::create_dir_all(parent)?;
                        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
                        serde_json::to_writer(tmp.as_file_mut(), &rev)?;
                        tmp.as_file().sync_all()?;
                        tmp.persist(&receipt_clone).map_err(|e| e.error)?;
                        prune_old_receipts(parent, &rid_prune, Some(ep_keep));
                        Ok(())
                    })
                    .await
                    .map_err(|e| OrchError::internal(format!("receipt write join error: {e}")))??;
                    // Detach slot and disarm `closing_guard` BEFORE destructive on-disk eviction
                    // so a mid-evict failure can never re-enable a half-evicted slot, while still
                    // guaranteeing RO dataset holders and cgroup containers are cleaned up on error.
                    if let Some(mtx) = slot_opt.as_ref() {
                        mtx.lock().await.kek_b64 = None;
                    }
                    self.slots.write().await.remove(&req.sandbox_id);
                    closing_guard.0 = None;
                    let evict_res = self.run_rsandbox_sync_evict(&req.rsandbox_id, kek).await;
                    self.volumes
                        .release_mounts_for_holder(&req.sandbox_id, &holder_key, &mounts, true)
                        .await;
                    if let Some(ref mgr) = self.cgroup_mgr {
                        let m = mgr.clone();
                        let sid = req.sandbox_id.clone();
                        let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
                    }
                    evict_res?;
                    return Ok(WorkerShutdownRpcResponse {
                        sync_revision,
                        evicted: true,
                    });
                } else {
                    if let Some(mtx) = slot_opt.as_ref() {
                        mtx.lock().await.kek_b64 = None;
                    }
                    self.slots.write().await.remove(&req.sandbox_id);
                    closing_guard.0 = None;
                    self.volumes
                        .release_mounts_for_holder(&req.sandbox_id, &holder_key, &mounts, true)
                        .await;
                }
            }
            ShutdownMode::Stop => {
                self.volumes
                    .sync_rw_volumes_inner(
                        &req.sandbox_id,
                        &mounts,
                        self.store.clone(),
                        Some((&req.rsandbox_id, req.lease_epoch)),
                    )
                    .await?;
                if self.store.is_some() {
                    let rev = self
                        .run_rsandbox_sync_push(&req.rsandbox_id, req.lease_epoch, kek)
                        .await?;
                    sync_revision = Some(rev);
                }
                let cleared = if let Some(mtx) = slot_opt {
                    let mut slot = mtx.lock().await;
                    slot.dirty = false;
                    slot.kek_b64 = None;
                    std::mem::take(&mut slot.pending_volumes)
                } else {
                    Vec::new()
                };
                // Unload the stopped slot from memory and release RO dataset pins while preserving
                // local workspace + RW volume dirs on disk for fast local restart, ensuring stale
                // direct `LeaseTicket` RPCs cannot mutate a `Stopped` sandbox.
                self.slots.write().await.remove(&req.sandbox_id);
                closing_guard.0 = None;
                if !cleared.is_empty() {
                    self.volumes
                        .evict_rw_volume_dirs(&req.sandbox_id, &cleared)
                        .await;
                }
                self.volumes
                    .release_mounts_for_holder(&req.sandbox_id, &holder_key, &mounts, false)
                    .await;
            }
            ShutdownMode::Destroy => {
                // Re-verify remote lease ownership *after* grace drain and op_lock before deleting remote objects!
                if !req.keep_remote {
                    self.verify_remote_fence(&req.rsandbox_id, req.lease_epoch, "remote destroy")
                        .await?;
                }
                // Detach slot and disarm `closing_guard` BEFORE destructive deletion so a partial
                // failure cannot re-open a half-deleted slot to subsequent RPCs, while always
                // releasing RO dataset holders and sandbox cgroup dirs even on destroy error.
                if let Some(mtx) = slot_opt.as_ref() {
                    mtx.lock().await.kek_b64 = None;
                }
                self.slots.write().await.remove(&req.sandbox_id);
                closing_guard.0 = None;
                let rid_destroy = req.rsandbox_id.clone();
                let keep_remote = req.keep_remote;
                let owner_epoch = (!req.keep_remote).then_some(req.lease_epoch);
                let destroy_res: Result<()> = match self
                    .run_in_process(SyncMode::Manual, kek, owner_epoch, move |mgr| {
                        mgr.destroy(&rid_destroy, keep_remote).map(|_| ())
                    })
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(e) if e.code == crate::error::OrchErrorCode::NotFound => {
                        if !req.keep_remote
                            && let Some(store) = &self.store
                        {
                            let st_clone = Arc::clone(store);
                            let rid_clone = req.rsandbox_id.clone();
                            let ep = req.lease_epoch;
                            tokio::task::spawn_blocking(move || -> rsandbox::error::Result<()> {
                                if let Some(fence) =
                                    rsandbox::storage::object_store::sync::SyncEngine::read_fence(
                                        &rid_clone,
                                        st_clone.as_ref(),
                                    )?
                                    && fence.lease_epoch > ep
                                {
                                    return Err(rsandbox::error::SandboxError::new(
                                        rsandbox::error::ErrorCode::LeaseFenced,
                                        format!(
                                            "cannot delete remote sandbox '{rid_clone}' at stale epoch {ep} (active epoch {})",
                                            fence.lease_epoch
                                        ),
                                    ));
                                }
                                rsandbox::storage::object_store::sync::SyncEngine::delete_remote_sandbox(
                                    &rid_clone,
                                    None,
                                    st_clone.as_ref(),
                                )?;
                                Ok(())
                            })
                            .await
                            .map_err(|e| OrchError::internal(format!("delete join error: {e}")))?
                            .map_err(OrchError::from)
                        } else {
                            Ok(())
                        }
                    }
                    Err(e) => Err(e),
                };
                let ckpt_dir = self.cfg.home_dir.join("checkpoints");
                let rid_prune = req.rsandbox_id.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    prune_old_receipts(&ckpt_dir, &rid_prune, None);
                })
                .await;
                self.volumes
                    .release_mounts_for_holder(&req.sandbox_id, &holder_key, &mounts, true)
                    .await;
                if let Some(ref mgr) = self.cgroup_mgr {
                    let m = mgr.clone();
                    let sid = req.sandbox_id.clone();
                    let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
                }
                destroy_res?;
                return Ok(WorkerShutdownRpcResponse {
                    sync_revision,
                    evicted: true,
                });
            }
        }

        if let Some(ref mgr) = self.cgroup_mgr {
            let m = mgr.clone();
            let sid = req.sandbox_id.clone();
            let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
        }

        Ok(WorkerShutdownRpcResponse {
            sync_revision,
            evicted,
        })
    }

    async fn quarantine_local_slot(&self, sandbox_id: &str, epoch: u64) {
        tracing::warn!(
            sandbox_id = %sandbox_id,
            node_id = %self.cfg.node_id,
            lease_epoch = epoch,
            "quarantining stale local sandbox slot"
        );
        let Some(mtx) = self.slots.read().await.get(sandbox_id).cloned() else {
            return;
        };
        let (op_lock, active_execs, q_sessions, q_services, mount_requests, holder_key) = {
            let mut slot = mtx.lock().await;
            if slot.lease_epoch != epoch {
                return;
            }
            slot.closing.store(true, Ordering::SeqCst);
            slot.kek_b64 = None;
            (
                Arc::clone(&slot.op_lock),
                Arc::clone(&slot.active_execs),
                Arc::clone(&slot.sessions),
                Arc::clone(&slot.services),
                slot.mount_requests.clone(),
                slot.mount_holder_key.clone(),
            )
        };
        // Kill active execs immediately first, then tear down sessions/services concurrently in
        // a detached task so heartbeat ack processing NEVER stalls behind a stuck session!
        let running: Vec<(u32, Option<PathBuf>)> = active_execs
            .lock()
            .await
            .values()
            .map(|r| (r.pid, r.cgroup_leaf.clone()))
            .collect();
        for (pid, leaf) in running {
            if let Some(ref lp) = leaf {
                kill_cgroup_dir(lp);
            }
            kill_process_group(pid, true);
        }
        let q_sess_bg = Arc::clone(&q_sessions);
        let q_svc_bg = Arc::clone(&q_services);
        crate::telemetry::spawn_traced(async move {
            close_all_slot_sessions_and_services(&q_sess_bg, &q_svc_bg).await;
        });

        // Fast synchronous path when neither a lifecycle transition nor any in-flight exec holds
        // locks: acquire `transition_lock` + `op_lock` BEFORE removing the slot so `wake`/`shutdown`
        // can never overlap with a draining quarantined slot, and RO mounts stay pinned until drained.
        let tlock = get_or_create_transition_lock(&self.transitions, sandbox_id).await;
        if let Ok(_tguard) = tlock.clone().try_lock_owned()
            && let Ok(_op_guard) = op_lock.clone().try_write_owned()
        {
            let still_same = {
                let mut slots = self.slots.write().await;
                if slots.get(sandbox_id).is_some_and(|cur| Arc::ptr_eq(cur, &mtx)) {
                    slots.remove(sandbox_id);
                    true
                } else {
                    false
                }
            };
            if still_same {
                // A lease revocation does not attest that local dirty data has been replicated.
                self.volumes
                    .release_mounts_for_holder(sandbox_id, &holder_key, &mount_requests, false)
                    .await;
                if let Some(ref mgr) = self.cgroup_mgr
                    && !self.slots.read().await.contains_key(sandbox_id)
                {
                    let m = mgr.clone();
                    let sid = sandbox_id.to_string();
                    let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
                }
            }
            return;
        }

        // Contended path: offload transition-serialized drain + slot removal + cleanup so
        // heartbeat acks never block while still strictly synchronizing with `wake`/`shutdown`.
        let vols = Arc::clone(&self.volumes);
        let cg_mgr = self.cgroup_mgr.clone();
        let slots = Arc::clone(&self.slots);
        let sbx_owned = sandbox_id.to_string();
        crate::telemetry::spawn_traced(async move {
            let _tguard = tlock.lock_owned().await;
            let _op_guard = drain_op_lock_write(op_lock, active_execs, 0).await;
            let removed = {
                let mut map = slots.write().await;
                if map.get(&sbx_owned).is_some_and(|cur| Arc::ptr_eq(cur, &mtx)) {
                    map.remove(&sbx_owned);
                    true
                } else {
                    false
                }
            };
            if removed {
                vols.release_mounts_for_holder(&sbx_owned, &holder_key, &mount_requests, false)
                    .await;
                if let Some(mgr) = cg_mgr
                    && !slots.read().await.contains_key(&sbx_owned)
                {
                    let _ = tokio::task::spawn_blocking(move || mgr.remove_sandbox(&sbx_owned))
                        .await;
                }
            }
        });
    }

    async fn kill_all_active_execs(&self) {
        let slots: Vec<Arc<Mutex<LocalSandboxSlot>>> =
            self.slots.read().await.values().cloned().collect();
        // Phase 1: immediately SIGKILL all active execs across EVERY sandbox before awaiting any teardown.
        let mut session_targets = Vec::with_capacity(slots.len());
        for mtx in slots {
            let (active, sessions, services) = {
                let s = mtx.lock().await;
                (
                    Arc::clone(&s.active_execs),
                    Arc::clone(&s.sessions),
                    Arc::clone(&s.services),
                )
            };
            let running: Vec<(u32, Option<PathBuf>)> = active
                .lock()
                .await
                .values()
                .map(|r| (r.pid, r.cgroup_leaf.clone()))
                .collect();
            for (pid, leaf) in running {
                if let Some(ref lp) = leaf {
                    kill_cgroup_dir(lp);
                }
                kill_process_group(pid, true);
            }
            session_targets.push((sessions, services));
        }
        // Phase 2: tear down all sessions/services concurrently (bounded per-session teardown).
        stream::iter(session_targets)
            .for_each_concurrent(16, |(sessions, services)| async move {
                close_all_slot_sessions_and_services(&sessions, &services).await;
            })
            .await;
    }

    async fn prepare_exec_cgroup_leaf(
        &self,
        sandbox_id: &str,
        exec_id: &str,
        limits: &rsandbox::config::ResourceLimits,
        effective_mode: CgroupMode,
    ) -> Result<ExecLeafGuard> {
        if effective_mode == CgroupMode::Off {
            return Ok(ExecLeafGuard::new(None, None));
        }
        let Some(ref mgr) = self.cgroup_mgr else {
            if effective_mode == CgroupMode::Required {
                return Err(OrchError::internal(format!(
                    "worker '{}' cannot enforce cgroups v2 (required by policy) for sandbox '{sandbox_id}'",
                    self.cfg.node_id
                )));
            }
            return Ok(ExecLeafGuard::new(None, None));
        };
        let m = mgr.clone();
        let sid = sandbox_id.to_string();
        let eid = exec_id.to_string();
        let lim = limits.clone();
        match tokio::task::spawn_blocking(move || m.create_exec_leaf(&sid, &eid, &lim, effective_mode))
            .await
            .map_err(|e| OrchError::internal(format!("cgroup leaf join error: {e}")))?
        {
            Ok(leaf) => Ok(ExecLeafGuard::new(Some(mgr.clone()), Some(leaf))),
            Err(e) if effective_mode == CgroupMode::Required => Err(e.into()),
            Err(_) => Ok(ExecLeafGuard::new(None, None)),
        }
    }

    fn ensure_not_fenced(&self) -> Result<()> {
        if self.is_fenced() {
            return Err(OrchError::lease_fenced(format!(
                "worker '{}' is self-fenced after losing controller heartbeat",
                self.cfg.node_id
            )));
        }
        Ok(())
    }

    async fn get_fenced_slot(
        &self,
        sandbox_id: &str,
        lease_epoch: u64,
    ) -> Result<Arc<Mutex<LocalSandboxSlot>>> {
        self.get_fenced_slot_checked(sandbox_id, None, lease_epoch)
            .await
    }

    async fn get_fenced_slot_checked(
        &self,
        sandbox_id: &str,
        expected_rsandbox_id: Option<&str>,
        lease_epoch: u64,
    ) -> Result<Arc<Mutex<LocalSandboxSlot>>> {
        let slot_mtx = self
            .slots
            .read()
            .await
            .get(sandbox_id)
            .cloned()
            .ok_or_else(|| {
                OrchError::not_found(format!(
                    "sandbox '{sandbox_id}' is not loaded on worker '{}'",
                    self.cfg.node_id
                ))
            })?;
        self.ensure_not_fenced()?;
        {
            let slot = slot_mtx.lock().await;
            if slot.closing.load(Ordering::Acquire) {
                return Err(OrchError::conflict(format!(
                    "sandbox '{sandbox_id}' is shutting down on worker '{}'",
                    self.cfg.node_id
                )));
            }
            if lease_epoch != slot.lease_epoch {
                return Err(OrchError::lease_fenced(format!(
                    "lease epoch mismatch for sandbox '{sandbox_id}': request={lease_epoch}, worker={}",
                    slot.lease_epoch
                )));
            }
            if let Some(expected_rid) = expected_rsandbox_id
                && slot.rsandbox_id != expected_rid
            {
                return Err(OrchError::lease_fenced(format!(
                    "rsandbox_id mismatch for sandbox '{sandbox_id}': request={expected_rid}, worker={}",
                    slot.rsandbox_id
                )));
            }
        }
        Ok(slot_mtx)
    }

    async fn verify_same_slot(
        &self,
        sandbox_id: &str,
        expected_slot: &Arc<Mutex<LocalSandboxSlot>>,
        expected_rsandbox_id: Option<&str>,
        lease_epoch: u64,
    ) -> Result<()> {
        let cur = self
            .get_fenced_slot_checked(sandbox_id, expected_rsandbox_id, lease_epoch)
            .await?;
        if !Arc::ptr_eq(&cur, expected_slot) {
            return Err(OrchError::lease_fenced(format!(
                "sandbox '{sandbox_id}' slot was replaced while awaiting op_lock"
            )));
        }
        Ok(())
    }

    fn next_exec_id(&self) -> String {
        let n = self.exec_seq.fetch_add(1, Ordering::Relaxed);
        format!("ex_{}_{n}", Utc::now().timestamp_millis())
    }

    fn base_rsandbox_cmd(&self, sync_mode: SyncMode) -> Command {
        let mut cmd = Command::new(&self.cfg.rsandbox_bin);
        cmd.kill_on_drop(true);
        // Scrub orchestrator/daemon secrets from the child environment (KEK is delivered solely
        // over `--key-fd 3`, and daemon tokens/DB URLs must never reach child processes).
        cmd.env_remove("RSANDBOX_MASTER_KEY")
            .env_remove("RSANDBOX_KEY_FILE");
        static SCRUB_ENV_KEYS: std::sync::OnceLock<Vec<std::ffi::OsString>> =
            std::sync::OnceLock::new();
        let scrub_keys = SCRUB_ENV_KEYS.get_or_init(|| {
            std::env::vars_os()
                .filter_map(|(k, _)| {
                    k.to_str()
                        .is_some_and(|ks| ks.starts_with("RSANDBOXD_"))
                        .then_some(k)
                })
                .collect()
        });
        for k in scrub_keys {
            cmd.env_remove(k);
        }
        cmd.arg("--home").arg(&self.cfg.home_dir);
        cmd.arg("--sync-mode").arg(match sync_mode {
            SyncMode::Auto => "auto",
            SyncMode::Manual => "manual",
            SyncMode::Off => "off",
        });
        if let Some(ref sc) = self.cfg.store {
            cmd.arg("--store-url").arg(&sc.store_url);
            if let Some(ref ep) = sc.s3_endpoint {
                cmd.arg("--s3-endpoint").arg(ep);
            }
            cmd.arg("--s3-region").arg(&sc.s3_region);
            // Pass S3 credentials via child env (never process argv!) and explicitly set path-style.
            if let Some(ref ak) = sc.s3_access_key {
                cmd.env("RSANDBOX_S3_ACCESS_KEY", ak);
            }
            if let Some(ref sk) = sc.s3_secret_key {
                cmd.env("RSANDBOX_S3_SECRET_KEY", sk);
            }
            cmd.env(
                "RSANDBOX_S3_PATH_STYLE",
                if sc.s3_path_style { "true" } else { "false" },
            );
        }
        cmd
    }

    async fn run_rsandbox_create(
        &self,
        profile: &SandboxProfile,
        extra_env: &BTreeMap<String, String>,
        kek_b64: Option<&str>,
    ) -> Result<(String, Option<u64>)> {
        let mut merged_env = profile.env.clone();
        merged_env.extend(extra_env.clone());
        let env_pairs: Vec<String> = merged_env
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        let create_args = CreateArgs {
            name: None,
            image: profile.image.clone(),
            writable_rootfs: profile.writable_rootfs,
            sync_rootfs_upper: false,
            sync_sealed_bins: false,
            storage_driver: profile.storage_driver,
            allow_cmds: profile
                .allow_cmds
                .as_ref()
                .filter(|c| !c.is_empty())
                .cloned(),
            net: Some(profile.network_policy),
            bind_cli_net: profile.bind_cli_net.clone(),
            max_net_mb: profile.max_net_mb,
            allow_private_net: profile.allow_private_net,
            limits_json: Some(serde_json::to_string(&profile.limits)?),
            quota_mb: 512,
            timeout_ms: 30_000,
            memory_mb: None,
            memory_high_mb: None,
            memory_swap_mb: None,
            address_space_mb: None,
            cpu_cores: None,
            cpu_weight: None,
            pids_max: None,
            cgroup_mode: profile.limits.cgroup_mode,
            encrypted: profile.encrypted,
            env: env_pairs,
        };
        let (cfg, rev) = self
            .run_in_process(SyncMode::Manual, kek_b64, None, move |mgr| {
                mgr.create(&create_args)
            })
            .await?;
        Ok((cfg.id, rev))
    }

    async fn run_rsandbox_sync_push(
        &self,
        rsandbox_id: &str,
        lease_epoch: u64,
        kek_b64: Option<&str>,
    ) -> Result<u64> {
        let rid = rsandbox_id.to_string();
        let sum = self
            .run_in_process(SyncMode::Manual, kek_b64, Some(lease_epoch), move |mgr| {
                mgr.sync_push_with_fence(&rid, false, Some(lease_epoch))
            })
            .await?;
        Ok(sum.revision)
    }

    async fn run_rsandbox_sync_pull(
        &self,
        rsandbox_id: &str,
        force: bool,
        kek_b64: Option<&str>,
    ) -> Result<Option<u64>> {
        let rid = rsandbox_id.to_string();
        let sum = self
            .run_in_process(SyncMode::Manual, kek_b64, None, move |mgr| {
                mgr.sync_pull(&rid, force)
            })
            .await?;
        Ok(Some(sum.revision))
    }

    async fn run_rsandbox_sync_evict(
        &self,
        rsandbox_id: &str,
        kek_b64: Option<&str>,
    ) -> Result<()> {
        let rid = rsandbox_id.to_string();
        let _ = self
            .run_in_process(SyncMode::Manual, kek_b64, None, move |mgr| {
                mgr.sync_evict(&rid)
            })
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_tracked_exec(
        &self,
        sandbox_id: &str,
        rsandbox_id: &str,
        exec_id: &str,
        lease_epoch: u64,
        req: &ExecRequest,
        mounts: &[DataMountSpec],
        sync_mode: SyncMode,
        kek_b64: Option<&str>,
        active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
        slot_closing: &AtomicBool,
        stream_stdio: bool,
        cgroup_leaf: Option<&Path>,
        cgroup_mode: CgroupMode,
    ) -> Result<(tokio::process::Child, ActiveExecGuard)> {
        self.ensure_not_fenced()?;
        if slot_closing.load(Ordering::Acquire) {
            return Err(OrchError::conflict(format!(
                "sandbox '{sandbox_id}' is shutting down on worker '{}'",
                self.cfg.node_id
            )));
        }

        let (mut cmd, key_pipe_r) = self.build_exec_command(
            rsandbox_id,
            lease_epoch,
            req,
            mounts,
            sync_mode,
            kek_b64,
            stream_stdio,
            cgroup_leaf,
            cgroup_mode,
        )?;

        let mut child = cmd
            .spawn()
            .map_err(|e| OrchError::internal(format!("failed to spawn rsandbox exec: {e}")))?;
        drop(key_pipe_r);

        let child_pid = child.id();
        let leaf_owned = cgroup_leaf.map(Path::to_path_buf);
        let active_guard = ActiveExecGuard {
            active_execs: Arc::clone(&active_execs),
            exec_id: exec_id.to_string(),
            pid: child_pid,
            cgroup_leaf: leaf_owned.clone(),
            armed: true,
        };
        if let Some(pid) = child_pid {
            active_execs.lock().await.insert(
                exec_id.to_string(),
                RunningExec {
                    info: ActiveExecInfo {
                        exec_id: exec_id.to_string(),
                        sandbox_id: sandbox_id.to_string(),
                        command: req.command.clone(),
                        started_at: Utc::now(),
                    },
                    pid,
                    cgroup_leaf: leaf_owned,
                },
            );
        }

        // Dekker store-load barrier: re-check self-fence and slot-closing AFTER registering
        // the child PID in `active_execs` so a concurrent `check_self_fence`, `shutdown`, or
        // `quarantine_local_slot` can never miss this child process.
        if self.is_fenced() {
            drop(active_guard);
            let _ = child.wait().await;
            return Err(OrchError::lease_fenced(format!(
                "worker '{}' became self-fenced while spawning exec",
                self.cfg.node_id
            )));
        }
        if slot_closing.load(Ordering::SeqCst) {
            drop(active_guard);
            let _ = child.wait().await;
            return Err(OrchError::conflict(format!(
                "sandbox '{sandbox_id}' started shutting down while spawning exec"
            )));
        }

        if let (Some(stdin_data), Some(mut child_stdin)) = (req.stdin.clone(), child.stdin.take()) {
            tokio::spawn(async move {
                let _ = child_stdin.write_all(stdin_data.as_bytes()).await;
                let _ = child_stdin.shutdown().await;
            });
        }

        Ok((child, active_guard))
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_and_collect_exec(
        &self,
        sandbox_id: &str,
        rsandbox_id: &str,
        exec_id: &str,
        lease_epoch: u64,
        req: &ExecRequest,
        mounts: &[DataMountSpec],
        sync_mode: SyncMode,
        kek_b64: Option<&str>,
        active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
        slot_closing: &AtomicBool,
        slot_mtx: &Arc<Mutex<LocalSandboxSlot>>,
        extra_guard: &mut Option<MountsRollbackGuard>,
        leaf_guard: ExecLeafGuard,
        cgroup_mode: CgroupMode,
    ) -> Result<ExecResponse> {
        let (mut child, mut active_guard) = self
            .spawn_tracked_exec(
                sandbox_id,
                rsandbox_id,
                exec_id,
                lease_epoch,
                req,
                mounts,
                sync_mode,
                kek_b64,
                Arc::clone(&active_execs),
                slot_closing,
                false,
                leaf_guard.leaf_path(),
                cgroup_mode,
            )
            .await?;
        // Transition to dirty/post-spawn recovery ONLY after the child actually spawned.
        slot_mtx.lock().await.dirty = true;
        if let Some(g) = extra_guard.as_mut() {
            g.mark_spawned(Arc::clone(slot_mtx));
        }

        // Cancellation-safe child reaper: if the unary `exec()` future is cancelled mid-command,
        // kill the process group/cgroup leaf and WAIT until the child is fully reaped BEFORE
        // dropping `extra_guard` (which holds `op_lock` and RO mount pins).
        struct UnaryExecCancelGuard {
            child: Option<tokio::process::Child>,
            pid: Option<u32>,
            leaf_path: Option<PathBuf>,
            active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
            exec_id: String,
            leaf_guard: Option<ExecLeafGuard>,
            extra_guard: Option<MountsRollbackGuard>,
        }
        impl Drop for UnaryExecCancelGuard {
            fn drop(&mut self) {
                let Some(mut child) = self.child.take() else {
                    return;
                };
                let pid = self.pid;
                let leaf_path = self.leaf_path.take();
                let active_execs = Arc::clone(&self.active_execs);
                let exec_id = std::mem::take(&mut self.exec_id);
                let leaf_guard = self.leaf_guard.take();
                let extra_guard = self.extra_guard.take();
                if let Some(ref lp) = leaf_path {
                    kill_cgroup_dir(lp);
                }
                if let Some(p) = pid {
                    kill_process_group(p, true);
                }
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = child.wait().await;
                        active_execs.lock().await.remove(&exec_id);
                        if let Some(lg) = leaf_guard {
                            let _ = lg.finish_and_remove().await;
                        }
                        // Drop `extra_guard` (and its `op_lock` permit) ONLY AFTER the child is reaped!
                        drop(extra_guard);
                    });
                }
            }
        }

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let child_pid = child.id();
        let leaf_path = leaf_guard.leaf_path().map(Path::to_path_buf);
        active_guard.disarm();
        let mut cancel_guard = UnaryExecCancelGuard {
            child: Some(child),
            pid: child_pid,
            leaf_path,
            active_execs: Arc::clone(&active_execs),
            exec_id: exec_id.to_string(),
            leaf_guard: Some(leaf_guard),
            extra_guard: extra_guard.take(),
        };

        let out_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut r) = stdout_pipe {
                let _ = r.read_to_end(&mut buf).await;
            }
            buf
        });
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr_pipe {
                let _ = r.read_to_end(&mut buf).await;
            }
            buf
        });

        let status_res = cancel_guard.child.as_mut().unwrap().wait().await;
        // Normal exit: disarm cancel reaper and restore `extra_guard` to caller.
        let _ = cancel_guard.child.take();
        *extra_guard = cancel_guard.extra_guard.take();
        let leaf_guard = cancel_guard.leaf_guard.take().unwrap();
        active_execs.lock().await.remove(exec_id);
        let fallback_usage = leaf_guard.finish_and_remove().await;
        let stdout_bytes = out_task.await.unwrap_or_default();
        let stderr_bytes = err_task.await.unwrap_or_default();
        let status = status_res
            .map_err(|e| OrchError::internal(format!("rsandbox exec wait failed: {e}")))?;

        let raw_out = String::from_utf8_lossy(&stdout_bytes);
        let parsed: Value = serde_json::from_str(raw_out.trim()).map_err(|_| {
            let err_s = String::from_utf8_lossy(&stderr_bytes);
            OrchError::internal(format!(
                "rsandbox exec non-JSON output (status={:?}): stdout='{raw_out}' stderr='{err_s}'",
                status.code()
            ))
        })?;

        if parsed.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(parse_rsandbox_error_envelope(&parsed));
        }

        let data = parsed
            .get("data")
            .ok_or_else(|| OrchError::internal("rsandbox exec JSON missing 'data'"))?;
        let resource_usage: Option<ExecResourceUsage> = data
            .get("resource_usage")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .or(fallback_usage);
        let oom_killed = data
            .get("oom_killed")
            .and_then(|v| v.as_bool())
            .unwrap_or_else(|| resource_usage.as_ref().is_some_and(|u| u.oom_killed));
        Ok(ExecResponse {
            sandbox_id: sandbox_id.to_string(),
            exec_id: exec_id.to_string(),
            node_id: self.cfg.node_id.clone(),
            lease_epoch,
            exit_code: data.get("exit_code").and_then(|v| v.as_i64()).map(|n| n as i32),
            signal: data.get("signal").and_then(|v| v.as_i64()).map(|n| n as i32),
            timed_out: data
                .get("timed_out")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            oom_killed,
            duration_ms: data
                .get("duration_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            stdout: data
                .get("stdout")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            stderr: data
                .get("stderr")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            stdout_truncated: data
                .get("stdout_truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            stderr_truncated: data
                .get("stderr_truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            sync_revision: parsed.get("sync_revision").and_then(|v| v.as_u64()),
            resource_usage,
        })
    }
}

async fn get_or_create_transition_lock(
    transitions: &TransitionMap,
    id: &str,
) -> Arc<Mutex<()>> {
    let mut entries = transitions.lock().await;
    entries.retain(|_, lock| lock.strong_count() > 0);
    if let Some(existing) = entries.get(id).and_then(std::sync::Weak::upgrade) {
        existing
    } else {
        let lock = Arc::new(Mutex::new(()));
        entries.insert(id.into(), Arc::downgrade(&lock));
        lock
    }
}

async fn transition_lock(
    transitions: &TransitionMap,
    id: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    let lock = get_or_create_transition_lock(transitions, id).await;
    lock.lock_owned().await
}

async fn remove_sandbox_cgroup_if_unloaded(
    mgr: WorkerCgroupManager,
    transitions: Arc<TransitionMap>,
    slots: Arc<SlotMap>,
    sandbox_id: String,
) {
    let _transition = transition_lock(&transitions, &sandbox_id).await;
    if slots.read().await.contains_key(&sandbox_id) {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || mgr.remove_sandbox(&sandbox_id)).await;
}

#[allow(clippy::too_many_arguments)]
fn record_exec_outcome(
    mode: &'static str,
    sandbox_id: &str,
    node_id: &str,
    lease_epoch: u64,
    exec_id: &str,
    elapsed_secs: f64,
    duration_ms: u64,
    exit_code: Option<i32>,
    timed_out: bool,
    oom_killed: bool,
    usage: Option<&ExecResourceUsage>,
) {
    let outcome = if timed_out {
        "timeout"
    } else if oom_killed {
        "oom_killed"
    } else if exit_code == Some(0) {
        "ok"
    } else {
        "nonzero_exit"
    };
    crate::telemetry::record_exec(
        mode,
        outcome,
        elapsed_secs,
        oom_killed,
        usage.and_then(|u| u.pids_rejected),
        usage.and_then(|u| u.cpu_throttled_us),
    );
    tracing::info!(
        sandbox_id = %sandbox_id,
        node_id = %node_id,
        lease_epoch,
        exec_id = %exec_id,
        mode,
        exit_code = ?exit_code,
        timed_out,
        oom_killed,
        duration_ms,
        "worker exec completed"
    );
}

#[allow(clippy::too_many_arguments)]
fn record_exec_error(
    mode: &'static str,
    sandbox_id: &str,
    node_id: &str,
    lease_epoch: u64,
    exec_id: &str,
    elapsed_secs: f64,
    oom_killed: bool,
    usage: Option<&ExecResourceUsage>,
    error: &dyn std::fmt::Display,
) {
    crate::telemetry::record_exec(
        mode,
        "error",
        elapsed_secs,
        oom_killed,
        usage.and_then(|u| u.pids_rejected),
        usage.and_then(|u| u.cpu_throttled_us),
    );
    tracing::warn!(
        sandbox_id = %sandbox_id,
        node_id = %node_id,
        lease_epoch,
        exec_id = %exec_id,
        mode,
        error = %error,
        "worker exec failed"
    );
}

fn decode_kek_b64(kek_b64: Option<&str>) -> Result<Option<Kek>> {
    let Some(kb64) = kek_b64 else {
        return Ok(None);
    };
    let raw = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(kb64)
            .map_err(|_| OrchError::bad_request("invalid base64 KEK payload"))?,
    );
    if raw.len() > 4096 {
        return Err(OrchError::bad_request(
            "KEK payload exceeds 4096-byte limit",
        ));
    }
    Ok(Some(Kek::from_raw_material(&raw)?))
}

fn scan_local_images_and_digests(home_dir: &Path) -> (Vec<String>, BTreeMap<String, String>) {
    let mut digests = rsandbox::image::ImageManager::hydrated_image_digests(home_dir);
    let mut images: Vec<_> = digests.keys().cloned().collect();
    let img_dir = home_dir.join("images");
    if let Ok(rd) = fs::read_dir(&img_dir) {
        for ent in rd.flatten() {
            let Some(name) = ent.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if digests.contains_key(&name)
                || name.starts_with('.')
                || rsandbox::image::validate_identifier(&name, "image").is_err()
            {
                continue;
            }
            let manifest_path = ent.path().join("manifest.json");
            if manifest_path.is_file() {
                if let Ok(raw) = fs::read(&manifest_path)
                    && let Ok(manifest) = serde_json::from_slice::<rsandbox::image::ImageManifest>(&raw)
                    && let Some(digest) = manifest.digest
                {
                    digests.insert(name.clone(), digest);
                }
                images.push(name);
                continue;
            }
            // Also detect S3-hydrated versioned image generations cached under
            // `images/<name>/.versions/<digest>/rootfs` so workers report accurate locality.
            let versions_dir = ent.path().join(".versions");
            if let Ok(vrd) = fs::read_dir(&versions_dir) {
                let mut newest: Option<(std::time::SystemTime, String)> = None;
                for vent in vrd.flatten() {
                    let vpath = vent.path();
                    if !vpath.join("rootfs").is_dir() {
                        continue;
                    }
                    let Some(vname) = vent.file_name().to_str().map(str::to_string) else {
                        continue;
                    };
                    if vname.starts_with('.') {
                        continue;
                    }
                    let vdigest = fs::read(vpath.join("manifest.json"))
                        .ok()
                        .and_then(|raw| {
                            serde_json::from_slice::<rsandbox::image::ImageManifest>(&raw).ok()
                        })
                        .and_then(|m| m.digest)
                        .unwrap_or(vname);
                    let mtime = vent
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::UNIX_EPOCH);
                    if newest.as_ref().is_none_or(|(prev, _)| mtime > *prev) {
                        newest = Some((mtime, vdigest));
                    }
                }
                if let Some((_, digest)) = newest {
                    digests.insert(name.clone(), digest);
                    images.push(name);
                }
            }
        }
    }
    images.sort();
    (images, digests)
}

fn prune_old_receipts(dir: &Path, rsandbox_id: &str, keep_epoch: Option<u64>) {
    let prefix = format!("{rsandbox_id}.");
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(rest) = name_str
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix(".json"))
        else {
            continue;
        };
        if let Ok(ep) = rest.parse::<u64>()
            && keep_epoch.is_none_or(|keep| ep < keep)
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

/// Streams stdout/stderr bytes in 4 KiB chunks while carrying up to 3 incomplete trailing UTF-8
/// bytes across read boundaries so multi-byte characters are never corrupted into U+FFFD.
async fn pump_utf8_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    tx: mpsc::Sender<ExecStreamEvent>,
    is_stderr: bool,
) {
    let mut buf = [0u8; 4096];
    let mut pending: Vec<u8> = Vec::new();
    let emit = |data: String| {
        if is_stderr {
            ExecStreamEvent::Stderr { data }
        } else {
            ExecStreamEvent::Stdout { data }
        }
    };

    loop {
        let n = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = reader.read(&mut buf) => match res {
                Ok(n) => n,
                Err(_) => break,
            },
        };
        if n == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..n]);
        let mut chunk = String::new();
        let mut offset = 0usize;
        while offset < pending.len() {
            match std::str::from_utf8(&pending[offset..]) {
                Ok(valid) => {
                    chunk.push_str(valid);
                    offset = pending.len();
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // SAFETY: `valid_up_to` is guaranteed valid UTF-8 by `std::str::from_utf8`.
                        let valid = std::str::from_utf8(&pending[offset..offset + valid_up_to])
                            .unwrap_or_default();
                        chunk.push_str(valid);
                        offset += valid_up_to;
                    }
                    if let Some(invalid_len) = err.error_len() {
                        chunk.push('\u{FFFD}');
                        offset += invalid_len;
                    } else {
                        // Incomplete trailing UTF-8 sequence (1..=3 bytes): keep for next read.
                        break;
                    }
                }
            }
        }
        if offset > 0 {
            pending.drain(..offset);
        }
        if !chunk.is_empty() && tx.send(emit(chunk)).await.is_err() {
            return;
        }
    }
    if !pending.is_empty() {
        let tail = String::from_utf8_lossy(&pending).into_owned();
        let _ = tx.send(emit(tail)).await;
    }
}

fn parse_rsandbox_error_envelope(v: &Value) -> OrchError {
    let err = v.get("error");
    let msg = err
        .and_then(|e| e.get("message"))
        .and_then(|m| m.as_str())
        .unwrap_or("rsandbox command failed");
    if let Some(code_val) = err.and_then(|e| e.get("code"))
        && let Ok(core_code) = serde_json::from_value::<CoreErrorCode>(code_val.clone())
    {
        return OrchError::from(SandboxError::new(core_code, msg));
    }
    OrchError::internal(msg)
}

#[cfg(unix)]
fn prepare_key_pipe(kek_b64: &str) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    let mut raw = base64::engine::general_purpose::STANDARD
        .decode(kek_b64)
        .map_err(|_| OrchError::bad_request("invalid base64 KEK payload"))?;
    if raw.len() > 4096 {
        raw.zeroize();
        return Err(OrchError::bad_request(
            "KEK payload exceeds 4096-byte anonymous pipe buffer limit",
        ));
    }

    let mut fds = [0i32; 2];
    #[cfg(target_os = "linux")]
    let pipe_rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let pipe_rc = unsafe {
        let rc = libc::pipe(fds.as_mut_ptr());
        if rc == 0 {
            libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC);
        }
        rc
    };
    if pipe_rc != 0 {
        raw.zeroize();
        return Err(OrchError::internal(format!(
            "pipe() for --key-fd failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let r_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    let w_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };

    let mut written = 0;
    while written < raw.len() {
        let n = unsafe {
            libc::write(
                std::os::fd::AsRawFd::as_raw_fd(&w_fd),
                raw[written..].as_ptr() as *const libc::c_void,
                raw.len() - written,
            )
        };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            raw.zeroize();
            return Err(OrchError::internal("failed to write KEK to anonymous pipe"));
        }
        if n == 0 {
            raw.zeroize();
            return Err(OrchError::internal("unexpected zero write to KEK pipe"));
        }
        written += n as usize;
    }
    raw.zeroize();
    drop(w_fd);
    Ok(r_fd)
}

#[cfg(unix)]
fn apply_unix_pre_exec(cmd: &mut Command, key_pipe_r: Option<&std::os::fd::OwnedFd>) {
    apply_unix_pre_exec_with_ctrl(cmd, key_pipe_r, None);
}

#[cfg(unix)]
fn apply_unix_pre_exec_with_ctrl(
    cmd: &mut Command,
    key_pipe_r: Option<&std::os::fd::OwnedFd>,
    sync_ctrl_r: Option<&std::os::fd::OwnedFd>,
) {
    use std::os::fd::AsRawFd;
    let raw_key_fd = key_pipe_r.map(|f| f.as_raw_fd());
    let raw_ctrl_fd = sync_ctrl_r.map(|f| f.as_raw_fd());
    unsafe {
        cmd.pre_exec(move || {
            // Put every `rsandbox` child into its own process group so `kill_exec` / self-fence
            // can atomically signal the entire process tree.
            let _ = libc::setpgid(0, 0);

            // Handle any FD overlap between source FDs and target FDs (3 = key_fd, 4 = sync_ctrl_fd).
            let mut key_src = raw_key_fd;
            let mut ctrl_src = raw_ctrl_fd;
            if let Some(kf) = key_src
                && kf == 4
            {
                let moved = libc::fcntl(kf, libc::F_DUPFD_CLOEXEC, 5);
                if moved < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                key_src = Some(moved);
            }
            if let Some(cf) = ctrl_src
                && cf == 3
            {
                let moved = libc::fcntl(cf, libc::F_DUPFD_CLOEXEC, 5);
                if moved < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                ctrl_src = Some(moved);
            }

            if let Some(src_fd) = key_src {
                if src_fd == 3 {
                    let flags = libc::fcntl(3, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                } else if libc::dup2(src_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if let Some(src_fd) = ctrl_src {
                if src_fd == 4 {
                    let flags = libc::fcntl(4, libc::F_GETFD);
                    if flags >= 0 {
                        libc::fcntl(4, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
                    }
                } else if libc::dup2(src_fd, 4) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

struct DirCleanupGuard(Option<PathBuf>);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = rsandbox::image::force_remove_dir_all(&dir);
                });
            } else {
                let _ = rsandbox::image::force_remove_dir_all(&dir);
            }
        }
    }
}

async fn flush_slot_encrypted_sessions_and_services(
    sessions: &Arc<Mutex<HashMap<String, Arc<PersistentSessionHandle>>>>,
    services: &Arc<Mutex<HashMap<String, Arc<ManagedServiceHandle>>>>,
    skip_session_id: Option<&str>,
) -> Result<()> {
    let sess_list: Vec<Arc<PersistentSessionHandle>> = {
        let map = sessions.lock().await;
        map.iter()
            .filter(|(id, _)| skip_session_id != Some(id.as_str()))
            .map(|(_, h)| Arc::clone(h))
            .collect()
    };
    for s in sess_list {
        if let Err(e) = s.flush_encrypted().await {
            tracing::warn!(error = %e, "encrypted session flush_encrypted failed");
            return Err(e);
        }
    }
    let svc_list: Vec<Arc<ManagedServiceHandle>> =
        services.lock().await.values().cloned().collect();
    for svc in svc_list {
        if let Err(e) = svc.flush_encrypted().await {
            tracing::warn!(error = %e, "encrypted service flush_encrypted failed");
            return Err(e);
        }
    }
    Ok(())
}

async fn sync_in_slot_encrypted_sessions(
    sessions: &Arc<Mutex<HashMap<String, Arc<PersistentSessionHandle>>>>,
    services: &Arc<Mutex<HashMap<String, Arc<ManagedServiceHandle>>>>,
    skip_session_id: Option<&str>,
) {
    let sess_list: Vec<Arc<PersistentSessionHandle>> = {
        let map = sessions.lock().await;
        map.iter()
            .filter(|(id, _)| skip_session_id != Some(id.as_str()))
            .map(|(_, h)| Arc::clone(h))
            .collect()
    };
    for s in sess_list {
        let _ = s.sync_in_encrypted().await;
    }
    let svc_list: Vec<Arc<ManagedServiceHandle>> =
        services.lock().await.values().cloned().collect();
    for svc in svc_list {
        let _ = svc.sync_in_encrypted().await;
    }
}

async fn close_all_slot_sessions_and_services(
    sessions: &Arc<Mutex<HashMap<String, Arc<PersistentSessionHandle>>>>,
    services: &Arc<Mutex<HashMap<String, Arc<ManagedServiceHandle>>>>,
) {
    let drained_sessions: Vec<Arc<PersistentSessionHandle>> =
        sessions.lock().await.drain().map(|(_, v)| v).collect();
    let drained_services: Vec<Arc<ManagedServiceHandle>> =
        services.lock().await.drain().map(|(_, v)| v).collect();
    let s_fut = stream::iter(drained_sessions).for_each_concurrent(8, |s| async move {
        s.close_gracefully().await;
    });
    let svc_fut = stream::iter(drained_services).for_each_concurrent(8, |svc| async move {
        svc.stop_gracefully().await;
    });
    tokio::join!(s_fut, svc_fut);
}

#[cfg(unix)]
fn kill_process_group(pid: u32, force: bool) {
    if pid == 0 {
        return;
    }
    let Ok(pid_t) = libc::pid_t::try_from(pid) else {
        return;
    };
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    unsafe {
        let _ = libc::kill(-pid_t, sig);
        let _ = libc::kill(pid_t, sig);
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: u32, _force: bool) {}

/// Helper to locate the sibling `rsandbox` executable next to `rsandboxd` or in PATH.
pub fn discover_rsandbox_binary(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("rsandbox");
        if sibling.is_file() {
            return sibling;
        }
        // In `cargo test`, test binary is in `target/debug/deps/`; binary is in `target/debug/rsandbox`
        if let Some(parent_dir) = dir.parent() {
            let parent_bin = parent_dir.join("rsandbox");
            if parent_bin.is_file() {
                return parent_bin;
            }
        }
    }
    PathBuf::from("rsandbox")
}

#[cfg(test)]
mod lease_tests {
    use super::*;

    #[tokio::test]
    async fn contended_heartbeat_and_delayed_ack_preserve_workspace() {
        let home = tempfile::tempdir().unwrap();
        let worker = Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: "node".into(),
                rsandbox_bin: "rsandbox".into(),
                home_dir: home.path().into(),
                store: None,
                max_sandboxes: 1,
                cache_budget_bytes: 0,
                allowed_host_mount_roots: Vec::new(),
                labels: BTreeMap::new(),
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Auto,
            })
            .unwrap(),
        );
        let path = home.path().join("sandboxes/local/workspace/data");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "only local copy").unwrap();
        let slot = Arc::new(Mutex::new(LocalSandboxSlot {
            sandbox_id: "instance".into(),
            rsandbox_id: "local".into(),
            lease_epoch: 7,
            mount_holder_key: "instance:ep:7".into(),
            profile: serde_json::from_value(serde_json::json!({"name": "default"})).unwrap(),
            mount_requests: Vec::new(),
            pending_volumes: Vec::new(),
            resolved_mounts: Vec::new(),
            dirty: true,
            closing: Arc::new(AtomicBool::new(false)),
            last_active_at: Utc::now(),
            last_checkpoint_at: Instant::now(),
            kek_b64: None,
            op_lock: Arc::new(RwLock::new(())),
            active_execs: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            services: Arc::new(Mutex::new(HashMap::new())),
        }));
        worker
            .slots
            .write()
            .await
            .insert("instance".into(), slot.clone());
        let busy = slot.lock().await;
        let heartbeat = worker.snapshot_heartbeat_request();
        tokio::pin!(heartbeat);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut heartbeat)
                .await
                .is_err()
        );
        drop(busy);
        let snapshot = heartbeat.await;
        assert_eq!(snapshot.held_leases["instance"], 7);
        slot.lock().await.lease_epoch = 8;
        worker
            .record_controller_ack(Instant::now(), &snapshot.held_leases, &BTreeMap::new())
            .await;
        assert!(worker.get_fenced_slot("instance", 8).await.is_ok());
        let latest = worker.snapshot_heartbeat_request().await;
        worker
            .record_controller_ack(Instant::now(), &latest.held_leases, &BTreeMap::new())
            .await;
        assert!(worker.get_fenced_slot("instance", 8).await.is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "only local copy");
    }

    #[tokio::test]
    async fn test_pass5_same_epoch_wake_preserves_writeback_and_stop_unloads_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("worker");
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let store_url = format!("file://{}", bucket.display());

        // Import minimal local image into worker home
        let rootfs = tmp.path().join("rootfs");
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();
        let ctx = AppContext {
            home_dir: home.clone(),
            sync_mode: SyncMode::Manual,
            object_store_cfg: None,
            master_kek: None,
        };
        rsandbox::image::import::import_image(&ctx, "p5-img", &rootfs, false, None).unwrap();

        let worker = Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: "node-p5".into(),
                rsandbox_bin: "rsandbox".into(),
                home_dir: home.clone(),
                store: Some(WorkerStoreConfig {
                    store_url,
                    s3_endpoint: None,
                    s3_region: "us-east-1".into(),
                    s3_access_key: None,
                    s3_secret_key: None,
                    s3_path_style: true,
                }),
                max_sandboxes: 4,
                cache_budget_bytes: 0,
                allowed_host_mount_roots: Vec::new(),
                labels: BTreeMap::new(),
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Auto,
            })
            .unwrap(),
        );
        let prof: SandboxProfile = serde_json::from_value(serde_json::json!({
            "name": "p5-wb",
            "image": "p5-img",
            "sync_strategy": "write_back"
        }))
        .unwrap();

        // 1) Wake a Write-Back sandbox at epoch 1
        let wake1 = worker
            .wake(WorkerWakeRequest {
                sandbox_id: "sbx_p5".into(),
                rsandbox_id: None,
                profile: prof.clone(),
                lease_epoch: 1,
                mounts: Vec::new(),
                env: BTreeMap::new(),
                kek_b64: None,
            })
            .await
            .unwrap();
        let rsbx_id = wake1.rsandbox_id.clone();

        // Write dirty uncheckpointed data in `/workspace` (Write-Back => not pushed yet)
        worker
            .fs_op(WorkerFsRpcRequest {
                sandbox_id: "sbx_p5".into(),
                rsandbox_id: rsbx_id.clone(),
                lease_epoch: 1,
                op: "write".into(),
                path: "/workspace/dirty.txt".into(),
                content: Some("UNCHECKPOINTED_DATA".into()),
                encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                append: false,
                recursive: false,
                max_bytes: 0,
                patch_spec: None,
                dry_run: false,
                glob_opts: None,
                grep_opts: None,
                kek_b64: None,
            })
            .await
            .unwrap();

        // 2) Duplicate same-epoch wake MUST be an idempotent no-op preserving local Write-Back edits!
        let wake_dup = worker
            .wake(WorkerWakeRequest {
                sandbox_id: "sbx_p5".into(),
                rsandbox_id: Some(rsbx_id.clone()),
                profile: prof.clone(),
                lease_epoch: 1,
                mounts: Vec::new(),
                env: BTreeMap::new(),
                kek_b64: None,
            })
            .await
            .unwrap();
        assert_eq!(wake_dup.rsandbox_id, rsbx_id);
        assert!(!wake_dup.hydrated_from_remote);
        let read_back = worker
            .fs_op(WorkerFsRpcRequest {
                sandbox_id: "sbx_p5".into(),
                rsandbox_id: rsbx_id.clone(),
                lease_epoch: 1,
                op: "read".into(),
                path: "/workspace/dirty.txt".into(),
                content: None,
                encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                append: false,
                recursive: false,
                max_bytes: 4096,
                patch_spec: None,
                dry_run: false,
                glob_opts: None,
                grep_opts: None,
                kek_b64: None,
            })
            .await
            .unwrap();
        assert_eq!(read_back["content"], "UNCHECKPOINTED_DATA");

        // 3) ShutdownMode::Stop MUST unload the slot so stale direct LeaseTickets are rejected,
        //    while keeping local workspace files intact on disk.
        let stop_resp = worker
            .shutdown(WorkerShutdownRpcRequest {
                sandbox_id: "sbx_p5".into(),
                rsandbox_id: rsbx_id.clone(),
                lease_epoch: 1,
                mode: ShutdownMode::Stop,
                grace_ms: 500,
                keep_remote: false,
                mounts: Vec::new(),
                kek_b64: None,
            })
            .await
            .unwrap();
        assert!(!stop_resp.evicted);
        let stale_err = worker
            .list_active_execs_fenced("sbx_p5", 1)
            .await
            .unwrap_err();
        assert_eq!(stale_err.code, crate::error::OrchErrorCode::NotFound);
        assert!(
            home.join("sandboxes")
                .join(&rsbx_id)
                .join("workspace/dirty.txt")
                .is_file(),
            "Stop must preserve local workspace files for fast local restart"
        );
    }

    #[test]
    fn effective_cgroup_mode_precedence_cannot_weaken_host_required() {
        assert_eq!(
            effective_cgroup_mode(CgroupMode::Required, CgroupMode::Off),
            CgroupMode::Required
        );
        assert_eq!(
            effective_cgroup_mode(CgroupMode::Required, CgroupMode::Auto),
            CgroupMode::Required
        );
        assert_eq!(
            effective_cgroup_mode(CgroupMode::Auto, CgroupMode::Required),
            CgroupMode::Required
        );
        assert_eq!(
            effective_cgroup_mode(CgroupMode::Auto, CgroupMode::Off),
            CgroupMode::Off
        );
        assert_eq!(
            effective_cgroup_mode(CgroupMode::Off, CgroupMode::Required),
            CgroupMode::Required
        );
        assert_eq!(
            effective_cgroup_mode(CgroupMode::Off, CgroupMode::Auto),
            CgroupMode::Off
        );
    }

    #[tokio::test]
    async fn test_pass6_transient_self_fence_preserves_dirty_slot_and_wake_validates_before_closing() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("worker");
        let bucket = tmp.path().join("bucket");
        fs::create_dir_all(&bucket).unwrap();
        let store_url = format!("file://{}", bucket.display());

        let worker = Arc::new(
            WorkerEngine::new(WorkerConfig {
                node_id: "node-p6".into(),
                rsandbox_bin: "rsandbox".into(),
                home_dir: home.clone(),
                store: Some(WorkerStoreConfig {
                    store_url,
                    s3_endpoint: None,
                    s3_region: "us-east-1".into(),
                    s3_access_key: None,
                    s3_secret_key: None,
                    s3_path_style: true,
                }),
                max_sandboxes: 4,
                cache_budget_bytes: 0,
                allowed_host_mount_roots: Vec::new(),
                labels: BTreeMap::new(),
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Auto,
            })
            .unwrap(),
        );

        let prof: SandboxProfile = serde_json::from_value(serde_json::json!({
            "name": "p6-wb",
            "image": "p6-img",
            "sync_strategy": "write_back",
            "checkpoint_interval_secs": 1
        }))
        .unwrap();
        let slot = Arc::new(Mutex::new(LocalSandboxSlot {
            sandbox_id: "sbx_p6".into(),
            rsandbox_id: "rsbx_p6".into(),
            lease_epoch: 3,
            mount_holder_key: "sbx_p6:ep:3:1".into(),
            profile: prof.clone(),
            mount_requests: Vec::new(),
            pending_volumes: Vec::new(),
            resolved_mounts: Vec::new(),
            dirty: true,
            closing: Arc::new(AtomicBool::new(false)),
            last_active_at: Utc::now(),
            last_checkpoint_at: Instant::now() - Duration::from_secs(10),
            kek_b64: None,
            op_lock: Arc::new(RwLock::new(())),
            active_execs: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            services: Arc::new(Mutex::new(HashMap::new())),
        }));
        worker
            .slots
            .write()
            .await
            .insert("sbx_p6".into(), Arc::clone(&slot));

        // 1) Transient self-fencing MUST NOT cause `run_checkpoint_tick` to quarantine the dirty slot!
        worker.fenced.store(true, Ordering::SeqCst);
        let err = worker
            .checkpoint_slot_under_lock(&slot, Some(3), None, true, true)
            .await
            .unwrap_err();
        assert_eq!(err.code, crate::error::OrchErrorCode::LeaseFenced);
        assert!(err.message.contains("is self-fenced"));
        worker.run_checkpoint_tick().await;
        assert!(
            worker.slots.read().await.contains_key("sbx_p6"),
            "transient self-fence must never quarantine a dirty Write-Back slot"
        );
        worker.fenced.store(false, Ordering::SeqCst);

        // 2) Higher-epoch `wake()` with invalid resource limits MUST fail BEFORE setting `closing = true`
        //    or disrupting the existing healthy slot!
        let mut bad_prof = prof.clone();
        bad_prof.limits.cpu_weight = Some(999_999); // invalid (> 10000)
        let wake_err = worker
            .wake(WorkerWakeRequest {
                sandbox_id: "sbx_p6".into(),
                rsandbox_id: Some("rsbx_p6".into()),
                profile: bad_prof,
                lease_epoch: 4,
                mounts: Vec::new(),
                env: BTreeMap::new(),
                kek_b64: None,
            })
            .await
            .unwrap_err();
        assert_eq!(wake_err.code, crate::error::OrchErrorCode::BadRequest);
        assert!(
            !slot.lock().await.closing.load(Ordering::Acquire),
            "invalid higher-epoch wake must not strand existing slot in closing=true"
        );
        assert!(worker.get_fenced_slot("sbx_p6", 3).await.is_ok());
    }
}
