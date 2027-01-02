use crate::error::{OrchError, OrchErrorCode, Result};
use crate::model::{
    ActiveExecInfo, ExecRequest, ExecResponse, ExecStreamEvent, NodeCapabilities, SandboxProfile,
    ServiceInfo, ServiceLogsResponse, ServiceStatus, SessionExecResponse, SessionInfo,
    SessionStatus, SessionStreamEvent, ShutdownMode, SyncStrategy, VolumeKind, VolumeMountRequest,
    WorkerCheckpointRpcRequest, WorkerCheckpointRpcResponse, WorkerDbRpcRequest,
    WorkerExecRpcRequest, WorkerForkRpcRequest, WorkerFsDownloadRpcRequest, WorkerFsRpcRequest, WorkerHeartbeatRequest,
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
    PersistentSessionHandle, collect_attached_images, snapshot_attachment_digests,
};
#[cfg(target_os = "linux")]
use crate::session_mgr::{
    DEFAULT_SESSION_IDLE_TIMEOUT_SECS, MAX_SERVICES_PER_SANDBOX, MAX_SESSION_IDLE_TIMEOUT_SECS,
    MAX_SESSIONS_PER_SANDBOX, NODE_REPL_DRIVER, PYTHON_REPL_DRIVER, RingLogBuffer, ServiceState,
    SessionIo, SessionMeta, Stage1SyncCtrl, await_session_ready, compile_service_ready_regex,
    spawn_line_reader, spawn_managed_service_supervisor,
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
use rsandbox::storage::object_store::{
    ObjectStore, build_object_store_with_s3_provider, parse_object_store_config_with_session,
};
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

pub struct WorkerFsDownloadStream {
    pub path: String,
    pub size: Option<u64>,
    pub rx: mpsc::Receiver<std::result::Result<bytes::Bytes, std::io::Error>>,
    pub abort_err: Arc<std::sync::Mutex<Option<String>>>,
}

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

pub const MAX_TOTAL_SERVICES_PER_SANDBOX: usize = 32;
pub const MAX_PTYS_PER_SANDBOX: usize = 8;

fn should_scrub_child_env_key(k: &str) -> bool {
    k.starts_with("RSANDBOXD_") || k.starts_with("RSANDBOX_VAULT_") || k.starts_with("VAULT_")
}

fn ensure_vault_keychain_allowed(
    has_vault_keychain: bool,
    resolved_keychain_values: Option<&BTreeMap<String, String>>,
    keychain_keys: Option<&[String]>,
) -> Result<()> {
    let explicitly_isolated = keychain_keys.is_some_and(|ks| ks.is_empty());
    if has_vault_keychain && resolved_keychain_values.is_none() && !explicitly_isolated {
        return Err(OrchError::forbidden(
            "sandbox uses Vault keychain references and requires the Controller API",
        ).with_pre_exec_fallback_safe());
    }
    Ok(())
}

fn effective_cgroup_mode(worker_mode: CgroupMode, profile_mode: CgroupMode) -> CgroupMode {
    match worker_mode {
        CgroupMode::Required => CgroupMode::Required,
        CgroupMode::Off => if profile_mode == CgroupMode::Required { CgroupMode::Required } else { CgroupMode::Off },
        CgroupMode::Auto => profile_mode,
    }
}

fn cgroup_mode_cli_arg(mode: CgroupMode) -> &'static str {
    match mode { CgroupMode::Auto => "auto", CgroupMode::Required => "required", CgroupMode::Off => "off" }
}

fn sync_mode_for(s: SyncStrategy) -> SyncMode {
    match s { SyncStrategy::WriteBack => SyncMode::Manual, SyncStrategy::WriteThrough => SyncMode::Auto }
}

fn is_exclusive_exec(profile: &SandboxProfile, mounts: &[DataMountSpec], has_extra_mounts: bool) -> bool {
    profile.encrypted || profile.writable_rootfs || profile.sync_strategy == SyncStrategy::WriteThrough
        || has_extra_mounts || mounts.iter().any(|m| m.mode == rsandbox::config::MountAccessMode::Rw)
}

type OpLockGuards = (Option<OwnedRwLockWriteGuard<()>>, Option<OwnedRwLockReadGuard<()>>);
type TransitionMap = Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>;
type SlotMap = RwLock<HashMap<String, Arc<Mutex<LocalSandboxSlot>>>>;
type SessionMap = Arc<Mutex<HashMap<String, Arc<PersistentSessionHandle>>>>;
type ReapingSessions = Arc<Mutex<Vec<Arc<PersistentSessionHandle>>>>;
type ServiceMap = Arc<Mutex<HashMap<String, Arc<ManagedServiceHandle>>>>;
#[derive(Clone)]
struct PtySlotEntry {
    ctrl: Stage1SyncCtrl,
    closing: Arc<AtomicBool>,
    discarded: Arc<AtomicBool>,
    pid: Option<u32>,
    cgroup_leaf: Option<PathBuf>,
    encrypted: bool,
}
type PtyCtrlMap = Arc<Mutex<HashMap<String, PtySlotEntry>>>;

struct RunningExec { info: ActiveExecInfo, pid: u32, cgroup_leaf: Option<PathBuf> }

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
    has_vault_keychain: bool,
    closing: Arc<AtomicBool>,
    last_active_at: DateTime<Utc>,
    last_checkpoint_at: Instant,
    kek_b64: Option<Zeroizing<String>>,
    op_lock: Arc<RwLock<()>>,
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    sessions: SessionMap,
    reaping_sessions: ReapingSessions,
    services: ServiceMap,
    ptys: PtyCtrlMap,
}

impl LocalSandboxSlot {
    #[allow(clippy::too_many_arguments)]
    fn new(
        sandbox_id: String, rsandbox_id: String, lease_epoch: u64, mount_holder_key: String,
        profile: SandboxProfile, mount_requests: Vec<VolumeMountRequest>,
        resolved_mounts: Vec<DataMountSpec>, dirty: bool, has_vault_keychain: bool, kek_b64: Option<String>,
    ) -> Self {
        Self {
            sandbox_id, rsandbox_id, lease_epoch, mount_holder_key, profile, mount_requests,
            pending_volumes: Vec::new(), resolved_mounts, dirty, has_vault_keychain,
            closing: Arc::new(AtomicBool::new(false)), last_active_at: Utc::now(),
            last_checkpoint_at: Instant::now(), kek_b64: kek_b64.map(Zeroizing::new),
            op_lock: Arc::new(RwLock::new(())), active_execs: Arc::new(Mutex::new(HashMap::new())),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            reaping_sessions: Arc::new(Mutex::new(Vec::new())),
            services: Arc::new(Mutex::new(HashMap::new())),
            ptys: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn checkpoint_mounts(&self) -> Vec<VolumeMountRequest> {
        let mut mounts = self.mount_requests.clone();
        mounts.extend(self.pending_volumes.clone());
        mounts
    }
}

struct LockedSlot {
    slot_mtx: Arc<Mutex<LocalSandboxSlot>>,
    closing: Arc<AtomicBool>,
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    sessions: SessionMap,
    reaping_sessions: ReapingSessions,
    services: ServiceMap,
    ptys: PtyCtrlMap,
    profile: SandboxProfile,
    resolved_mounts: Vec<DataMountSpec>,
    mount_requests: Vec<VolumeMountRequest>,
    checkpoint_mounts: Vec<VolumeMountRequest>,
    has_vault_keychain: bool,
    slot_kek: Option<Zeroizing<String>>,
    guards: OpLockGuards,
}

async fn touch_slot_epoch(slot_mtx: &Mutex<LocalSandboxSlot>, epoch: u64, set_dirty: Option<bool>) {
    let mut s = slot_mtx.lock().await;
    if s.lease_epoch == epoch {
        s.last_active_at = Utc::now();
        if let Some(d) = set_dirty { s.dirty = d; }
    }
}

struct ActiveExecGuard {
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    exec_id: String,
    pid: Option<u32>,
    cgroup_leaf: Option<PathBuf>,
    armed: bool,
}

impl ActiveExecGuard { fn disarm(&mut self) { self.armed = false; } }

impl Drop for ActiveExecGuard {
    fn drop(&mut self) {
        if !self.armed { return; }
        if let Some(ref leaf) = self.cgroup_leaf { kill_cgroup_dir(leaf); }
        if let Some(pid) = self.pid { kill_process_group(pid, true); }
        let (map, id) = (Arc::clone(&self.active_execs), self.exec_id.clone());
        if let Ok(mut g) = map.try_lock() { g.remove(&id); }
        else if let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn(async move { map.lock().await.remove(&id); }); }
    }
}

struct ExecLeafGuard { mgr: Option<WorkerCgroupManager>, leaf: Option<PathBuf> }

impl ExecLeafGuard {
    fn new(mgr: Option<WorkerCgroupManager>, leaf: Option<PathBuf>) -> Self { Self { mgr, leaf } }
    fn leaf_path(&self) -> Option<&Path> { self.leaf.as_deref() }
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn into_parts(mut self) -> (Option<WorkerCgroupManager>, Option<PathBuf>) { (self.mgr.take(), self.leaf.take()) }

    async fn finish_and_remove(mut self) -> Option<ExecResourceUsage> {
        let (Some(mgr), Some(leaf)) = (self.mgr.take(), self.leaf.take()) else { return None };
        tokio::task::spawn_blocking(move || mgr.finish_and_remove_exec_leaf(&leaf)).await.ok()
    }
}

impl Drop for ExecLeafGuard {
    fn drop(&mut self) {
        if let (Some(mgr), Some(leaf)) = (self.mgr.take(), self.leaf.take()) {
            if let Ok(h) = tokio::runtime::Handle::try_current() {
                h.spawn_blocking(move || { let _ = mgr.finish_and_remove_exec_leaf(&leaf); });
            } else {
                let _ = mgr.finish_and_remove_exec_leaf(&leaf);
            }
        }
    }
}

struct SandboxCgroupGuard(Option<(WorkerCgroupManager, Arc<TransitionMap>, Arc<SlotMap>, String)>);

impl SandboxCgroupGuard {
    fn disarm(&mut self) { self.0 = None; }
    async fn remove_sync(&mut self) {
        if let Some((mgr, _, _, sid)) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || mgr.remove_sandbox(&sid)).await;
        }
    }
}

impl Drop for SandboxCgroupGuard {
    fn drop(&mut self) {
        if let Some((mgr, transitions, slots, sid)) = self.0.take() {
            if let Ok(h) = tokio::runtime::Handle::try_current() {
                h.spawn(async move {
                    let _t = transition_lock(&transitions, &sid).await;
                    if !slots.read().await.contains_key(&sid) {
                        let _ = tokio::task::spawn_blocking(move || mgr.remove_sandbox(&sid)).await;
                    }
                });
            } else {
                mgr.remove_sandbox(&sid);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub struct PtySessionHandle {
    pub child: tokio::process::Child,
    sync_ctrl: Stage1SyncCtrl,
    pty_closing: Arc<AtomicBool>,
    pty_discarded: Arc<AtomicBool>,
    slot_closing: Arc<AtomicBool>,
    slot_kek: Option<Zeroizing<String>>,
    ptys: PtyCtrlMap,
    op_lock: Arc<RwLock<()>>,
    slot_mtx: Arc<Mutex<LocalSandboxSlot>>,
    lease_epoch: u64,
    write_through: bool,
    encrypted: bool,
    sessions: SessionMap,
    services: ServiceMap,
    sandbox_id: String,
    rsandbox_id: String,
    active_guard: ActiveExecGuard,
    _leaf_guard: Option<ExecLeafGuard>,
}

#[cfg(target_os = "linux")]
impl Drop for PtySessionHandle {
    fn drop(&mut self) {
        self.pty_closing.store(true, Ordering::Release);
        let (ptys, id) = (Arc::clone(&self.ptys), self.active_guard.exec_id.clone());
        if let Ok(mut g) = ptys.try_lock() { g.remove(&id); }
        else if let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn(async move { ptys.lock().await.remove(&id); }); }
    }
}

#[cfg(target_os = "linux")]
impl PtySessionHandle {
    pub async fn terminate_and_finish(mut self, worker: &WorkerEngine) -> Option<i32> {
        self.pty_closing.store(true, Ordering::Release);
        // Keep this entry registered in `self.ptys` until Stage 1 `child.wait()` completes so
        // concurrent `snapshot_restore`/`shutdown`/`quarantine` calling
        // `discard_all_slot_sessions_and_services` still discovers and kills the exiting PTY.
        let mut force_killed = false;
        let flush_wait_secs = if self.encrypted || self.write_through { 15 } else { 3 };
        let exit_code = match tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await {
            Ok(Ok(status)) => status.code(),
            _ => {
                // First ask Stage 1 to SIGTERM Stage 2 so Stage 1 stays alive to finish encrypted flush.
                let _ = self.sync_ctrl.send_cmd(b'T', Duration::from_secs(2)).await;
                match tokio::time::timeout(Duration::from_secs(flush_wait_secs), self.child.wait()).await {
                    Ok(Ok(status)) => status.code(),
                    _ => {
                        // Escalate to SIGKILL on Stage 2 ONLY via sync_ctrl so Stage 1 can still flush tmpfs before exiting.
                        let _ = self.sync_ctrl.send_cmd(b'K', Duration::from_secs(2)).await;
                        match tokio::time::timeout(Duration::from_secs(flush_wait_secs), self.child.wait()).await {
                            Ok(Ok(status)) => status.code(),
                            _ => {
                                force_killed = true;
                                if let Some(ref leaf) = self.active_guard.cgroup_leaf { kill_cgroup_dir(leaf); }
                                if let Some(pid) = self.active_guard.pid { kill_process_group(pid, true); }
                                let _ = self.child.kill().await;
                                self.child.wait().await.ok().and_then(|s| s.code())
                            }
                        }
                    }
                }
            }
        };
        self.ptys.lock().await.remove(&self.active_guard.exec_id);
        self.sync_ctrl.close();
        self.active_guard.disarm();
        self.active_guard.active_execs.lock().await.remove(&self.active_guard.exec_id);
        let mut sync_ok = true;
        let mut was_discarded = self.pty_discarded.load(Ordering::Acquire);
        if !was_discarded && (self.encrypted || self.write_through) {
            let _op_w = self.op_lock.write().await;
            let (same_epoch, mounts, live_kek) = {
                let s = self.slot_mtx.lock().await;
                (s.lease_epoch == self.lease_epoch, s.checkpoint_mounts(), s.kek_b64.clone())
            };
            was_discarded = self.pty_discarded.load(Ordering::Acquire);
            if !worker.is_fenced() && !self.slot_closing.load(Ordering::Acquire) && same_epoch && !was_discarded {
                if self.encrypted {
                    let _ = sync_slot_encrypted_children(&self.sessions, &self.services, &self.ptys, None, false).await;
                }
                if self.write_through {
                    if worker.volumes.sync_rw_volumes_inner(&self.sandbox_id, &mounts, worker.store.clone(), Some((&self.rsandbox_id, self.lease_epoch))).await.is_err() {
                        sync_ok = false;
                    }
                    if worker.store.is_some() {
                        let kek = live_kek.as_deref().or(self.slot_kek.as_deref()).map(String::as_str);
                        if worker.run_rsandbox_sync_push(&self.rsandbox_id, self.lease_epoch, kek).await.is_err() {
                            sync_ok = false;
                        }
                    }
                }
            } else {
                sync_ok = false;
            }
        }
        let dirty_update = (!was_discarded && !self.slot_closing.load(Ordering::Acquire))
            .then_some(!self.write_through || force_killed || !sync_ok);
        touch_slot_epoch(&self.slot_mtx, self.lease_epoch, dirty_update).await;
        if let Some(lg) = self._leaf_guard.take() {
            let _ = lg.finish_and_remove().await;
        }
        exit_code
    }
}

struct MountsRollbackGuard {
    volumes: Arc<VolumeManager>,
    sandbox_id: String,
    holder_key: String,
    mounts: Vec<VolumeMountRequest>,
    rw_incarnations: Vec<(VolumeMountRequest, String)>,
    evict_rw_on_drop: bool,
    dirty_slot: Option<Arc<Mutex<LocalSandboxSlot>>>,
    op_guards: Option<OpLockGuards>,
    armed: bool,
}

impl MountsRollbackGuard {
    fn new(volumes: Arc<VolumeManager>, sandbox_id: String, holder_key: String, mounts: Vec<VolumeMountRequest>, evict_rw_on_drop: bool) -> Self {
        let armed = !mounts.is_empty();
        Self { volumes, sandbox_id, holder_key, mounts, rw_incarnations: Vec::new(), evict_rw_on_drop, dirty_slot: None, op_guards: None, armed }
    }
    fn with_rw_incarnations(mut self, rw_incarnations: Vec<(VolumeMountRequest, String)>) -> Self { self.rw_incarnations = rw_incarnations; self }
    fn with_op_guards(mut self, guards: OpLockGuards) -> Self { self.op_guards = Some(guards); self }
    fn mark_spawned(&mut self, slot_mtx: Arc<Mutex<LocalSandboxSlot>>) { self.evict_rw_on_drop = false; self.dirty_slot = Some(slot_mtx); }
    fn was_spawned(&self) -> bool { self.dirty_slot.is_some() }
    fn disarm(&mut self) { self.armed = false; }
}

impl Drop for MountsRollbackGuard {
    fn drop(&mut self) {
        if !self.armed || self.mounts.is_empty() { return; }
        let (vols, sbx_id, holder, mounts, rw_incarnations, evict_rw, dirty_slot, op_guards) = (
            Arc::clone(&self.volumes), self.sandbox_id.clone(), self.holder_key.clone(),
            std::mem::take(&mut self.mounts), std::mem::take(&mut self.rw_incarnations),
            self.evict_rw_on_drop, self.dirty_slot.take(), self.op_guards.take(),
        );
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _hold = op_guards;
                vols.release_mounts_for_holder(&sbx_id, &holder, &mounts, false).await;
                if evict_rw {
                    if !rw_incarnations.is_empty() {
                        vols.evict_rw_volume_dirs_if_matching(&sbx_id, &rw_incarnations).await;
                    }
                } else if let Some(slot_mtx) = dirty_slot {
                    let rw: Vec<_> = mounts.into_iter().filter(|m| m.kind == VolumeKind::ObjectStoreRw).collect();
                    if !rw.is_empty() {
                        let mut slot = slot_mtx.lock().await;
                        slot.dirty = true;
                        for m in rw { if !slot.pending_volumes.contains(&m) { slot.pending_volumes.push(m); } }
                    }
                }
            });
        }
    }
}

struct PreparedExec {
    slot_mtx: Arc<Mutex<LocalSandboxSlot>>,
    slot_closing: Arc<AtomicBool>,
    active_execs: Arc<Mutex<HashMap<String, RunningExec>>>,
    sessions: SessionMap,
    services: ServiceMap,
    ptys: PtyCtrlMap,
    profile: SandboxProfile,
    all_mounts: Vec<DataMountSpec>,
    kek_owned: Option<Zeroizing<String>>,
    extra_holder_key: String,
    extra_guard: MountsRollbackGuard,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum ExecCmdMode { UnaryJson, StreamStdio, Tty, Interactive }

fn kill_running_list(running: &[(u32, Option<PathBuf>)], force: bool) {
    for (pid, leaf) in running {
        if force && let Some(lp) = leaf { kill_cgroup_dir(lp); }
        kill_process_group(*pid, force);
    }
}

async fn drain_op_lock_write(
    op_lock: Arc<RwLock<()>>, active_execs: Arc<Mutex<HashMap<String, RunningExec>>>, grace_ms: u64,
) -> OwnedRwLockWriteGuard<()> {
    let write_fut = op_lock.write_owned();
    tokio::pin!(write_fut);
    let deadline = Instant::now() + Duration::from_millis(grace_ms);
    let mut signaled: HashSet<u32> = HashSet::new();
    loop {
        let running: Vec<_> = active_execs.lock().await.values().map(|r| (r.pid, r.cgroup_leaf.clone())).collect();
        if Instant::now() >= deadline {
            kill_running_list(&running, true);
        } else {
            for (pid, _) in running { if signaled.insert(pid) { kill_process_group(pid, false); } }
        }
        tokio::select! {
            biased;
            g = &mut write_fut => return g,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

async fn finalize_quarantine_slot(
    slots: &SlotMap, vols: &VolumeManager, cg_mgr: Option<&WorkerCgroupManager>,
    sandbox_id: &str, mtx: &Arc<Mutex<LocalSandboxSlot>>, holder_key: &str, mounts: &[VolumeMountRequest],
) {
    let removed = {
        let mut map = slots.write().await;
        map.get(sandbox_id).is_some_and(|c| Arc::ptr_eq(c, mtx)) && map.remove(sandbox_id).is_some()
    };
    if removed {
        vols.release_mounts_for_holder(sandbox_id, holder_key, mounts, false).await;
        if let Some(mgr) = cg_mgr && !slots.read().await.contains_key(sandbox_id) {
            let (m, sid) = (mgr.clone(), sandbox_id.to_string());
            let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
        }
    }
}

fn spawn_read_all<R: AsyncRead + Unpin + Send + 'static>(pipe: Option<R>) -> tokio::task::JoinHandle<Vec<u8>> {
    const MAX_COLLECT_BYTES: u64 = 64 * 1024 * 1024;
    tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(r) = pipe {
            let _ = r.take(MAX_COLLECT_BYTES).read_to_end(&mut buf).await;
        }
        buf
    })
}

/// Executes `rsandbox` subprocesses on a node with strict lease-epoch fencing, `--key-fd` KEK injection,
/// process-group isolation, Write-Back checkpointing, streaming stdio, and LRU dataset caching.
pub struct WorkerEngine {
    pub cfg: WorkerConfig,
    pub capabilities: NodeCapabilities,
    cgroup_mgr: Option<WorkerCgroupManager>,
    store: Option<Arc<dyn ObjectStore>>,
    s3_session_token: Option<Zeroizing<String>>,
    s3_creds_provider: Option<rsandbox::config::S3CredentialsProvider>,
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
        Self::new_with_s3_options(cfg, None, None)
    }

    pub fn new_with_s3_options(
        cfg: WorkerConfig,
        s3_session_token: Option<String>,
        s3_creds_provider: Option<rsandbox::config::S3CredentialsProvider>,
    ) -> Result<Self> {
        fs::create_dir_all(&cfg.home_dir)?;
        if cfg.store.is_none() {
            let ctx = AppContext {
                home_dir: cfg.home_dir.clone(), sync_mode: SyncMode::Off,
                object_store_cfg: None, master_kek: None,
            };
            rsandbox::image::bootstrap::ensure_bundled_default(&ctx)?;
        }
        let cgroup_mgr = WorkerCgroupManager::init(&cfg.node_id, cfg.cgroup_root.as_deref(), cfg.cgroup_mode)?;
        let mut capabilities = NodeCapabilities::detect_local_with_cgroup_root(cfg.cgroup_root.as_deref());
        if let Some(ref mgr) = cgroup_mgr {
            let cg = mgr.capabilities();
            (capabilities.cgroup_v2, capabilities.cgroup_controllers) = (cg.available, cg.controllers.clone());
        } else if cfg.cgroup_mode == CgroupMode::Off {
            capabilities.cgroup_v2 = false;
            capabilities.cgroup_controllers.clear();
        }
        let store = cfg.store.as_ref().map(|sc| -> Result<Arc<dyn ObjectStore>> {
            let (mut ak, mut sk, mut st) = (
                sc.s3_access_key.clone(),
                sc.s3_secret_key.clone(),
                s3_session_token.clone(),
            );
            if (ak.is_none() || sk.is_none())
                && let Some(ref prov) = s3_creds_provider
            {
                let live = prov()?;
                if ak.is_none() { ak = Some(live.access_key.clone()); }
                if sk.is_none() { sk = Some(live.secret_key.clone()); }
                if st.is_none() { st = live.session_token.clone(); }
            }
            let parsed = parse_object_store_config_with_session(
                &sc.store_url, sc.s3_endpoint.clone(), sc.s3_region.clone(),
                ak, sk, st, sc.s3_path_style,
            )?;
            Ok(Arc::from(build_object_store_with_s3_provider(&parsed, s3_creds_provider.clone())?))
        }).transpose()?;
        let volumes = Arc::new(VolumeManager::new(&cfg.home_dir, cfg.allowed_host_mount_roots.clone(), cfg.cache_budget_bytes)?);
        Ok(Self {
            cfg, capabilities, cgroup_mgr, store,
            s3_session_token: s3_session_token.map(Zeroizing::new),
            s3_creds_provider,
            volumes,
            transitions: Arc::new(Mutex::new(HashMap::new())), slots: Arc::new(RwLock::new(HashMap::new())),
            fenced: AtomicBool::new(false), last_controller_ack: Mutex::new(Instant::now()),
            exec_seq: AtomicU64::new(1), wake_seq: AtomicU64::new(1),
            metrics_enabled: AtomicBool::new(crate::telemetry::is_metrics_enabled()),
        })
    }

    pub fn set_metrics_enabled(&self, enabled: bool) { self.metrics_enabled.store(enabled, Ordering::Relaxed); }
    pub fn metrics_enabled(&self) -> bool { self.metrics_enabled.load(Ordering::Relaxed) }
    pub fn is_fenced(&self) -> bool { self.fenced.load(Ordering::SeqCst) }

    pub async fn slot_has_vault_keychain(&self, sandbox_id: &str) -> bool {
        let Some(slot_mtx) = self.slots.read().await.get(sandbox_id).cloned() else {
            return false;
        };
        slot_mtx.lock().await.has_vault_keychain
    }

    pub async fn refresh_prometheus_gauges(&self) {
        crate::telemetry::refresh_worker_gauges(&self.cfg.node_id, self.slots.read().await.len(), self.volumes.cache_used_bytes().await, self.is_fenced());
    }

    async fn transition(&self, id: &str) -> tokio::sync::OwnedMutexGuard<()> { transition_lock(&self.transitions, id).await }

    async fn remove_sandbox_cgroup(&self, sandbox_id: &str) {
        if let Some(ref mgr) = self.cgroup_mgr {
            let (m, sid) = (mgr.clone(), sandbox_id.to_string());
            let _ = tokio::task::spawn_blocking(move || m.remove_sandbox(&sid)).await;
        }
    }

    async fn prepare_sandbox_cgroup(
        &self, sandbox_id: &str, limits: &rsandbox::config::ResourceLimits, eff_cg_mode: CgroupMode, bad_req_on_missing: bool,
    ) -> Result<SandboxCgroupGuard> {
        if eff_cg_mode == CgroupMode::Required && self.cgroup_mgr.is_none() {
            return Err(if bad_req_on_missing {
                OrchError::bad_request("cgroup_mode=required is set, but worker cgroups v2 manager is unavailable")
            } else {
                OrchError::internal(format!("worker '{}' cannot enforce cgroups v2 (required by policy) for sandbox '{sandbox_id}'", self.cfg.node_id))
            });
        }
        let mut guard = SandboxCgroupGuard(None);
        if let Some(ref mgr) = self.cgroup_mgr && eff_cg_mode != CgroupMode::Off {
            let (m, sid, lim) = (mgr.clone(), sandbox_id.to_string(), limits.clone());
            tokio::task::spawn_blocking(move || m.prepare_sandbox(&sid, &lim, eff_cg_mode))
                .await
                .map_err(|e| OrchError::internal(format!("cgroup prepare join error: {e}")))??;
            guard.0 = Some((mgr.clone(), Arc::clone(&self.transitions), Arc::clone(&self.slots), sandbox_id.to_string()));
        }
        Ok(guard)
    }

    async fn write_fence_and_push(&self, rsandbox_id: &str, lease_epoch: u64, kek_b64: Option<&str>) -> Result<Option<u64>> {
        let Some(store) = &self.store else { return Ok(None) };
        let (st, rid, nid) = (Arc::clone(store), rsandbox_id.to_string(), self.cfg.node_id.clone());
        tokio::task::spawn_blocking(move || rsandbox::storage::object_store::sync::SyncEngine::write_fence(&rid, &nid, lease_epoch, st.as_ref()))
            .await.map_err(|e| OrchError::internal(format!("fence join: {e}")))??;
        Ok(Some(self.run_rsandbox_sync_push(rsandbox_id, lease_epoch, kek_b64).await?))
    }

    async fn revalidate_host_mounts(&self, mount_requests: &[VolumeMountRequest], resolved_mounts: &mut [DataMountSpec]) -> Result<()> {
        for (req_m, res_m) in mount_requests.iter().zip(resolved_mounts.iter_mut()) {
            if req_m.kind == VolumeKind::HostPath { res_m.host_source = self.volumes.validate_host_path(&req_m.source).await?; }
        }
        Ok(())
    }

    async fn prepare_lease_mounts(
        &self, sandbox_id: &str, lease_epoch: u64, encrypted: bool, mounts: &[VolumeMountRequest],
        restore_existing: bool, evict_rw_on_drop: bool,
    ) -> Result<(String, Vec<DataMountSpec>, MountsRollbackGuard)> {
        let seq = self.wake_seq.fetch_add(1, Ordering::Relaxed);
        let holder = format!("{sandbox_id}:ep:{lease_epoch}:{seq}");
        let resolved = self.volumes.prepare_mounts_for_lease(sandbox_id, &holder, encrypted, mounts, self.store.clone(), restore_existing).await?;
        let rw_incarnations = if evict_rw_on_drop {
            self.volumes.snapshot_rw_incarnations(sandbox_id, mounts).await
        } else {
            Vec::new()
        };
        let guard = MountsRollbackGuard::new(Arc::clone(&self.volumes), sandbox_id.to_string(), holder.clone(), mounts.to_vec(), evict_rw_on_drop)
            .with_rw_incarnations(rw_incarnations);
        Ok((holder, resolved, guard))
    }

    #[allow(clippy::too_many_arguments)]
    async fn install_woken_slot(
        &self, sandbox_id: String, rsandbox_id: String, lease_epoch: u64, holder: String,
        profile: SandboxProfile, mounts: Vec<VolumeMountRequest>, resolved: Vec<DataMountSpec>,
        dirty: bool, has_vault_keychain: bool, kek_b64: Option<String>,
        fresh_guard: &mut DirCleanupGuard, mounts_guard: &mut MountsRollbackGuard, cg_guard: &mut SandboxCgroupGuard,
    ) -> Result<()> {
        self.ensure_not_fenced()?;
        let slot = LocalSandboxSlot::new(sandbox_id.clone(), rsandbox_id, lease_epoch, holder, profile, mounts, resolved, dirty, has_vault_keychain, kek_b64);
        self.slots.write().await.insert(sandbox_id, Arc::new(Mutex::new(slot)));
        fresh_guard.0 = None;
        mounts_guard.disarm();
        cg_guard.disarm();
        Ok(())
    }

    async fn lock_fenced_slot(
        &self, sandbox_id: &str, expected_rsbx: Option<&str>, lease_epoch: u64,
        lock_mode: impl FnOnce(&SandboxProfile, &[DataMountSpec]) -> Option<bool>,
        flush_encrypted: bool, skip_session_id: Option<&str>,
    ) -> Result<LockedSlot> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(sandbox_id, expected_rsbx, lease_epoch).await?;
        let (op_lock, closing, active_execs, sessions, reaping_sessions, services, ptys, profile, resolved_mounts, mount_requests, checkpoint_mounts, slot_kek) = {
            let s = slot_mtx.lock().await;
            (
                Arc::clone(&s.op_lock), Arc::clone(&s.closing), Arc::clone(&s.active_execs),
                Arc::clone(&s.sessions), Arc::clone(&s.reaping_sessions), Arc::clone(&s.services), Arc::clone(&s.ptys), s.profile.clone(),
                s.resolved_mounts.clone(), s.mount_requests.clone(), s.checkpoint_mounts(), s.kek_b64.clone(),
            )
        };
        let guards = match lock_mode(&profile, &resolved_mounts) {
            Some(true) => (Some(op_lock.write_owned().await), None),
            Some(false) => (None, Some(op_lock.read_owned().await)),
            None => (None, None),
        };
        if guards.0.is_some() || guards.1.is_some() {
            self.verify_same_slot(sandbox_id, &slot_mtx, expected_rsbx, lease_epoch).await?;
        }
        let has_vault_keychain = slot_mtx.lock().await.has_vault_keychain;
        if flush_encrypted && profile.encrypted {
            sync_slot_encrypted_children(&sessions, &services, &ptys, skip_session_id, true).await?;
        }
        Ok(LockedSlot { slot_mtx, closing, active_execs, sessions, reaping_sessions, services, ptys, profile, resolved_mounts, mount_requests, checkpoint_mounts, has_vault_keychain, slot_kek, guards })
    }

    pub async fn record_controller_ack(&self, sent_at: Instant, reported: &BTreeMap<String, u64>, valid: &BTreeMap<String, u64>) {
        for (id, &epoch) in reported {
            if valid.get(id) != Some(&epoch) { self.quarantine_local_slot(id, epoch).await; }
        }
        let mut ack = self.last_controller_ack.lock().await;
        if sent_at > *ack { *ack = sent_at; }
        if self.cfg.lease_ttl_secs == 0 || ack.elapsed() < Duration::from_secs(self.cfg.lease_ttl_secs) {
            self.fenced.store(false, Ordering::SeqCst);
        }
    }

    pub async fn check_self_fence(&self) -> bool {
        if self.cfg.lease_ttl_secs == 0 { return false; }
        let newly_fenced = {
            let ack = self.last_controller_ack.lock().await;
            if ack.elapsed() >= Duration::from_secs(self.cfg.lease_ttl_secs) {
                !self.fenced.swap(true, Ordering::SeqCst)
            } else {
                return false;
            }
        };
        if newly_fenced {
            tracing::warn!(node_id = %self.cfg.node_id, lease_ttl_secs = self.cfg.lease_ttl_secs, "worker self-fenced after losing controller heartbeat; killing active execs");
            self.kill_all_active_execs().await;
        }
        true
    }

    async fn checkpoint_slot_under_lock(
        &self, slot_mtx: &Arc<Mutex<LocalSandboxSlot>>, expected_epoch: Option<u64>,
        kek_override: Option<&str>, nonblocking_lock: bool, only_if_dirty: bool,
    ) -> Result<Option<u64>> {
        let op_lock = Arc::clone(&slot_mtx.lock().await.op_lock);
        let _guard = if nonblocking_lock {
            match op_lock.try_write() { Ok(g) => g, Err(_) => return Ok(None) }
        } else {
            op_lock.write().await
        };
        self.ensure_not_fenced()?;

        let (sbx_id, rsbx_id, epoch, mounts, slot_kek, is_enc, slot_sessions, slot_services, slot_ptys, is_dirty) = {
            let s = slot_mtx.lock().await;
            if s.closing.load(Ordering::Acquire) {
                return Err(OrchError::conflict(format!("sandbox '{}' is shutting down on worker '{}'", s.sandbox_id, self.cfg.node_id)));
            }
            if let Some(exp) = expected_epoch && s.lease_epoch != exp {
                return Err(OrchError::lease_fenced(format!("lease epoch mismatch during checkpoint: expected={exp}, worker={}", s.lease_epoch)));
            }
            (s.sandbox_id.clone(), s.rsandbox_id.clone(), s.lease_epoch, s.checkpoint_mounts(),
             s.kek_b64.clone(), s.profile.encrypted, Arc::clone(&s.sessions), Arc::clone(&s.services), Arc::clone(&s.ptys), s.dirty)
        };
        let active_service_before = has_active_services(&slot_services).await;
        // A shell job or REPL thread can keep writing after session_exec returned.
        let interactive = !slot_sessions.lock().await.is_empty() || !slot_ptys.lock().await.is_empty();
        let exited_pending_before = collect_exited_uncheckpointed_services(&slot_services).await;
        if only_if_dirty && !is_dirty && !active_service_before && !interactive && exited_pending_before.is_empty() { return Ok(None); }
        if is_enc { sync_slot_encrypted_children(&slot_sessions, &slot_services, &slot_ptys, None, true).await?; }
        self.verify_same_slot(&sbx_id, slot_mtx, Some(&rsbx_id), epoch).await?;

        let kek = kek_override.or_else(|| slot_kek.as_deref().map(String::as_str));
        self.volumes.sync_rw_volumes_inner(&sbx_id, &mounts, self.store.clone(), Some((&rsbx_id, epoch))).await?;
        let rev = if self.store.is_some() { Some(self.run_rsandbox_sync_push(&rsbx_id, epoch, kek).await?) } else { None };

        // Clear the exited-uncheckpointed marker only on handles that had already finished
        // BEFORE `sync_push` read disk, so a service that exited mid-push still gets flushed next tick.
        for h in exited_pending_before {
            let mut st = h.state.lock().await;
            if !is_service_active(st.status) {
                st.exited_uncheckpointed = false;
            }
        }
        let keep_dirty = interactive || active_service_before || has_services_needing_checkpoint(&slot_services).await || !slot_ptys.lock().await.is_empty();
        let cleared = {
            let mut s = slot_mtx.lock().await;
            if s.lease_epoch == epoch {
                s.dirty = keep_dirty;
                s.last_checkpoint_at = Instant::now();
                std::mem::take(&mut s.pending_volumes)
            } else { Vec::new() }
        };
        if !cleared.is_empty() { self.volumes.evict_rw_volume_dirs(&sbx_id, &cleared).await; }
        Ok(rev)
    }

    pub async fn run_checkpoint_tick(&self) {
        if self.is_fenced() || self.store.is_none() { return; }
        let snapshot: Vec<_> = self.slots.read().await.values().cloned().collect();
        stream::iter(snapshot).for_each_concurrent(8, |slot_mtx| async move {
            if self.is_fenced() { return; }
            let candidate = {
                let s = slot_mtx.lock().await;
                let iv = s.profile.checkpoint_interval_secs;
                (!s.closing.load(Ordering::Acquire) && iv > 0 && s.last_checkpoint_at.elapsed() >= Duration::from_secs(iv))
                    .then(|| (s.sandbox_id.clone(), s.lease_epoch))
            };
            let Some((sbx_id, epoch)) = candidate else { return };
            match self.checkpoint_slot_under_lock(&slot_mtx, Some(epoch), None, true, true).await {
                Ok(_) => {}
                Err(e) if e.code == OrchErrorCode::LeaseFenced => {
                    if !self.is_fenced() && !e.message.contains("is self-fenced") { self.quarantine_local_slot(&sbx_id, epoch).await; }
                }
                Err(e) => tracing::warn!(sandbox_id = %sbx_id, node_id = %self.cfg.node_id, lease_epoch = epoch, error = %e, "periodic write-back checkpoint failed"),
            }
        }).await;
    }

    pub async fn graceful_drain_all(&self) -> Result<()> {
        let sbx_ids: Vec<String> = self.slots.read().await.keys().cloned().collect();
        let failures: Vec<String> = stream::iter(sbx_ids)
            .map(|sbx_id| async move {
                // Serialize with any in-flight `shutdown()` or `wake()` transition so we wait for
                // an in-progress hibernate/stop push to complete instead of exiting mid-push.
                let _transition = self.transition(&sbx_id).await;
                let slot_mtx = self.slots.read().await.get(&sbx_id).cloned()?;
                let (sbx_id, rsbx_id, epoch, op_lock, active_execs, sessions, services, ptys, already_closing) = {
                    let s = slot_mtx.lock().await;
                    let prev_closing = s.closing.swap(true, Ordering::SeqCst);
                    (
                        s.sandbox_id.clone(), s.rsandbox_id.clone(), s.lease_epoch,
                        Arc::clone(&s.op_lock), Arc::clone(&s.active_execs),
                        Arc::clone(&s.sessions), Arc::clone(&s.services), Arc::clone(&s.ptys), prev_closing,
                    )
                };
                if already_closing { return None; }
                let had_children = !sessions.lock().await.is_empty() || !services.lock().await.is_empty() || !ptys.lock().await.is_empty();
                let had_active_execs = !active_execs.lock().await.is_empty();
                close_all_slot_sessions_and_services(&sessions, &services, &ptys).await;
                let _guard = drain_op_lock_write(op_lock, active_execs, 2_000).await;
                if self.is_fenced() || self.store.is_none() { return None; }
                let (is_dirty, mounts, slot_kek) = {
                    let mut s = slot_mtx.lock().await;
                    if had_children || had_active_execs { s.dirty = true; }
                    (s.dirty, s.checkpoint_mounts(), s.kek_b64.clone())
                };
                if !is_dirty { return None; }
                let kek = slot_kek.as_deref().map(String::as_str);
                if let Err(e) = self.volumes.sync_rw_volumes_inner(&sbx_id, &mounts, self.store.clone(), Some((&rsbx_id, epoch))).await {
                    return Some(format!("{sbx_id}: {e}"));
                }
                if let Err(e) = self.run_rsandbox_sync_push(&rsbx_id, epoch, kek).await {
                    return Some(format!("{sbx_id}: {e}"));
                }
                slot_mtx.lock().await.dirty = false;
                None
            })
            .buffer_unordered(8).filter_map(|o| async move { o }).collect().await;
        if failures.is_empty() { Ok(()) } else { Err(OrchError::internal(failures.join(", "))) }
    }

    pub async fn snapshot_heartbeat_request(&self) -> WorkerHeartbeatRequest {
        let observed_at = Utc::now();
        let (mut held, mut lease_activity, mut busy_sandboxes, mut cached_set, mut cached_sandboxes) =
            (BTreeMap::new(), BTreeMap::new(), Vec::new(), HashSet::new(), Vec::new());
        let slot_entries: Vec<_> = self.slots.read().await.iter().map(|(id, m)| (id.clone(), Arc::clone(m))).collect();

        for (id, mtx) in slot_entries {
            let (epoch, last_active, rsbx_id, active_execs, sessions_map, reaping_sessions, services_map, op_lock, is_enc, is_closing) = {
                let s = mtx.lock().await;
                (
                    s.lease_epoch, s.last_active_at, s.rsandbox_id.clone(), Arc::clone(&s.active_execs),
                    Arc::clone(&s.sessions), Arc::clone(&s.reaping_sessions), Arc::clone(&s.services),
                    Arc::clone(&s.op_lock), s.profile.encrypted, s.closing.load(Ordering::Acquire),
                )
            };
            held.insert(id.clone(), epoch);
            lease_activity.insert(id.clone(), last_active);
            if cached_set.insert(rsbx_id.clone()) { cached_sandboxes.push(rsbx_id); }

            // Only reap expired sessions when `op_lock` can be acquired non-blockingly so Stage 1's
            // exit flush is strictly serialized with checkpoints, restores, and encrypted execs.
            let reap_guard: Option<OpLockGuards> = if is_closing {
                None
            } else if is_enc {
                op_lock.try_write_owned().ok().map(|g| (Some(g), None))
            } else {
                op_lock.try_read_owned().ok().map(|g| (None, Some(g)))
            };
            let (mut expired, mut has_busy_session) = (Vec::new(), false);
            {
                let mut smap = sessions_map.lock().await;
                let mut to_remove = Vec::new();
                for (sid, h) in smap.iter() {
                    if reap_guard.is_some() && h.try_claim_for_reap().await {
                        to_remove.push(sid.clone());
                    } else if h.meta.lock().await.status == SessionStatus::Busy {
                        has_busy_session = true;
                    }
                }
                for sid in to_remove { if let Some(h) = smap.remove(&sid) { expired.push(h); } }
            }
            if !expired.is_empty() && let Some(op_guard) = reap_guard {
                {
                    let mut rs = reaping_sessions.lock().await;
                    rs.extend(expired.iter().cloned());
                }
                let slot_mtx_reap = Arc::clone(&mtx);
                let reaping_ref = Arc::clone(&reaping_sessions);
                tokio::spawn(async move {
                    let _op_guard = op_guard;
                    for h in expired {
                        h.close_gracefully().await;
                        reaping_ref.lock().await.retain(|r| !Arc::ptr_eq(r, &h));
                    }
                    touch_slot_epoch(&slot_mtx_reap, epoch, Some(true)).await;
                });
            }

            let has_running_service = {
                let svcs = services_map.lock().await;
                let mut active = false;
                for h in svcs.values() {
                    if is_service_active(h.state.lock().await.status) { active = true; break; }
                }
                active
            };
            if active_execs.try_lock().map_or(true, |a| !a.is_empty()) || has_busy_session || has_running_service {
                busy_sandboxes.push(id);
            }
        }

        let home_dir = self.cfg.home_dir.clone();
        let (disk_sandboxes, images, image_digests) = tokio::task::spawn_blocking(move || {
            let mut disk_sbxs = Vec::new();
            if let Ok(rd) = fs::read_dir(home_dir.join("sandboxes")) {
                for ent in rd.flatten() {
                    if ent.path().join("config.json").is_file() && let Some(name) = ent.file_name().to_str() {
                        disk_sbxs.push(name.to_string());
                    }
                }
            }
            let (imgs, digests) = scan_local_images_and_digests(&home_dir);
            (disk_sbxs, imgs, digests)
        }).await.unwrap_or_default();
        for name in disk_sandboxes { if cached_set.insert(name.clone()) { cached_sandboxes.push(name); } }

        let (cached_datasets, cache_used_bytes) = self.volumes.cached_datasets_and_bytes().await;
        WorkerHeartbeatRequest {
            observed_at: Some(observed_at), image_digests, node_id: self.cfg.node_id.clone(),
            active_sandboxes: held.len(), cache_used_bytes, images, cached_sandboxes, cached_datasets,
            held_leases: held, lease_activity, busy_sandboxes,
        }
    }

    pub fn list_local_images(&self) -> Vec<String> { scan_local_images_and_digests(&self.cfg.home_dir).0 }
    pub fn scan_local_images_sync(&self) -> (Vec<String>, BTreeMap<String, String>) { scan_local_images_and_digests(&self.cfg.home_dir) }
    pub async fn scan_local_images_async(&self) -> (Vec<String>, BTreeMap<String, String>) {
        let h = self.cfg.home_dir.clone();
        tokio::task::spawn_blocking(move || scan_local_images_and_digests(&h)).await.unwrap_or_default()
    }

    async fn verify_remote_fence(&self, rsandbox_id: &str, expected_epoch: u64, context: &'static str) -> Result<()> {
        let Some(store) = self.store.as_ref() else { return Ok(()) };
        let (st, rid, nid) = (Arc::clone(store), rsandbox_id.to_string(), self.cfg.node_id.clone());
        tokio::task::spawn_blocking(move || -> Result<()> {
            if let Some(owner) = rsandbox::storage::object_store::sync::SyncEngine::read_fence(&rid, st.as_ref())?
                && (owner.lease_epoch != expected_epoch || owner.node_id != nid)
            {
                return Err(OrchError::lease_fenced(format!(
                    "worker no longer owns lease for {context}: expected=({nid}, {expected_epoch}), remote=({}, {})",
                    owner.node_id, owner.lease_epoch
                )));
            }
            Ok(())
        }).await.map_err(|e| OrchError::internal(format!("{context} fence join error: {e}")))?
    }

    pub async fn wake(&self, req: WorkerWakeRequest) -> Result<WorkerWakeResponse> { self.wake_inner(req, false).await }
    pub(crate) async fn restore_slot(&self, req: WorkerWakeRequest) -> Result<WorkerWakeResponse> { self.wake_inner(req, true).await }

    async fn wake_inner(&self, req: WorkerWakeRequest, restore_existing_lease: bool) -> Result<WorkerWakeResponse> {
        self.ensure_not_fenced()?;
        req.profile.limits.validate()?;
        let eff_cg_mode = effective_cgroup_mode(self.cfg.cgroup_mode, req.profile.limits.cgroup_mode);
        if eff_cg_mode == CgroupMode::Required && self.cgroup_mgr.is_none() {
            return Err(OrchError::internal(format!("worker '{}' cannot enforce cgroups v2 (required by policy) for sandbox '{}'", self.cfg.node_id, req.sandbox_id)));
        }
        if let Some(ref existing_rsbx) = req.rsandbox_id { rsandbox::image::validate_identifier(existing_rsbx, "rsandbox ID")?; }

        let _transition = self.transition(&req.sandbox_id).await;
        let mut supersede_slot = None;
        if let Some(existing) = self.slots.read().await.get(&req.sandbox_id).cloned() {
            let slot = existing.lock().await;
            if req.lease_epoch < slot.lease_epoch {
                return Err(OrchError::lease_fenced(format!("stale wake epoch {} < local epoch {} for sandbox '{}'", req.lease_epoch, slot.lease_epoch, req.sandbox_id)));
            }
            if req.lease_epoch == slot.lease_epoch {
                if slot.closing.load(Ordering::Acquire) {
                    return Err(OrchError::conflict(format!("sandbox '{}' is closing on worker '{}'", req.sandbox_id, self.cfg.node_id)));
                }
                if req.rsandbox_id.as_deref().is_some_and(|rid| rid != slot.rsandbox_id) {
                    return Err(OrchError::lease_fenced(format!("duplicate wake epoch {} with mismatched rsandbox_id for sandbox '{}'", req.lease_epoch, req.sandbox_id)));
                }
                if slot.mount_requests != req.mounts {
                    return Err(OrchError::conflict(format!("cannot modify mounts for already-loaded sandbox '{}' under same epoch {}", req.sandbox_id, req.lease_epoch)));
                }
                let rsandbox_id = slot.rsandbox_id.clone();
                drop(slot);
                let cfg_path = self.cfg.home_dir.join("sandboxes").join(&rsandbox_id).join("config.json");
                let image_digest = tokio::task::spawn_blocking(move || {
                    fs::read(&cfg_path).ok().and_then(|r| serde_json::from_slice::<rsandbox::config::SandboxConfig>(&r).ok()).and_then(|c| c.image_digest)
                }).await.unwrap_or(None);
                let id_for_kc = rsandbox_id.clone();
                let has_vault_keychain = self
                    .run_in_process(SyncMode::Manual, req.kek_b64.as_deref(), Some(req.lease_epoch), move |mgr| {
                        mgr.keychain_has_vault_refs(&id_for_kc, rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH)
                    })
                    .await
                    .unwrap_or(false);
                {
                    let mut s = existing.lock().await;
                    if s.lease_epoch == req.lease_epoch {
                        s.has_vault_keychain = has_vault_keychain;
                    }
                }
                return Ok(WorkerWakeResponse { image_digest, rsandbox_id, sync_revision: None, hydrated_from_remote: false, has_vault_keychain });
            }
            drop(slot);
            supersede_slot = Some(existing);
        }

        if let Some(ref existing_rsbx) = req.rsandbox_id { self.verify_remote_fence(existing_rsbx, req.lease_epoch, "wake").await?; }
        if let Some(old_mtx) = supersede_slot {
            let (op_lock, active_execs, old_sessions, old_services, old_ptys, prev_holder, prev_mounts) = {
                let s = old_mtx.lock().await;
                s.closing.store(true, Ordering::SeqCst);
                (Arc::clone(&s.op_lock), Arc::clone(&s.active_execs), Arc::clone(&s.sessions),
                 Arc::clone(&s.services), Arc::clone(&s.ptys), s.mount_holder_key.clone(), s.mount_requests.clone())
            };
            close_all_slot_sessions_and_services(&old_sessions, &old_services, &old_ptys).await;
            let _exclusive = drain_op_lock_write(op_lock, active_execs, 150).await;
            {
                let mut slots = self.slots.write().await;
                if slots.get(&req.sandbox_id).is_some_and(|cur| Arc::ptr_eq(cur, &old_mtx)) { slots.remove(&req.sandbox_id); }
            }
            self.volumes.release_mounts_for_holder(&req.sandbox_id, &prev_holder, &prev_mounts, false).await;
        }

        let mut sbx_cg_guard = self.prepare_sandbox_cgroup(&req.sandbox_id, &req.profile.limits, eff_cg_mode, false).await?;
        let wake_res: Result<WorkerWakeResponse> = async {
            let (holder, resolved_mounts, mut wake_mounts_guard) = self.prepare_lease_mounts(
                &req.sandbox_id, req.lease_epoch, req.profile.encrypted, &req.mounts, restore_existing_lease, req.rsandbox_id.is_none(),
            ).await?;
            let mut fresh_sbx_guard = DirCleanupGuard(None);

            let (rsandbox_id, mut sync_rev, hydrated) = if let Some(ref existing_rsbx) = req.rsandbox_id {
                let local_cfg = self.cfg.home_dir.join("sandboxes").join(existing_rsbx).join("config.json");
                if self.store.is_some() {
                    (existing_rsbx.clone(), self.run_rsandbox_sync_pull(existing_rsbx, !restore_existing_lease, req.kek_b64.as_deref()).await?, true)
                } else if tokio::task::spawn_blocking(move || local_cfg.is_file()).await.unwrap_or(false) {
                    (existing_rsbx.clone(), None, false)
                } else {
                    return Err(OrchError::not_found(format!("rsandbox '{existing_rsbx}' not present locally and no object store configured")));
                }
            } else {
                let (new_id, rev) = self.run_rsandbox_create(&req.profile, &req.env, req.kek_b64.as_deref()).await?;
                fresh_sbx_guard.0 = Some(self.cfg.home_dir.join("sandboxes").join(&new_id));
                let final_rev = self.write_fence_and_push(&new_id, req.lease_epoch, req.kek_b64.as_deref()).await?.or(rev);
                (new_id, final_rev, false)
            };

            let mut initialized_db = false;
            if req.rsandbox_id.is_some() {
                let id = rsandbox_id.clone();
                initialized_db = self.run_in_process(SyncMode::Manual, req.kek_b64.as_deref(), Some(req.lease_epoch), move |mgr| mgr.init_default_db_on_wake(&id)).await?;
                if initialized_db && self.store.is_some() && req.profile.sync_strategy == SyncStrategy::WriteThrough {
                    sync_rev = Some(self.run_rsandbox_sync_push(&rsandbox_id, req.lease_epoch, req.kek_b64.as_deref()).await?);
                }
            }

            let cfg_path = self.cfg.home_dir.join("sandboxes").join(&rsandbox_id).join("config.json");
            let config = tokio::task::spawn_blocking(move || -> Result<rsandbox::config::SandboxConfig> {
                Ok(serde_json::from_slice(&fs::read(&cfg_path)?)?)
            }).await.map_err(|e| OrchError::internal(format!("read config join error: {e}")))??;

            let id_for_kc = rsandbox_id.clone();
            let has_vault_keychain = self
                .run_in_process(SyncMode::Manual, req.kek_b64.as_deref(), Some(req.lease_epoch), move |mgr| {
                    mgr.keychain_has_vault_refs(&id_for_kc, rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH)
                })
                .await
                .unwrap_or(false);
            let dirty = self.store.is_some() && (restore_existing_lease || (initialized_db && req.profile.sync_strategy == SyncStrategy::WriteBack));
            let sbx_id = req.sandbox_id.clone();
            self.install_woken_slot(
                sbx_id.clone(), rsandbox_id.clone(), req.lease_epoch, holder, req.profile, req.mounts,
                resolved_mounts, dirty, has_vault_keychain, req.kek_b64, &mut fresh_sbx_guard, &mut wake_mounts_guard, &mut sbx_cg_guard,
            ).await?;
            tracing::info!(sandbox_id = %sbx_id, node_id = %self.cfg.node_id, lease_epoch = req.lease_epoch, rsandbox_id = %rsandbox_id, hydrated, has_vault_keychain, "worker woke sandbox slot");
            Ok(WorkerWakeResponse { image_digest: config.image_digest, rsandbox_id, sync_revision: sync_rev, hydrated_from_remote: hydrated, has_vault_keychain })
        }.await;

        if wake_res.is_err() { sbx_cg_guard.remove_sync().await; }
        wake_res
    }

    pub async fn fork_sandbox(&self, req: WorkerForkRpcRequest) -> Result<WorkerWakeResponse> {
        self.ensure_not_fenced()?;
        req.profile.limits.validate().map_err(|e| OrchError::bad_request(e.message))?;
        rsandbox::image::validate_identifier(&req.source_rsandbox_id, "source rsandbox id")?;

        // Acquire child and source transition locks in deterministic lexicographical order
        // (preventing ABBA deadlock if two sandboxes fork each other concurrently), and hold
        // `src_trans_guard` across slot lookup, remote pull, and `mgr.fork(...)` so a concurrent
        // `wake` or `shutdown` on the source sandbox can never evict, replace, or mutate it mid-fork.
        let (_trans_guard, mut src_trans_guard) = if req.source_sandbox_id != req.sandbox_id {
            if req.sandbox_id < req.source_sandbox_id {
                let c = self.transition(&req.sandbox_id).await;
                let s = self.transition(&req.source_sandbox_id).await;
                (c, Some(s))
            } else {
                let s = self.transition(&req.source_sandbox_id).await;
                let c = self.transition(&req.sandbox_id).await;
                (c, Some(s))
            }
        } else {
            (self.transition(&req.sandbox_id).await, None)
        };
        self.ensure_not_fenced()?;
        if req.profile.encrypted && req.kek_b64.is_none() {
            return Err(OrchError::forbidden("forking an encrypted sandbox requires controller KEK material"));
        }
        let eff_cg_mode = effective_cgroup_mode(self.cfg.cgroup_mode, req.profile.limits.cgroup_mode);
        let mut sbx_cg_guard = self.prepare_sandbox_cgroup(&req.sandbox_id, &req.profile.limits, eff_cg_mode, true).await?;

        let fork_res: Result<WorkerWakeResponse> = async {
            let (holder, resolved_mounts, mut wake_mounts_guard) = self.prepare_lease_mounts(
                &req.sandbox_id, req.lease_epoch, req.profile.encrypted, &req.mounts, false, true,
            ).await?;

            let parent_slot = self.slots.read().await.get(&req.source_sandbox_id).cloned();
            let _parent_guards: OpLockGuards = if let Some(ref p_mtx) = parent_slot {
                let (p_lock, p_enc, p_sessions, p_services, p_ptys, p_epoch, p_closing) = {
                    let s = p_mtx.lock().await;
                    (
                        Arc::clone(&s.op_lock), s.profile.encrypted, Arc::clone(&s.sessions),
                        Arc::clone(&s.services), Arc::clone(&s.ptys), s.lease_epoch, s.closing.load(Ordering::Acquire),
                    )
                };
                if p_closing {
                    return Err(OrchError::conflict(format!("source sandbox '{}' is shutting down on worker '{}'", req.source_sandbox_id, self.cfg.node_id)));
                }
                if let Some(exp) = req.source_lease_epoch && p_epoch != exp {
                    return Err(OrchError::lease_fenced(format!("source sandbox '{}' lease epoch mismatch (expected {exp}, slot {p_epoch})", req.source_sandbox_id)));
                }
                let guards = if req.from_snapshot.is_none() || p_enc {
                    let g = tokio::time::timeout(Duration::from_secs(30), p_lock.write_owned())
                        .await
                        .map_err(|_| OrchError::conflict("timed out waiting for source sandbox operations before fork"))?;
                    (Some(g), None)
                } else {
                    let g = tokio::time::timeout(Duration::from_secs(30), p_lock.read_owned())
                        .await
                        .map_err(|_| OrchError::conflict("timed out waiting for source sandbox operations before fork"))?;
                    (None, Some(g))
                };
                // Re-verify slot identity, closing state, and lease epoch AFTER acquiring `p_lock`
                // so a replaced or shutting-down parent slot can never be forked concurrently.
                self.verify_same_slot(
                    &req.source_sandbox_id, p_mtx, Some(&req.source_rsandbox_id), req.source_lease_epoch.unwrap_or(p_epoch),
                ).await?;
                if p_enc && req.from_snapshot.is_none() {
                    sync_slot_encrypted_children(&p_sessions, &p_services, &p_ptys, None, true).await?;
                }
                guards
            } else {
                (None, None)
            };

            let mut hydrated_from_remote = false;
            if parent_slot.is_none() {
                if self.store.is_some() {
                    // `parent_slot.is_none()` and `src_trans_guard` is held after Controller ensured
                    // remote durability, so force-pulling safely overwrites any stale/dirty local
                    // cache left from an earlier run or crash on this worker.
                    let _ = self.run_rsandbox_sync_pull(&req.source_rsandbox_id, true, req.kek_b64.as_deref()).await?;
                    hydrated_from_remote = true;
                } else {
                    let src_cfg = self.cfg.home_dir.join("sandboxes").join(&req.source_rsandbox_id).join("config.json");
                    if !tokio::task::spawn_blocking(move || src_cfg.is_file()).await.unwrap_or(false) {
                        return Err(OrchError::not_found(format!("source rsandbox '{}' not found locally and no object store configured", req.source_rsandbox_id)));
                    }
                }
            }

            let (source_rsbx_id, from_snapshot, copy_keychain, target_profile, extra_env) = (
                req.source_rsandbox_id.clone(), req.from_snapshot.clone(), req.copy_keychain, req.profile.clone(), req.env.clone(),
            );
            let (child_cfg, _) = self.run_in_process(SyncMode::Manual, req.kek_b64.as_deref(), Some(req.lease_epoch), move |mgr| {
                let opts = rsandbox::storage::fork::ForkOptions {
                    name: None, from_snapshot, copy_keychain, quota_bytes_override: Some(target_profile.limits.storage_quota_bytes),
                };
                let (mut cfg, rev) = mgr.fork(&source_rsbx_id, &opts)?;
                cfg.limits = target_profile.limits.clone();
                cfg.network_policy = target_profile.network_policy;
                cfg.writable_rootfs = target_profile.writable_rootfs;
                cfg.storage_driver = target_profile.storage_driver;
                cfg.allow_cmds = target_profile.allow_cmds.clone();
                cfg.env = target_profile.env.clone();
                cfg.env.extend(extra_env);
                cfg.cli_net_bindings.clear();
                let layout = rsandbox::storage::SandboxLayout::new(&mgr.ctx, &cfg.id);
                layout.save_config(&cfg)?;
                for spec in &target_profile.bind_cli_net {
                    let (cli_path, rules) = rsandbox::config::parse_inline_cli_net_spec(spec)?;
                    let raw_rules: Vec<String> = rules.into_iter().map(|r| r.raw).collect();
                    let _ = mgr.cli_bind_net(&cfg.id, &cli_path, &raw_rules, Some(target_profile.max_net_mb), None, 16, target_profile.allow_private_net)?;
                }
                Ok((layout.load_config()?, rev))
            }).await?;
            drop(_parent_guards);
            drop(src_trans_guard.take());

            let child_rsbx_id = child_cfg.id.clone();
            let mut fresh_guard = DirCleanupGuard(Some(self.cfg.home_dir.join("sandboxes").join(&child_rsbx_id)));
            let sync_rev = self.write_fence_and_push(&child_rsbx_id, req.lease_epoch, req.kek_b64.as_deref()).await?;

            let sbx_id = req.sandbox_id.clone();
            let cid_kc = child_rsbx_id.clone();
            let has_vault_keychain = self
                .run_in_process(SyncMode::Manual, req.kek_b64.as_deref(), Some(req.lease_epoch), move |mgr| {
                    mgr.keychain_has_vault_refs(&cid_kc, rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH)
                })
                .await
                .unwrap_or(false);
            self.install_woken_slot(
                sbx_id.clone(), child_rsbx_id.clone(), req.lease_epoch, holder, req.profile, req.mounts,
                resolved_mounts, false, has_vault_keychain, req.kek_b64, &mut fresh_guard, &mut wake_mounts_guard, &mut sbx_cg_guard,
            ).await?;
            tracing::info!(sandbox_id = %sbx_id, source_sandbox_id = %req.source_sandbox_id, rsandbox_id = %child_rsbx_id, node_id = %self.cfg.node_id, lease_epoch = req.lease_epoch, "worker forked sandbox slot");
            Ok(WorkerWakeResponse { image_digest: child_cfg.image_digest, rsandbox_id: child_rsbx_id, sync_revision: sync_rev, hydrated_from_remote, has_vault_keychain })
        }.await;

        if fork_res.is_err() { sbx_cg_guard.remove_sync().await; }
        fork_res
    }

    async fn finish_exec_mounts(
        &self, req: &WorkerExecRpcRequest, extra_holder_key: &str, slot: &Mutex<LocalSandboxSlot>,
        extra_guard: &mut MountsRollbackGuard, write_through: bool,
    ) -> Result<()> {
        let mut mounts = req.exec.extra_mounts.clone();
        if write_through { mounts.extend(slot.lock().await.checkpoint_mounts()); }
        let result = self.volumes.sync_rw_volumes_inner(&req.sandbox_id, &mounts, self.store.clone(), Some((&req.rsandbox_id, req.lease_epoch))).await;
        self.volumes.release_mounts_for_holder(&req.sandbox_id, extra_holder_key, &req.exec.extra_mounts, false).await;
        if result.is_err() {
            let mut s = slot.lock().await;
            s.dirty = true;
            for m in req.exec.extra_mounts.iter().filter(|m| m.kind == VolumeKind::ObjectStoreRw) {
                if !s.pending_volumes.contains(m) { s.pending_volumes.push(m.clone()); }
            }
            extra_guard.disarm();
        } else {
            extra_guard.disarm();
            if !req.exec.extra_mounts.is_empty() { self.volumes.evict_rw_volume_dirs(&req.sandbox_id, &req.exec.extra_mounts).await; }
            if write_through {
                let cleared = std::mem::take(&mut slot.lock().await.pending_volumes);
                if !cleared.is_empty() { self.volumes.evict_rw_volume_dirs(&req.sandbox_id, &cleared).await; }
            }
        }
        result.map(|_| ())
    }

    async fn prepare_exec_slot(&self, req: &WorkerExecRpcRequest, exec_id: &str) -> Result<PreparedExec> {
        if req.exec.extra_mounts.iter().any(|m| m.kind == VolumeKind::ObjectStoreRw) {
            return Err(OrchError::bad_request(
                "object_store_rw volumes are not supported in exec extra_mounts; declare them on sandbox create/start so exclusive cluster leases are enforced",
            ));
        }
        let has_extra = !req.exec.extra_mounts.is_empty();
        let mut locked = self.lock_fenced_slot(
            &req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch,
            |p, m| Some(is_exclusive_exec(p, m, has_extra)), true, None,
        ).await?;
        ensure_vault_keychain_allowed(
            locked.has_vault_keychain,
            req.resolved_keychain_values.as_ref(),
            req.exec.keychain_keys.as_deref(),
        )?;
        self.revalidate_host_mounts(&locked.mount_requests, &mut locked.resolved_mounts).await?;

        if has_extra {
            let existing: Vec<_> = locked.slot_mtx.lock().await.checkpoint_mounts().into_iter().map(|m| {
                let norm = validate_data_mount_target(&m.resolved_target()).unwrap_or_else(|_| m.resolved_target());
                let rw = (m.kind == VolumeKind::ObjectStoreRw).then(|| m.source.trim().trim_matches('/').to_string());
                (m.name, norm, rw)
            }).collect();
            for extra in &req.exec.extra_mounts {
                let extra_target = validate_data_mount_target(&extra.resolved_target())?;
                let extra_rw = (extra.kind == VolumeKind::ObjectStoreRw).then(|| extra.source.trim().trim_matches('/').to_string());
                if existing.iter().any(|(en, et, erw)| {
                    en == &extra.name || et == &extra_target || is_nested_mount_target(et, &extra_target)
                        || matches!((erw.as_deref(), extra_rw.as_deref()), (Some(a), Some(b)) if a == b || is_nested_mount_target(a, b))
                }) {
                    return Err(OrchError::conflict("per-exec volume conflicts with an existing mount or a pending volume sync"));
                }
            }
        }

        let extra_holder_key = format!("{}:exec:{exec_id}", req.sandbox_id);
        let extra_resolved = if has_extra {
            self.volumes.prepare_mounts_for_holder(&req.sandbox_id, &extra_holder_key, locked.profile.encrypted, &req.exec.extra_mounts, self.store.clone()).await?
        } else {
            Vec::new()
        };
        let extra_rw_incarnations = if has_extra {
            self.volumes.snapshot_rw_incarnations(&req.sandbox_id, &req.exec.extra_mounts).await
        } else {
            Vec::new()
        };
        let extra_guard = MountsRollbackGuard::new(
            Arc::clone(&self.volumes), req.sandbox_id.clone(), extra_holder_key.clone(), req.exec.extra_mounts.clone(), true,
        ).with_rw_incarnations(extra_rw_incarnations).with_op_guards(locked.guards);
        let mut all_mounts = locked.resolved_mounts;
        all_mounts.extend(extra_resolved);
        let kek_owned = req.kek_b64.as_ref().map(|s| Zeroizing::new(s.clone())).or(locked.slot_kek);
        Ok(PreparedExec {
            slot_mtx: locked.slot_mtx, slot_closing: locked.closing, active_execs: locked.active_execs,
            sessions: locked.sessions, services: locked.services, ptys: locked.ptys,
            profile: locked.profile, all_mounts, kek_owned, extra_holder_key, extra_guard,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_rsandbox_exec_cmd(
        &self, rsandbox_id: &str, lease_epoch: u64, sync_mode: SyncMode, mode: ExecCmdMode, workdir: &str,
        timeout_ms: Option<u64>, max_output_bytes: Option<usize>, keychain_keys: Option<&[String]>,
        pass_stdin: bool, env: &BTreeMap<String, String>, mounts: &[DataMountSpec], command: &[String],
        kek_b64: Option<&str>, resolved_keychain_values: Option<&BTreeMap<String, String>>,
        cgroup_leaf: Option<&Path>, cgroup_mode: CgroupMode, include_trace_env: bool,
    ) -> Result<(Command, Option<std::os::fd::OwnedFd>, Option<std::os::fd::OwnedFd>)> {
        let mut cmd = self.base_rsandbox_cmd(sync_mode).await;
        cmd.env("RSANDBOX_OWNER_EPOCH", lease_epoch.to_string());
        if let Some(req_id) = crate::telemetry::current_request_id() { cmd.env("RSANDBOX_REQUEST_ID", req_id); }
        if include_trace_env {
            for (k, v) in rsandbox::telemetry::current_trace_env_vars() { cmd.env(k, v); }
            if let Some(pairs) = rsandbox::telemetry::current_otlp_subprocess_env() {
                for (k, v) in pairs.iter() { cmd.env(k, v); }
            }
        }
        match mode {
            ExecCmdMode::UnaryJson => { cmd.arg("--json"); }
            ExecCmdMode::StreamStdio | ExecCmdMode::Tty | ExecCmdMode::Interactive => { cmd.arg("--log-enabled=false"); }
        }
        let key_pipe_r = kek_b64.map(|kb64| { cmd.arg("--key-fd").arg("3"); prepare_key_pipe(kb64) }).transpose()?;
        let keychain_fd_r = resolved_keychain_values
            .filter(|m| !m.is_empty())
            .map(prepare_keychain_fd)
            .transpose()?;
        cmd.arg("exec").arg(rsandbox_id);
        match mode {
            ExecCmdMode::UnaryJson => {}
            ExecCmdMode::StreamStdio => { cmd.arg("--stream-stdio"); }
            ExecCmdMode::Tty => { cmd.arg("--tty").arg("--sync-ctrl-fd").arg("4"); }
            ExecCmdMode::Interactive => { cmd.arg("--interactive").arg("--sync-ctrl-fd").arg("4"); }
        }
        if keychain_fd_r.is_some() { cmd.arg("--keychain-fd").arg("5"); }
        if let Some(leaf) = cgroup_leaf { cmd.arg("--cgroup-leaf").arg(leaf); }
        else if let Some(ref root) = self.cfg.cgroup_root { cmd.arg("--cgroup-root").arg(root); }
        cmd.arg("--cgroup-mode").arg(cgroup_mode_cli_arg(cgroup_mode)).arg("--workdir").arg(workdir);
        if let Some(t) = timeout_ms { cmd.arg("--timeout-ms").arg(t.to_string()); }
        if let Some(m) = max_output_bytes {
            cmd.arg("--max-output-bytes").arg(m.clamp(1024, MAX_SESSION_MAX_OUTPUT_BYTES).to_string());
        }
        if let Some(keys) = keychain_keys { cmd.arg("--keychain-keys-json").arg(serde_json::to_string(keys)?); }
        if pass_stdin { cmd.arg("--pass-stdin"); }
        for (k, v) in env { cmd.arg("--env").arg(format!("{k}={v}")); }
        for m in mounts { cmd.arg("--mount").arg(m.to_cli_arg()); }
        cmd.arg("--").args(command);
        Ok((cmd, key_pipe_r, keychain_fd_r))
    }

    pub async fn exec(&self, req: WorkerExecRpcRequest) -> Result<ExecResponse> {
        let (started, exec_id) = (Instant::now(), self.next_exec_id());
        let prep = self.prepare_exec_slot(&req, &exec_id).await?;
        self.verify_same_slot(&req.sandbox_id, &prep.slot_mtx, Some(&req.rsandbox_id), req.lease_epoch).await?;
        let sync_mode = sync_mode_for(prep.profile.sync_strategy);
        let eff_cg_mode = effective_cgroup_mode(self.cfg.cgroup_mode, prep.profile.limits.cgroup_mode);
        let leaf_guard = self.prepare_exec_cgroup_leaf(&req.sandbox_id, &exec_id, &prep.profile.limits, eff_cg_mode).await?;

        let mut extra_guard = Some(prep.extra_guard);
        let res = self.spawn_and_collect_exec(
            &req.sandbox_id, &req.rsandbox_id, &exec_id, req.lease_epoch, &req.exec, req.display_command.as_deref(),
            &prep.all_mounts, sync_mode, prep.kek_owned.as_deref().map(String::as_str),
            req.resolved_keychain_values.as_ref(),
            Arc::clone(&prep.active_execs), &prep.slot_closing, &prep.slot_mtx, &mut extra_guard, leaf_guard, eff_cg_mode,
        ).await;

        let mut extra_guard = extra_guard.expect("extra_guard restored");
        if extra_guard.was_spawned() {
            if let Err(mount_err) = self.finish_exec_mounts(
                &req, &prep.extra_holder_key, &prep.slot_mtx, &mut extra_guard, prep.profile.sync_strategy == SyncStrategy::WriteThrough,
            ).await {
                let usage = res.as_ref().ok().and_then(|r| r.resource_usage.as_ref());
                let oom = res.as_ref().is_ok_and(|r| r.oom_killed);
                record_exec_error("unary", &req.sandbox_id, &self.cfg.node_id, req.lease_epoch, &exec_id, started.elapsed().as_secs_f64(), oom, usage, &mount_err);
                return Err(mount_err);
            }
        } else if !req.exec.extra_mounts.is_empty() {
            extra_guard.disarm();
            self.volumes.release_mounts_for_holder(&req.sandbox_id, &prep.extra_holder_key, &req.exec.extra_mounts, false).await;
            self.volumes.evict_rw_volume_dirs(&req.sandbox_id, &req.exec.extra_mounts).await;
        }

        if res.is_ok() {
            if prep.profile.encrypted {
                let _ = sync_slot_encrypted_children(&prep.sessions, &prep.services, &prep.ptys, None, false).await;
            }
            touch_slot_epoch(&prep.slot_mtx, req.lease_epoch, Some(prep.profile.sync_strategy == SyncStrategy::WriteBack)).await;
        }
        let elapsed = started.elapsed().as_secs_f64();
        match &res {
            Ok(r) => record_exec_outcome("unary", &req.sandbox_id, &self.cfg.node_id, req.lease_epoch, &exec_id, elapsed, r.duration_ms, r.exit_code, r.timed_out, r.oom_killed, r.resource_usage.as_ref()),
            Err(e) => record_exec_error("unary", &req.sandbox_id, &self.cfg.node_id, req.lease_epoch, &exec_id, elapsed, false, None, e),
        }
        res
    }

    pub async fn exec_stream(self: &Arc<Self>, req: WorkerExecRpcRequest) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        let exec_id = self.next_exec_id();
        let prep = self.prepare_exec_slot(&req, &exec_id).await?;
        let (tx, rx) = mpsc::channel::<ExecStreamEvent>(64);
        let worker = Arc::clone(self);

        crate::telemetry::spawn_traced(async move {
            let (started, mut prep) = (Instant::now(), prep);
            // Even a full output queue must allow Exit/Error without waiting under the slot lock.
            let Ok(terminal) = tx.reserve().await else { return };
            let fail = |e: OrchError, oom: bool, usage: Option<&ExecResourceUsage>| {
                record_exec_error("stream", &req.sandbox_id, &worker.cfg.node_id, req.lease_epoch, &exec_id, started.elapsed().as_secs_f64(), oom, usage, &e);
                ExecStreamEvent::Error { code: e.code.as_str().to_string(), message: e.message }
            };

            if let Err(e) = worker.verify_same_slot(&req.sandbox_id, &prep.slot_mtx, Some(&req.rsandbox_id), req.lease_epoch).await {
                terminal.send(fail(e, false, None));
                return;
            }
            let _ = tx.send(ExecStreamEvent::Started {
                exec_id: exec_id.clone(), sandbox_id: req.sandbox_id.clone(), node_id: worker.cfg.node_id.clone(), lease_epoch: req.lease_epoch,
            }).await;

            let sync_mode = sync_mode_for(prep.profile.sync_strategy);
            let eff_cg_mode = effective_cgroup_mode(worker.cfg.cgroup_mode, prep.profile.limits.cgroup_mode);
            let leaf_guard = match worker.prepare_exec_cgroup_leaf(&req.sandbox_id, &exec_id, &prep.profile.limits, eff_cg_mode).await {
                Ok(g) => g,
                Err(e) => { terminal.send(fail(e, false, None)); return; }
            };
            let leaf_for_cancel = leaf_guard.leaf_path().map(Path::to_path_buf);

            let (mut child, mut active_guard) = match worker.spawn_tracked_exec(
                &req.sandbox_id, &req.rsandbox_id, &exec_id, req.lease_epoch, &req.exec, req.display_command.as_deref(),
                &prep.all_mounts, sync_mode, prep.kek_owned.as_deref().map(String::as_str),
                req.resolved_keychain_values.as_ref(),
                Arc::clone(&prep.active_execs), &prep.slot_closing, true, leaf_guard.leaf_path(), eff_cg_mode,
            ).await {
                Ok(pair) => pair,
                Err(e) => { terminal.send(fail(e, false, None)); return; }
            };
            prep.slot_mtx.lock().await.dirty = true;
            prep.extra_guard.mark_spawned(Arc::clone(&prep.slot_mtx));
            let child_pid = child.id();

            let (stdout, stderr, tx_out, tx_err) = (child.stdout.take(), child.stderr.take(), tx.clone(), tx.clone());
            let out_task = tokio::spawn(async move { if let Some(s) = stdout { pump_utf8_stream(s, tx_out, false).await; } });
            let err_task = tokio::spawn(async move { if let Some(s) = stderr { pump_utf8_stream(s, tx_err, true).await; } });

            let status = tokio::select! {
                st = child.wait() => st,
                _ = tx.closed() => {
                    if let Some(ref lp) = leaf_for_cancel { kill_cgroup_dir(lp); }
                    if let Some(pid) = child_pid {
                        kill_process_group(pid, false);
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        kill_process_group(pid, true);
                    }
                    child.wait().await
                }
            };
            // Disarm and unregister PID immediately after child is reaped so a recycled OS PID
            // can never be killed while stdout/stderr drain tasks finish.
            active_guard.disarm();
            prep.active_execs.lock().await.remove(&exec_id);
            let _ = tokio::join!(out_task, err_task);
            let stream_usage = leaf_guard.finish_and_remove().await;
            let oom_killed = stream_usage.as_ref().is_some_and(|u| u.oom_killed);

            if let Err(e) = worker.finish_exec_mounts(
                &req, &prep.extra_holder_key, &prep.slot_mtx, &mut prep.extra_guard, prep.profile.sync_strategy == SyncStrategy::WriteThrough,
            ).await {
                terminal.send(fail(e, oom_killed, stream_usage.as_ref()));
                return;
            }
            if prep.profile.encrypted {
                let _ = sync_slot_encrypted_children(&prep.sessions, &prep.services, &prep.ptys, None, false).await;
            }
            let dirty = prep.profile.sync_strategy == SyncStrategy::WriteBack || !status.as_ref().is_ok_and(|s| s.success());
            touch_slot_epoch(&prep.slot_mtx, req.lease_epoch, Some(dirty)).await;

            let elapsed = started.elapsed().as_secs_f64();
            let event = match status {
                Ok(st) => {
                    #[cfg(unix)] let signal = std::os::unix::process::ExitStatusExt::signal(&st);
                    #[cfg(not(unix))] let signal: Option<i32> = None;
                    let (code, duration_ms) = (st.code(), started.elapsed().as_millis() as u64);
                    let timed_out = code == Some(124);
                    record_exec_outcome("stream", &req.sandbox_id, &worker.cfg.node_id, req.lease_epoch, &exec_id, elapsed, duration_ms, code, timed_out, oom_killed, stream_usage.as_ref());
                    ExecStreamEvent::Exit {
                        exec_id, exit_code: code, signal, timed_out, oom_killed, duration_ms, sync_revision: None, resource_usage: stream_usage,
                    }
                }
                Err(e) => fail(OrchError::internal(format!("wait rsandbox failed: {e}")), oom_killed, stream_usage.as_ref()),
            };
            terminal.send(event);
        });
        Ok(rx)
    }

    async fn collect_active_execs(slot_mtx: &Mutex<LocalSandboxSlot>) -> Vec<ActiveExecInfo> {
        let active = Arc::clone(&slot_mtx.lock().await.active_execs);
        let map = active.lock().await;
        map.values().map(|r| r.info.clone()).collect()
    }

    pub async fn list_active_execs(&self, sandbox_id: &str) -> Result<Vec<ActiveExecInfo>> {
        let Some(slot_mtx) = self.slots.read().await.get(sandbox_id).cloned() else { return Ok(Vec::new()) };
        Ok(Self::collect_active_execs(&slot_mtx).await)
    }

    pub async fn list_active_execs_fenced(&self, sandbox_id: &str, lease_epoch: u64) -> Result<Vec<ActiveExecInfo>> {
        let slot_mtx = self.get_fenced_slot(sandbox_id, lease_epoch).await?;
        Ok(Self::collect_active_execs(&slot_mtx).await)
    }

    pub async fn kill_exec(&self, req: WorkerKillExecRpcRequest) -> Result<bool> {
        let slot_mtx = self.get_fenced_slot(&req.sandbox_id, req.lease_epoch).await?;
        let active = Arc::clone(&slot_mtx.lock().await.active_execs);
        let Some((pid, leaf)) = active.lock().await.get(&req.exec_id).map(|r| (r.pid, r.cgroup_leaf.clone())) else { return Ok(false) };
        if let Some(ref lp) = leaf { kill_cgroup_dir(lp); }
        kill_process_group(pid, false);
        tokio::time::sleep(Duration::from_millis(150)).await;
        if active.lock().await.contains_key(&req.exec_id) {
            if let Some(ref lp) = leaf { kill_cgroup_dir(lp); }
            kill_process_group(pid, true);
        }
        Ok(true)
    }

    async fn run_in_process<T: Send + 'static>(
        &self, sync_mode: SyncMode, kek_b64: Option<&str>, owner_epoch: Option<u64>,
        op: impl FnOnce(&SandboxManager) -> rsandbox::error::Result<T> + Send + 'static,
    ) -> Result<T> {
        let (master_kek, home_dir, store, parent_span) = (
            decode_kek_b64(kek_b64)?, self.cfg.home_dir.clone(), self.store.clone(), tracing::Span::current(),
        );
        tokio::task::spawn_blocking(move || {
            parent_span.in_scope(|| {
                let ctx = AppContext { home_dir, sync_mode, object_store_cfg: None, master_kek };
                op(&SandboxManager::with_store(ctx, store).with_owner_epoch(owner_epoch)).map_err(OrchError::from)
            })
        }).await.map_err(|e| OrchError::internal(format!("in-process sandbox task join error: {e}")))?
    }

    async fn run_slot_in_process_op_inner(
        &self, sandbox_id: &str, rsandbox_id: &str, lease_epoch: u64, kek_override: Option<&str>, is_write: bool,
        op: impl FnOnce(&SandboxManager) -> rsandbox::error::Result<Value> + Send + 'static,
    ) -> Result<(Value, LockedSlot)> {
        let locked = self.lock_fenced_slot(
            sandbox_id, Some(rsandbox_id), lease_epoch, |p, _| Some(is_write || p.encrypted), true, None,
        ).await?;
        let was_dirty = {
            let mut s = locked.slot_mtx.lock().await;
            let old = s.dirty;
            if is_write { s.dirty = true; }
            old
        };
        let data = {
            let kek = kek_override.or_else(|| locked.slot_kek.as_deref().map(String::as_str));
            self.run_in_process(sync_mode_for(locked.profile.sync_strategy), kek, Some(lease_epoch), op).await?
        };
        if is_write && locked.profile.encrypted {
            let _ = sync_slot_encrypted_children(&locked.sessions, &locked.services, &locked.ptys, None, false).await;
        }
        let dirty = is_write.then_some(was_dirty || locked.profile.sync_strategy == SyncStrategy::WriteBack);
        touch_slot_epoch(&locked.slot_mtx, lease_epoch, dirty).await;
        Ok((data, locked))
    }

    async fn run_slot_in_process_op(
        &self, sandbox_id: &str, rsandbox_id: &str, lease_epoch: u64, kek_override: Option<&str>, is_write: bool,
        op: impl FnOnce(&SandboxManager) -> rsandbox::error::Result<Value> + Send + 'static,
    ) -> Result<Value> {
        self.run_slot_in_process_op_inner(sandbox_id, rsandbox_id, lease_epoch, kek_override, is_write, op)
            .await
            .map(|(data, _)| data)
    }

    pub async fn fs_op(&self, req: WorkerFsRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "read" | "list" | "glob" | "grep" => false,
            "patch" => !req.dry_run,
            "write" | "create_new" | "delete" | "mkdir" => true,
            other => return Err(OrchError::bad_request(format!("unsupported fs op '{other}'"))),
        };
        let WorkerFsRpcRequest {
            sandbox_id, rsandbox_id, lease_epoch, op, path, content, encoding, append, create_new,
            recursive, max_bytes, patch_spec, dry_run, glob_opts, grep_opts, kek_b64,
        } = req;
        let rid = rsandbox_id.clone();
        self.run_slot_in_process_op(&sandbox_id, &rid, lease_epoch, kek_b64.as_deref(), is_write, move |mgr| match op.as_str() {
            "read" => Ok(serde_json::to_value(mgr.fs_read(&rsandbox_id, &path, max_bytes, None, None)?.1)?),
            "write" | "create_new" => {
                let eff_create_new = create_new || op == "create_new";
                let raw = content.unwrap_or_default();
                let decoded = match encoding {
                    rsandbox::storage::patch::FsContentEncoding::Utf8 => raw.into_bytes(),
                    rsandbox::storage::patch::FsContentEncoding::Base64 => base64::engine::general_purpose::STANDARD
                        .decode(raw.trim()).map_err(|e| SandboxError::invalid_arg(format!("invalid base64 content: {e}")))?,
                };
                Ok(serde_json::to_value(mgr.fs_write_with_opts(&rsandbox_id, &path, &decoded, append, eff_create_new, true, None)?.1)?)
            }
            "list" => Ok(serde_json::to_value(mgr.fs_ls(&rsandbox_id, &path)?.1)?),
            "delete" => Ok(serde_json::json!({ "removed": mgr.fs_rm(&rsandbox_id, &path, recursive)?.1 })),
            "mkdir" => Ok(serde_json::json!({ "created_dir": mgr.fs_mkdir(&rsandbox_id, &path)?.1 })),
            "patch" => Ok(serde_json::to_value(mgr.fs_patch(&rsandbox_id, &path, &patch_spec.ok_or_else(|| SandboxError::invalid_arg("fs patch requires patch_spec"))?, dry_run)?.1)?),
            "glob" => Ok(serde_json::to_value(mgr.fs_glob(&rsandbox_id, &glob_opts.ok_or_else(|| SandboxError::invalid_arg("fs glob requires glob_opts"))?)?.1)?),
            "grep" => Ok(serde_json::to_value(mgr.fs_grep(&rsandbox_id, &grep_opts.ok_or_else(|| SandboxError::invalid_arg("fs grep requires grep_opts"))?)?.1)?),
            _ => unreachable!(),
        }).await
    }

    pub async fn fs_download(&self, req: WorkerFsDownloadRpcRequest) -> Result<WorkerFsDownloadStream> {
        let locked = self.lock_fenced_slot(
            &req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch, |p, _| Some(p.encrypted), true, None,
        ).await?;
        let kek = req.kek_b64.as_deref().or_else(|| locked.slot_kek.as_deref().map(String::as_str));
        let (rsbx_id, path, epoch) = (req.rsandbox_id, req.path, req.lease_epoch);
        let mut handle = self.run_in_process(sync_mode_for(locked.profile.sync_strategy), kek, Some(epoch), move |mgr| {
            mgr.fs_open_download(&rsbx_id, &path)
        }).await?;
        touch_slot_epoch(&locked.slot_mtx, epoch, None).await;
        // Release `op_lock` immediately once the file descriptor / DecryptReader is open:
        // on Unix the open inode stays valid across concurrent writes/swaps/evictions, so a
        // slow or stalled HTTP download client can never deadlock shutdown, checkpoint, or exec.
        drop(locked.guards);
        let (resolved_path, size) = (handle.path.clone(), handle.size);
        let (tx, rx) = mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(16);
        let abort_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
        let abort_err_bg = Arc::clone(&abort_err);
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            use std::io::Read as _;
            let mut buf = vec![0u8; 64 * 1024];
            let mut sent: u64 = 0;
            loop {
                match handle.read(&mut buf) {
                    Ok(0) => {
                        if sent < size {
                            let msg = format!("file truncated during download: sent {sent} of {size} bytes");
                            if let Ok(mut g) = abort_err_bg.lock() { *g = Some(msg.clone()); }
                            let err = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, msg);
                            let _ = rt.block_on(tokio::time::timeout(Duration::from_secs(5), tx.send(Err(err))));
                        }
                        break;
                    }
                    Ok(n) => {
                        sent = sent.saturating_add(n as u64);
                        let chunk = bytes::Bytes::copy_from_slice(&buf[..n]);
                        match rt.block_on(tokio::time::timeout(Duration::from_secs(30), tx.send(Ok(chunk)))) {
                            Ok(Ok(())) => {}
                            Err(_) => {
                                if let Ok(mut g) = abort_err_bg.lock() {
                                    *g = Some("download consumer stalled for >30s".into());
                                }
                                break;
                            }
                            Ok(Err(_)) => break,
                        }
                    }
                    Err(e) => {
                        if let Ok(mut g) = abort_err_bg.lock() { *g = Some(e.to_string()); }
                        let _ = rt.block_on(tokio::time::timeout(Duration::from_secs(5), tx.send(Err(e))));
                        break;
                    }
                }
            }
        });
        Ok(WorkerFsDownloadStream { path: resolved_path, size: Some(size), rx, abort_err })
    }

    pub async fn db_op(&self, req: WorkerDbRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "query" | "schema" => false,
            "exec" => true,
            other => return Err(OrchError::bad_request(format!("unsupported db op '{other}'"))),
        };
        let WorkerDbRpcRequest { sandbox_id, rsandbox_id, lease_epoch, op, payload, kek_b64 } = req;
        let rid = rsandbox_id.clone();
        self.run_slot_in_process_op(&sandbox_id, &rid, lease_epoch, kek_b64.as_deref(), is_write, move |mgr| match op.as_str() {
            "query" => {
                let q = payload.sql.ok_or_else(|| SandboxError::invalid_arg("db query payload requires 'sql'"))?;
                Ok(serde_json::to_value(mgr.db_query(&rsandbox_id, &payload.db_path, &q, &payload.params, payload.max_rows, payload.timeout_ms)?.1)?)
            }
            "exec" => Ok(serde_json::to_value(mgr.db_exec(&rsandbox_id, &payload.db_path, payload.sql.as_deref(), &payload.params, &payload.statements, payload.timeout_ms)?.1)?),
            "schema" => Ok(serde_json::to_value(mgr.db_schema(&rsandbox_id, &payload.db_path)?.1)?),
            _ => unreachable!(),
        }).await
    }

    pub async fn keychain_op(&self, req: WorkerKeychainRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "set" => {
                if req.key.is_none() { return Err(OrchError::bad_request("keychain set requires 'key'")); }
                if req.value.is_some() == req.vault_ref.is_some() {
                    return Err(OrchError::bad_request("keychain set requires exactly one of 'value' or 'vault_ref'"));
                }
                true
            }
            "get" => { if req.key.is_none() { return Err(OrchError::bad_request("keychain get requires 'key'")); } false }
            "get_many" => {
                if req.keys.is_empty() {
                    self.get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch).await?;
                    return Ok(serde_json::json!({ "entries": {} }));
                }
                false
            }
            "list" | "list_vault_refs" => false,
            "delete" => { if req.key.is_none() { return Err(OrchError::bad_request("keychain delete requires 'key'")); } true }
            other => return Err(OrchError::bad_request(format!("unsupported keychain op '{other}'"))),
        };
        let WorkerKeychainRpcRequest { sandbox_id, rsandbox_id, lease_epoch, op, db_path, key, keys, value, vault_ref, raw_ref, kek_b64 } = req;
        let (value, rid) = (value.map(Zeroizing::new), rsandbox_id.clone());
        let (out, locked) = self.run_slot_in_process_op_inner(&sandbox_id, &rid, lease_epoch, kek_b64.as_deref(), is_write, move |mgr| match op.as_str() {
            "set" => {
                let k = key.as_deref().unwrap_or_default();
                let mut val = if let Some(ref vref) = vault_ref {
                    serde_json::to_value(mgr.keychain_set_vault_ref(&rsandbox_id, &db_path, k, vref)?.1)?
                } else {
                    serde_json::to_value(mgr.keychain_set(&rsandbox_id, &db_path, k, value.as_deref().map(String::as_str).unwrap_or_default())?.1)?
                };
                if db_path == rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH
                    && let Some(obj) = val.as_object_mut()
                {
                    let has_v = mgr.keychain_has_vault_refs(&rsandbox_id, &db_path).unwrap_or(vault_ref.is_some());
                    obj.insert("_has_vault_refs".to_string(), Value::Bool(has_v));
                }
                Ok(val)
            }
            "get" => {
                let k = key.as_deref().unwrap_or_default();
                let entry = mgr.keychain_get_with_options(&rsandbox_id, &db_path, k, raw_ref)?.1
                    .ok_or_else(|| SandboxError::new(CoreErrorCode::FileNotFound, format!("keychain key '{k}' not found")))?;
                Ok(serde_json::to_value(entry)?)
            }
            "get_many" => Ok(serde_json::json!({ "entries": mgr.keychain_get_many_with_options(&rsandbox_id, &db_path, &keys, raw_ref)?.1 })),
            "list" => Ok(serde_json::json!({ "keys": mgr.keychain_list(&rsandbox_id, &db_path)?.1 })),
            "list_vault_refs" => {
                let all_keys: Vec<String> = mgr.keychain_list(&rsandbox_id, &db_path)?.1
                    .into_iter()
                    .filter(|m| m.source == Some(rsandbox::crypto::KeychainValueSource::Vault))
                    .map(|m| m.key)
                    .filter(|k| keys.is_empty() || keys.contains(k))
                    .collect();
                let entries = if all_keys.is_empty() {
                    BTreeMap::new()
                } else {
                    mgr.keychain_get_many_with_options(&rsandbox_id, &db_path, &all_keys, true)?.1
                };
                Ok(serde_json::json!({ "entries": entries }))
            }
            "delete" => {
                let k = key.as_deref().unwrap_or_default();
                let deleted = mgr.keychain_delete(&rsandbox_id, &db_path, k)?.1;
                let mut val = serde_json::json!({ "key": k, "deleted": deleted });
                if db_path == rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH
                    && let Some(obj) = val.as_object_mut()
                {
                    let has_v = mgr.keychain_has_vault_refs(&rsandbox_id, &db_path).unwrap_or(false);
                    obj.insert("_has_vault_refs".to_string(), Value::Bool(has_v));
                }
                Ok(val)
            }
            _ => unreachable!(),
        }).await?;
        if let Some(has_v) = out.get("_has_vault_refs").and_then(Value::as_bool) {
            let mut s = locked.slot_mtx.lock().await;
            if s.lease_epoch == lease_epoch {
                s.has_vault_keychain = has_v;
            }
        }
        Ok(out)
    }

    pub async fn snapshot_op(&self, req: WorkerSnapshotRpcRequest) -> Result<Value> {
        let is_write = match req.op.as_str() {
            "list" => false,
            "create" | "restore" | "delete" => {
                if req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none() {
                    return Err(OrchError::bad_request(format!("snapshot {} requires 'name'", req.op)));
                }
                true
            }
            other => return Err(OrchError::bad_request(format!("unsupported snapshot op '{other}'"))),
        };
        let WorkerSnapshotRpcRequest { sandbox_id, rsandbox_id, lease_epoch, op, name, kek_b64 } = req;
        let rid = rsandbox_id.clone();
        if op == "restore" {
            let locked = self.lock_fenced_slot(
                &sandbox_id, Some(&rid), lease_epoch, |_, _| Some(true), false, None,
            ).await?;
            let kek = kek_b64.as_deref().or_else(|| locked.slot_kek.as_deref().map(String::as_str));
            let snap_name = name.unwrap_or_default();
            // Preflight snapshot existence BEFORE killing live sessions/services so a 404 typo
            // never tears down active user workloads.
            let (rid_chk, snap_chk) = (rsandbox_id.clone(), snap_name.clone());
            let exists = self.run_in_process(sync_mode_for(locked.profile.sync_strategy), kek, Some(lease_epoch), move |mgr| {
                let (_, snaps) = mgr.snapshot_list(&rid_chk)?;
                Ok(snaps.iter().any(|s| s.name == snap_chk))
            }).await?;
            if !exists {
                return Err(OrchError::not_found(format!("snapshot '{snap_name}' not found for sandbox '{sandbox_id}'")));
            }
            // Terminate all live persistent sessions, background services, and PTYs (discarding Stage 1
            // exit flushes) BEFORE restoring so no exiting child can flush stale tmpfs over
            // the newly restored snapshot, nor stay bound to the pre-restore workspace inode.
            discard_all_slot_sessions_and_services(&locked.sessions, &locked.reaping_sessions, &locked.services, &locked.ptys).await;
            let was_dirty = {
                let mut s = locked.slot_mtx.lock().await;
                let old = s.dirty;
                s.dirty = true;
                old
            };
            let (mut data, has_vault_kc) = self.run_in_process(sync_mode_for(locked.profile.sync_strategy), kek, Some(lease_epoch), move |mgr| {
                let val = serde_json::to_value(mgr.snapshot_restore(&rsandbox_id, &snap_name)?.1)?;
                let has_v = mgr
                    .keychain_has_vault_refs(&rsandbox_id, rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH)
                    .unwrap_or(false);
                Ok((val, has_v))
            }).await?;
            {
                let mut s = locked.slot_mtx.lock().await;
                if s.lease_epoch == lease_epoch {
                    s.has_vault_keychain = has_vault_kc;
                }
            }
            if let Some(obj) = data.as_object_mut() {
                obj.insert("_has_vault_refs".to_string(), Value::Bool(has_vault_kc));
            }
            touch_slot_epoch(&locked.slot_mtx, lease_epoch, Some(was_dirty || locked.profile.sync_strategy == SyncStrategy::WriteBack)).await;
            return Ok(data);
        }
        self.run_slot_in_process_op(&sandbox_id, &rid, lease_epoch, kek_b64.as_deref(), is_write, move |mgr| match op.as_str() {
            "list" => Ok(serde_json::json!({ "snapshots": mgr.snapshot_list(&rsandbox_id)?.1 })),
            "create" => Ok(serde_json::to_value(mgr.snapshot_create(&rsandbox_id, name.as_deref().unwrap_or_default())?.1)?),
            "delete" => { let sn = name.as_deref().unwrap_or_default(); mgr.snapshot_rm(&rsandbox_id, sn)?; Ok(serde_json::json!({ "ok": true, "deleted": sn })) }
            _ => unreachable!(),
        }).await
    }

    pub async fn net_events_list(&self, req: WorkerNetEventsRpcRequest) -> Result<Value> {
        let WorkerNetEventsRpcRequest { sandbox_id, rsandbox_id, lease_epoch, limit, action, kek_b64 } = req;
        let rid = rsandbox_id.clone();
        self.run_slot_in_process_op(&sandbox_id, &rid, lease_epoch, kek_b64.as_deref(), false, move |mgr| {
            Ok(serde_json::json!({ "events": mgr.net_events_list(&rsandbox_id, limit, action.as_deref())?.1 }))
        }).await
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    pub async fn spawn_pty_session(
        &self, sandbox_id: &str, rsandbox_id: &str, lease_epoch: u64, shell: &str, workdir: &str, slave_fd: std::os::fd::OwnedFd,
    ) -> Result<PtySessionHandle> {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // Acquire `op_lock` only for spawn/initial encrypted flush (matching `session_create`/`service_start`),
        // then register the PTY's `Stage1SyncCtrl` on the slot and release `op_lock` so interactive PTY
        // lifetimes never starve concurrent execs, file/SQLite operations, or periodic checkpoints.
        let mut locked = self.lock_fenced_slot(
            sandbox_id, Some(rsandbox_id), lease_epoch, |p, _| Some(p.encrypted), true, None,
        ).await?;
        if locked.ptys.lock().await.len() >= MAX_PTYS_PER_SANDBOX {
            return Err(OrchError::too_many_requests(format!(
                "sandbox '{sandbox_id}' reached maximum concurrent PTY sessions ({MAX_PTYS_PER_SANDBOX})"
            )));
        }
        let op_lock = Arc::clone(&locked.slot_mtx.lock().await.op_lock);
        self.revalidate_host_mounts(&locked.mount_requests, &mut locked.resolved_mounts).await?;
        let exec_id = self.next_exec_id();
        let eff_cg_mode = effective_cgroup_mode(self.cfg.cgroup_mode, locked.profile.limits.cgroup_mode);
        let leaf_guard = self.prepare_exec_cgroup_leaf(sandbox_id, &exec_id, &locked.profile.limits, eff_cg_mode).await?;
        let (sync_ctrl, ctrl_child_fd) = crate::session_mgr::create_sync_ctrl_socketpair()?;
        let (empty_env, shell_cmd) = (BTreeMap::new(), [shell.to_string()]);
        // Always spawn PTY with `SyncMode::Manual` (WriteThrough workspace + RW volume sync is
        // serialized under `op_lock` in `PtySessionHandle::terminate_and_finish`) and explicit
        // empty keychain isolation (`Some(&[])`) so Vault-backed sandboxes can open PTYs without
        // exposing Vault secrets.
        let (mut cmd, key_pipe_r, _) = self.build_rsandbox_exec_cmd(
            rsandbox_id, lease_epoch, SyncMode::Manual, ExecCmdMode::Tty, workdir,
            Some(3_600_000), None, Some(&[]), false, &empty_env, &locked.resolved_mounts, &shell_cmd,
            locked.slot_kek.as_deref().map(String::as_str), None, leaf_guard.leaf_path(), eff_cg_mode, false,
        ).await?;
        let dup_fd = |fd: i32| -> Result<OwnedFd> {
            let new_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if new_fd < 0 { return Err(OrchError::internal(format!("failed to dup PTY slave fd: {}", std::io::Error::last_os_error()))); }
            Ok(unsafe { OwnedFd::from_raw_fd(new_fd) })
        };
        let (slave_out, slave_err) = (dup_fd(slave_fd.as_raw_fd())?, dup_fd(slave_fd.as_raw_fd())?);
        cmd.stdin(Stdio::from(slave_fd)).stdout(Stdio::from(slave_out)).stderr(Stdio::from(slave_err));
        apply_unix_pre_exec_with_fds(&mut cmd, key_pipe_r.as_ref(), Some(&ctrl_child_fd), None);

        let mut active_guard = ActiveExecGuard {
            active_execs: Arc::clone(&locked.active_execs), exec_id: exec_id.clone(),
            pid: None, cgroup_leaf: leaf_guard.leaf_path().map(Path::to_path_buf), armed: true,
        };
        let pty_closing = Arc::new(AtomicBool::new(false));
        let pty_discarded = Arc::new(AtomicBool::new(false));
        let child = {
            let mut active = locked.active_execs.lock().await;
            let mut ptys_map = locked.ptys.lock().await;
            if locked.closing.load(Ordering::Acquire) { return Err(OrchError::conflict(format!("sandbox '{sandbox_id}' is shutting down"))); }
            if ptys_map.len() >= MAX_PTYS_PER_SANDBOX {
                return Err(OrchError::too_many_requests(format!(
                    "sandbox '{sandbox_id}' reached maximum concurrent PTY sessions ({MAX_PTYS_PER_SANDBOX})"
                )));
            }
            let child = cmd.spawn().map_err(|e| OrchError::internal(format!("failed to spawn PTY rsandbox: {e}")))?;
            drop((key_pipe_r, ctrl_child_fd));
            let pid = child.id();
            let leaf_owned = leaf_guard.leaf_path().map(Path::to_path_buf);
            if let Some(pid) = pid {
                active_guard.pid = Some(pid);
                active.insert(exec_id.clone(), RunningExec {
                    info: ActiveExecInfo { exec_id: exec_id.clone(), sandbox_id: sandbox_id.to_string(), command: vec![shell.to_string()], started_at: Utc::now() },
                    pid, cgroup_leaf: leaf_owned.clone(),
                });
            }
            ptys_map.insert(exec_id, PtySlotEntry {
                ctrl: sync_ctrl.clone(),
                closing: Arc::clone(&pty_closing),
                discarded: Arc::clone(&pty_discarded),
                pid,
                cgroup_leaf: leaf_owned,
                encrypted: locked.profile.encrypted,
            });
            child
        };
        locked.slot_mtx.lock().await.dirty = true;
        let session = PtySessionHandle {
            child, sync_ctrl, pty_closing, pty_discarded,
            slot_closing: Arc::clone(&locked.closing),
            slot_kek: locked.slot_kek.clone(),
            ptys: locked.ptys, op_lock, slot_mtx: locked.slot_mtx,
            lease_epoch, write_through: locked.profile.sync_strategy == SyncStrategy::WriteThrough,
            encrypted: locked.profile.encrypted, sessions: locked.sessions, services: locked.services,
            sandbox_id: sandbox_id.to_string(), rsandbox_id: rsandbox_id.to_string(),
            active_guard, _leaf_guard: Some(leaf_guard),
        };
        // Stage 1 can acknowledge a flush only after the CLI drops its startup lock.
        // On plaintext sandboxes this is a no-op that fences the first concurrent write.
        if !session.sync_ctrl.send_cmd(b'F', Duration::from_secs(15)).await? {
            return Err(OrchError::internal("PTY startup synchronization failed"));
        }
        drop(locked.guards);
        Ok(session)
    }

    // ---------------- Stateful Persistent Sessions & Managed Background Services ----------------

    #[cfg(target_os = "linux")]
    async fn prepare_interactive_slot(&self, sandbox_id: &str, rsandbox_id: &str, lease_epoch: u64) -> Result<LockedSlot> {
        let mut locked = self.lock_fenced_slot(sandbox_id, Some(rsandbox_id), lease_epoch, |p, _| Some(p.encrypted), true, None).await?;
        self.revalidate_host_mounts(&locked.mount_requests, &mut locked.resolved_mounts).await?;
        Ok(locked)
    }

    #[cfg(target_os = "linux")]
    #[allow(clippy::too_many_arguments)]
    async fn spawn_interactive_child(
        &self, sandbox_id: &str, rsandbox_id: &str, lease_epoch: u64, leaf_id: &str, workdir_raw: &str,
        env: &BTreeMap<String, String>, keychain_keys: Option<&[String]>, resolved_keychain_values: Option<&BTreeMap<String, String>>,
        argv: &[String], kek_override: Option<&str>, pipe_stdin: bool, label: &str, prep: &LockedSlot,
    ) -> Result<(tokio::process::Child, Stage1SyncCtrl, ExecLeafGuard, String)> {
        let workdir = rsandbox::config::normalize_sandbox_abs_path(workdir_raw).map_err(|e| OrchError::bad_request(e.message))?;
        let eff_cg_mode = effective_cgroup_mode(self.cfg.cgroup_mode, prep.profile.limits.cgroup_mode);
        let leaf_guard = self.prepare_exec_cgroup_leaf(sandbox_id, leaf_id, &prep.profile.limits, eff_cg_mode).await?;
        let (sync_ctrl, ctrl_child_fd) = crate::session_mgr::create_sync_ctrl_socketpair()?;
        let eff_kek = kek_override.or_else(|| prep.slot_kek.as_deref().map(String::as_str));
        let (mut cmd, key_pipe_r, keychain_fd_r) = self.build_rsandbox_exec_cmd(
            rsandbox_id, lease_epoch, SyncMode::Manual, ExecCmdMode::Interactive, &workdir, Some(0), None,
            keychain_keys, false, env, &prep.resolved_mounts, argv, eff_kek, resolved_keychain_values, leaf_guard.leaf_path(), eff_cg_mode, false,
        ).await?;
        cmd.stdin(if pipe_stdin { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        apply_unix_pre_exec_with_fds(&mut cmd, key_pipe_r.as_ref(), Some(&ctrl_child_fd), keychain_fd_r.as_ref());
        if prep.closing.load(Ordering::Acquire) || self.is_fenced() {
            return Err(OrchError::conflict(format!("sandbox '{sandbox_id}' is shutting down or worker fenced")));
        }
        let child = cmd.spawn().map_err(|e| OrchError::internal(format!("failed to spawn {label}: {e}")))?;
        drop((key_pipe_r, ctrl_child_fd, keychain_fd_r));
        Ok((child, sync_ctrl, leaf_guard, workdir))
    }

    pub async fn session_create(&self, req: WorkerSessionCreateRpcRequest) -> Result<SessionInfo> {
        #[cfg(not(target_os = "linux"))]
        { let _ = req; Err(OrchError::bad_request("persistent execution sessions require a Linux execution worker node")) }
        #[cfg(target_os = "linux")]
        {
            self.ensure_not_fenced()?;
            crate::controller::validate_env_map(&req.req.env)?;
            let prep = self.prepare_interactive_slot(&req.sandbox_id, &req.rsandbox_id, req.lease_epoch).await?;
            ensure_vault_keychain_allowed(
                prep.has_vault_keychain,
                req.resolved_keychain_values.as_ref(),
                req.req.keychain_keys.as_deref(),
            )?;
            let dead_handles = {
                let mut smap = prep.sessions.lock().await;
                let mut dead = Vec::new();
                for (id, h) in smap.iter() { if h.try_claim_for_reap().await { dead.push(id.clone()); } }
                let mut handles = Vec::with_capacity(dead.len());
                for id in dead { if let Some(h) = smap.remove(&id) { handles.push(h); } }
                handles
            };
            // Close reclaimed sessions synchronously while `prep.guards` is held so their Stage 1
            // exit flushes complete before spawning the new session.
            for h in dead_handles { h.close_gracefully().await; }
            if prep.sessions.lock().await.len() >= MAX_SESSIONS_PER_SANDBOX {
                return Err(OrchError::too_many_requests(format!("sandbox '{}' reached maximum active persistent sessions ({MAX_SESSIONS_PER_SANDBOX})", req.sandbox_id)));
            }

            let session_id = format!("sess_{}_{}", req.req.kind.as_str(), rsandbox::crypto::random_token_hex(6).map_err(|e| OrchError::internal(format!("session id gen: {e}")))?);
            let idle_timeout_secs = req.req.idle_timeout_secs.unwrap_or(DEFAULT_SESSION_IDLE_TIMEOUT_SECS).clamp(30, MAX_SESSION_IDLE_TIMEOUT_SECS);
            let argv: Vec<String> = match req.req.kind {
                SessionKind::Shell => vec!["/bin/sh".into()],
                SessionKind::Python => vec!["python3".into(), "-u".into(), "-c".into(), PYTHON_REPL_DRIVER.into()],
                SessionKind::Node => vec!["node".into(), "-e".into(), NODE_REPL_DRIVER.into()],
            };
            let (mut child, sync_ctrl, leaf_guard, _) = self.spawn_interactive_child(
                &req.sandbox_id, &req.rsandbox_id, req.lease_epoch, &session_id, &req.req.workdir,
                &req.req.env, req.req.keychain_keys.as_deref(), req.resolved_keychain_values.as_ref(), &argv, req.kek_b64.as_deref(),
                true, "persistent session", &prep,
            ).await?;

            let pid = child.id();
            let stdin = child.stdin.take().ok_or_else(|| OrchError::internal("session child missing stdin"))?;
            let stdout = child.stdout.take().ok_or_else(|| OrchError::internal("session child missing stdout"))?;
            let stderr = child.stderr.take().ok_or_else(|| OrchError::internal("session child missing stderr"))?;
            let eval_active = Arc::new(AtomicBool::new(true));
            let eval_notify = Arc::new(tokio::sync::Notify::new());
            let mut io = SessionIo {
                kind: req.req.kind,
                stdin,
                stdout_rx: spawn_line_reader(stdout, Arc::clone(&eval_active), Arc::clone(&eval_notify)),
                stderr_rx: spawn_line_reader(stderr, Arc::clone(&eval_active), Arc::clone(&eval_notify)),
                eval_active,
                eval_notify,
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

            let (cg_mgr, cg_leaf) = leaf_guard.into_parts();
            let now = Utc::now();
            let meta = Arc::new(Mutex::new(SessionMeta {
                session_id: session_id.clone(), sandbox_id: req.sandbox_id.clone(), kind: req.req.kind,
                status: SessionStatus::Running, cwd: ready_cwd, exec_count: 0, idle_timeout_secs,
                created_at: now, last_active_at: now, exit_code: None, error: None,
                keychain_isolated: req.req.keychain_keys.as_ref().is_some_and(Vec::is_empty),
            }));
            let info = meta.lock().await.to_info();
            let handle = Arc::new(PersistentSessionHandle {
                meta, io: Arc::new(Mutex::new(Some(io))), sync_ctrl, pid,
                cgroup_mgr: cg_mgr, cgroup_leaf: cg_leaf, encrypted: prep.profile.encrypted,
                tearing_down: Arc::new(AtomicBool::new(false)),
            });

            let reject: Option<OrchError> = {
                let mut smap = prep.sessions.lock().await;
                if prep.closing.load(Ordering::Acquire) || self.is_fenced() {
                    Some(OrchError::conflict(format!("sandbox '{}' closed or worker fenced while starting session", req.sandbox_id)))
                } else if smap.len() >= MAX_SESSIONS_PER_SANDBOX {
                    Some(OrchError::too_many_requests(format!("sandbox '{}' reached maximum active persistent sessions ({MAX_SESSIONS_PER_SANDBOX})", req.sandbox_id)))
                } else {
                    smap.insert(session_id.clone(), Arc::clone(&handle));
                    None
                }
            };
            if let Some(err) = reject { handle.close_gracefully().await; return Err(err); }
            if let Err(err) = self.verify_same_slot(&req.sandbox_id, &prep.slot_mtx, Some(&req.rsandbox_id), req.lease_epoch).await {
                prep.sessions.lock().await.remove(&session_id);
                handle.close_gracefully().await;
                return Err(err.without_pre_exec_fallback_safe());
            }
            touch_slot_epoch(&prep.slot_mtx, req.lease_epoch, None).await;
            Ok(info)
        }
    }

    pub async fn session_list(&self, req: WorkerSessionListRpcRequest) -> Result<Vec<SessionInfo>> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch).await?;
        let handles: Vec<_> = Arc::clone(&slot_mtx.lock().await.sessions).lock().await.values().cloned().collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles { out.push(h.info().await); }
        out.sort_by_key(|s| s.created_at);
        Ok(out)
    }

    pub async fn session_exec(&self, req: WorkerSessionExecRpcRequest) -> Result<SessionExecResponse> {
        self.session_exec_inner(req, None).await
    }

    pub async fn session_exec_stream(self: &Arc<Self>, req: WorkerSessionExecRpcRequest) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch).await?;
        let handle = Arc::clone(&slot_mtx.lock().await.sessions).lock().await.get(&req.session_id).cloned()
            .ok_or_else(|| OrchError::not_found(format!("session '{}' not found in sandbox '{}'", req.session_id, req.sandbox_id)))?;
        if req.require_keychain_isolated && !handle.meta.lock().await.keychain_isolated {
            return Err(OrchError::forbidden(format!("session '{}' is not keychain-isolated", req.session_id)));
        }
        let (tx, rx) = mpsc::channel::<SessionStreamEvent>(64);
        let worker = Arc::clone(self);
        crate::telemetry::spawn_traced(async move {
            let Ok(terminal) = tx.reserve().await else { return };
            let ev = match worker.session_exec_inner(req, Some(tx.clone())).await {
                Ok(r) => SessionStreamEvent::Exit {
                    session_id: r.session_id, exit_code: r.exit_code, timed_out: r.timed_out,
                    cwd: r.cwd, duration_ms: r.duration_ms, attached_images: r.attached_images,
                },
                Err(err) => SessionStreamEvent::Error { code: err.code.as_str().to_string(), message: err.message },
            };
            terminal.send(ev);
        });
        Ok(rx)
    }

    async fn session_exec_inner(&self, req: WorkerSessionExecRpcRequest, stream_tx: Option<mpsc::Sender<SessionStreamEvent>>) -> Result<SessionExecResponse> {
        let locked = if let Some(ref tx) = stream_tx {
            tokio::select! {
                biased;
                _ = tx.closed() => return Err(OrchError::conflict("session stream client disconnected")),
                res = self.lock_fenced_slot(
                    &req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch,
                    |p, _| Some(p.encrypted || p.writable_rootfs || p.sync_strategy == SyncStrategy::WriteThrough), false, None,
                ) => res?,
            }
        } else {
            self.lock_fenced_slot(
                &req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch,
                |p, _| Some(p.encrypted || p.writable_rootfs || p.sync_strategy == SyncStrategy::WriteThrough), false, None,
            ).await?
        };
        let handle = locked.sessions.lock().await.get(&req.session_id).cloned()
            .ok_or_else(|| OrchError::not_found(format!("session '{}' not found in sandbox '{}'", req.session_id, req.sandbox_id)))?;
        if req.require_keychain_isolated && !handle.meta.lock().await.keychain_isolated {
            return Err(OrchError::forbidden(format!("session '{}' is not keychain-isolated", req.session_id)));
        }
        if locked.profile.encrypted {
            sync_slot_encrypted_children(&locked.sessions, &locked.services, &locked.ptys, Some(&req.session_id), true).await?;
            handle.sync_in_encrypted().await?;
        }
        let eff_kek = req.kek_b64.as_ref().map(|s| Zeroizing::new(s.clone())).or(locked.slot_kek);

        let before_images = if req.req.auto_attach_images {
            let rid = req.rsandbox_id.clone();
            self.run_in_process(
                SyncMode::Manual, eff_kek.as_deref().map(String::as_str), Some(req.lease_epoch),
                move |mgr| Ok(snapshot_attachment_digests(mgr, &rid)),
            ).await.unwrap_or_default()
        } else {
            HashMap::new()
        };

        let timeout_ms = req.req.timeout_ms.unwrap_or(DEFAULT_SESSION_EVAL_TIMEOUT_MS).clamp(100, MAX_SESSION_EVAL_TIMEOUT_MS);
        let max_output = req.req.max_output_bytes.unwrap_or(DEFAULT_SESSION_MAX_OUTPUT_BYTES).clamp(1024, MAX_SESSION_MAX_OUTPUT_BYTES);

        // Hold `op_lock` across asynchronous cancel teardown if unary `session_exec` is dropped
        // mid-eval (`op_lock` outer -> `handle.io` inner preserves strict lock ordering).
        struct SessionEvalOpGuard {
            guards: Option<OpLockGuards>,
            handle: Arc<PersistentSessionHandle>,
        }
        impl Drop for SessionEvalOpGuard {
            fn drop(&mut self) {
                let Some(guards) = self.guards.take() else { return };
                let handle = Arc::clone(&self.handle);
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let _hold_op_lock = guards;
                        handle.wait_teardown().await;
                    });
                }
            }
        }
        let mut eval_op_guard = SessionEvalOpGuard {
            guards: Some(locked.guards),
            handle: Arc::clone(&handle),
        };
        let eval_res = if let Some(ref tx) = stream_tx {
            let cancel_tx = tx.clone();
            let cancel_handle = Arc::clone(&handle);
            let cancel_watcher = tokio::spawn(async move {
                cancel_tx.closed().await;
                let _ = cancel_handle.interrupt().await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                if cancel_handle.tearing_down.load(Ordering::Acquire) { return; }
                let _ = cancel_handle.sync_ctrl.send_cmd(b'T', Duration::from_secs(2)).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
                if cancel_handle.tearing_down.load(Ordering::Acquire) { return; }
                let _ = cancel_handle.sync_ctrl.send_cmd(b'K', Duration::from_secs(2)).await;
            });
            let res = handle.eval(&req.req.code, timeout_ms, max_output, stream_tx).await;
            cancel_watcher.abort();
            res
        } else {
            handle.eval(&req.req.code, timeout_ms, max_output, None).await
        };
        let _op_guards = eval_op_guard.guards.take();
        let mut resp = eval_res?;

        if locked.profile.encrypted {
            let _ = sync_slot_encrypted_children(&locked.sessions, &locked.services, &locked.ptys, Some(&req.session_id), false).await;
        }
        if req.req.auto_attach_images {
            let rid = req.rsandbox_id.clone();
            resp.attached_images = self.run_in_process(
                SyncMode::Manual, eff_kek.as_deref().map(String::as_str), Some(req.lease_epoch),
                move |mgr| Ok(collect_attached_images(mgr, &rid, &before_images)),
            ).await.unwrap_or_default();
        }
        if locked.profile.sync_strategy == SyncStrategy::WriteThrough && self.store.is_some() {
            let rw_res = self.volumes.sync_rw_volumes_inner(&req.sandbox_id, &locked.checkpoint_mounts, self.store.clone(), Some((&req.rsandbox_id, req.lease_epoch))).await;
            let ws_res = self.run_rsandbox_sync_push(&req.rsandbox_id, req.lease_epoch, eff_kek.as_deref().map(String::as_str)).await;
            if let Err(err) = rw_res.and(ws_res.map(|_| ())) {
                touch_slot_epoch(&locked.slot_mtx, req.lease_epoch, Some(true)).await;
                return Err(err);
            }
        }
        touch_slot_epoch(&locked.slot_mtx, req.lease_epoch, (locked.profile.sync_strategy == SyncStrategy::WriteBack).then_some(true)).await;
        Ok(resp)
    }

    pub async fn session_interrupt(&self, req: WorkerSessionControlRpcRequest) -> Result<bool> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch).await?;
        let handle = Arc::clone(&slot_mtx.lock().await.sessions).lock().await.get(&req.session_id).cloned()
            .ok_or_else(|| OrchError::not_found(format!("session '{}' not found in sandbox '{}'", req.session_id, req.sandbox_id)))?;
        if req.require_keychain_isolated && !handle.meta.lock().await.keychain_isolated {
            return Err(OrchError::forbidden(format!("session '{}' is not keychain-isolated", req.session_id)));
        }
        handle.interrupt().await
    }

    pub async fn session_close(&self, req: WorkerSessionControlRpcRequest) -> Result<bool> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch).await?;
        let (op_lock, sessions, is_enc) = {
            let s = slot_mtx.lock().await;
            (Arc::clone(&s.op_lock), Arc::clone(&s.sessions), s.profile.encrypted)
        };
        let target_handle = sessions.lock().await.get(&req.session_id).cloned();
        if let Some(ref h) = target_handle
            && req.require_keychain_isolated && !h.meta.lock().await.keychain_isolated
        {
            return Err(OrchError::forbidden(format!("session '{}' is not keychain-isolated", req.session_id)));
        }

        let acquire_op = |lock: Arc<RwLock<()>>| async move {
            if is_enc {
                (Some(lock.write_owned().await), None)
            } else {
                (None, Some(lock.read_owned().await))
            }
        };

        // Acquire `op_lock` with bounded escalation (`SIGINT` -> `SIGTERM` -> `SIGKILL` Stage 2) so
        // a SIGINT-ignoring busy session cannot block `session_close` for the full eval timeout.
        let _guard: OpLockGuards = if let Some(ref h) = target_handle && h.meta.lock().await.status == SessionStatus::Busy {
            let _ = h.interrupt().await;
            if let Ok(g) = tokio::time::timeout(Duration::from_secs(2), acquire_op(Arc::clone(&op_lock))).await {
                g
            } else {
                if h.meta.lock().await.status == SessionStatus::Busy {
                    let _ = h.sync_ctrl.send_cmd(b'T', Duration::from_secs(2)).await;
                }
                let term_wait = Duration::from_secs(if is_enc { 16 } else { 4 });
                if let Ok(g) = tokio::time::timeout(term_wait, acquire_op(Arc::clone(&op_lock))).await {
                    g
                } else {
                    if h.meta.lock().await.status == SessionStatus::Busy {
                        let _ = h.sync_ctrl.send_cmd(b'K', Duration::from_secs(2)).await;
                    }
                    let kill_wait = Duration::from_secs(if is_enc { 18 } else { 5 });
                    if let Ok(g) = tokio::time::timeout(kill_wait, acquire_op(Arc::clone(&op_lock))).await {
                        g
                    } else {
                        tokio::time::timeout(Duration::from_secs(5), acquire_op(Arc::clone(&op_lock))).await
                            .map_err(|_| OrchError::conflict("sandbox is busy; retry closing session"))?
                    }
                }
            }
        } else {
            tokio::time::timeout(Duration::from_secs(30), acquire_op(Arc::clone(&op_lock))).await
                .map_err(|_| OrchError::conflict("sandbox is busy; retry closing session"))?
        };

        let removed = {
            let mut smap = sessions.lock().await;
            if let Some(h) = smap.get(&req.session_id)
                && req.require_keychain_isolated && !h.meta.lock().await.keychain_isolated
            {
                return Err(OrchError::forbidden(format!("session '{}' is not keychain-isolated", req.session_id)));
            }
            smap.remove(&req.session_id)
        };
        if let Some(h) = removed {
            h.close_gracefully().await;
            touch_slot_epoch(&slot_mtx, req.lease_epoch, Some(true)).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub async fn service_start(&self, req: WorkerServiceStartRpcRequest) -> Result<ServiceInfo> {
        #[cfg(not(target_os = "linux"))]
        { let _ = req; Err(OrchError::bad_request("managed background services require a Linux execution worker node")) }
        #[cfg(target_os = "linux")]
        {
            self.ensure_not_fenced()?;
            rsandbox::image::validate_identifier(&req.req.name, "service name")?;
            if req.req.command.is_empty() { return Err(OrchError::bad_request("service start requires a non-empty command array")); }
            crate::controller::validate_env_map(&req.req.env)?;
            let compiled_re = compile_service_ready_regex(req.req.ready_regex.as_deref())?;
            let prep = self.prepare_interactive_slot(&req.sandbox_id, &req.rsandbox_id, req.lease_epoch).await?;
            ensure_vault_keychain_allowed(
                prep.has_vault_keychain,
                req.resolved_keychain_values.as_ref(),
                req.req.keychain_keys.as_deref(),
            )?;

            let cleanup_svcs = {
                let mut svcs = prep.services.lock().await;
                if let Some(existing) = svcs.get(&req.req.name)
                    && is_service_active(existing.state.lock().await.status)
                {
                    return Err(OrchError::conflict(format!("service '{}' is already running in sandbox '{}'", req.req.name, req.sandbox_id)));
                }
                if count_active_services(&svcs).await >= MAX_SERVICES_PER_SANDBOX {
                    return Err(OrchError::too_many_requests(format!("sandbox '{}' reached maximum running background services ({MAX_SERVICES_PER_SANDBOX})", req.sandbox_id)));
                }
                let mut to_stop = Vec::new();
                if let Some(old) = svcs.remove(&req.req.name) {
                    to_stop.push(old);
                }
                if svcs.len() >= MAX_TOTAL_SERVICES_PER_SANDBOX {
                    to_stop.extend(evict_inactive_services_for_new_slot(&mut svcs).await);
                }
                if svcs.len() >= MAX_TOTAL_SERVICES_PER_SANDBOX {
                    return Err(OrchError::too_many_requests(format!(
                        "sandbox '{}' reached maximum retained background services ({MAX_TOTAL_SERVICES_PER_SANDBOX}); checkpoint or stop services first",
                        req.sandbox_id
                    )));
                }
                to_stop
            };
            // Synchronously finish stopping any replaced/evicted exited services while `prep.guards` is held.
            if !cleanup_svcs.is_empty() {
                prep.slot_mtx.lock().await.dirty = true;
                for old in cleanup_svcs { old.stop_gracefully().await; }
            }

            let leaf_id = format!("svc_{}_{}", req.req.name, rsandbox::crypto::random_token_hex(4).map_err(|e| OrchError::internal(format!("svc id gen: {e}")))?);
            let (child, sync_ctrl, leaf_guard, workdir) = self.spawn_interactive_child(
                &req.sandbox_id, &req.rsandbox_id, req.lease_epoch, &leaf_id, &req.req.workdir,
                &req.req.env, req.req.keychain_keys.as_deref(), req.resolved_keychain_values.as_ref(), &req.req.command, req.kek_b64.as_deref(),
                false, "background service", &prep,
            ).await?;

            let has_ready_re = compiled_re.is_some();
            let initial_status = if has_ready_re { ServiceStatus::Starting } else { ServiceStatus::Running };
            let now = Utc::now();
            let state = Arc::new(Mutex::new(ServiceState {
                name: req.req.name.clone(), sandbox_id: req.sandbox_id.clone(), command: req.req.command.clone(),
                workdir, status: initial_status, started_at: now, updated_at: now, exit_code: None,
                ready_matched: !has_ready_re, error: None, logs: RingLogBuffer::default(),
                keychain_isolated: req.req.keychain_keys.as_ref().is_some_and(Vec::is_empty),
                exited_uncheckpointed: false,
            }));
            let (cg_mgr, cg_leaf) = leaf_guard.into_parts();
            let handle = Arc::new(spawn_managed_service_supervisor(
                child, state, initial_status, compiled_re, sync_ctrl, cg_mgr, cg_leaf, prep.profile.encrypted,
            ));

            // Re-verify closing, fence, duplicate, MAX_SERVICES_PER_SANDBOX, and MAX_TOTAL_SERVICES_PER_SANDBOX under lock!
            let (reject, late_cleanup): (Option<OrchError>, Vec<Arc<ManagedServiceHandle>>) = {
                let mut svcs = prep.services.lock().await;
                if prep.closing.load(Ordering::Acquire) || self.is_fenced() {
                    (Some(OrchError::conflict(format!("sandbox '{}' closed or worker fenced while starting service", req.sandbox_id))), Vec::new())
                } else if let Some(existing) = svcs.get(&req.req.name) && is_service_active(existing.state.lock().await.status) {
                    (Some(OrchError::conflict(format!("service '{}' is already running in sandbox '{}'", req.req.name, req.sandbox_id))), Vec::new())
                } else if count_active_services(&svcs).await >= MAX_SERVICES_PER_SANDBOX {
                    (Some(OrchError::too_many_requests(format!("sandbox '{}' reached maximum running background services ({MAX_SERVICES_PER_SANDBOX})", req.sandbox_id))), Vec::new())
                } else {
                    let mut to_stop = Vec::new();
                    if let Some(prev) = svcs.remove(&req.req.name) {
                        to_stop.push(prev);
                    }
                    if svcs.len() >= MAX_TOTAL_SERVICES_PER_SANDBOX {
                        to_stop.extend(evict_inactive_services_for_new_slot(&mut svcs).await);
                    }
                    if svcs.len() >= MAX_TOTAL_SERVICES_PER_SANDBOX {
                        (
                            Some(OrchError::too_many_requests(format!(
                                "sandbox '{}' reached maximum retained background services ({MAX_TOTAL_SERVICES_PER_SANDBOX}); checkpoint or stop services first",
                                req.sandbox_id
                            ))),
                            to_stop,
                        )
                    } else {
                        svcs.insert(req.req.name.clone(), Arc::clone(&handle));
                        (None, to_stop)
                    }
                }
            };
            if !late_cleanup.is_empty() {
                prep.slot_mtx.lock().await.dirty = true;
                for h in late_cleanup { h.stop_gracefully().await; }
            }
            if let Some(err) = reject { handle.stop_gracefully().await; return Err(err); }
            if let Err(err) = self.verify_same_slot(&req.sandbox_id, &prep.slot_mtx, Some(&req.rsandbox_id), req.lease_epoch).await {
                prep.services.lock().await.remove(&req.req.name);
                handle.stop_gracefully().await;
                return Err(err.without_pre_exec_fallback_safe());
            }
            // Wait for Stage 1 to drop its startup lock before releasing `op_lock` (matching
            // `spawn_pty_session`). Ignore `Ok(false)` so short-lived services that exit early
            // and close the control channel (EOF) do not fail `service_start`.
            if let Err(err) = handle.sync_ctrl.send_cmd(b'F', Duration::from_secs(15)).await {
                prep.services.lock().await.remove(&req.req.name);
                handle.stop_gracefully().await;
                return Err(err);
            }
            drop(prep.guards);

            if let Some(wait_ms) = req.req.wait_ready_ms.filter(|&ms| ms > 0) {
                let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms.min(30_000));
                let mut status_rx = handle.status_rx.clone();
                while *status_rx.borrow_and_update() == ServiceStatus::Starting {
                    if !matches!(tokio::time::timeout_at(deadline, status_rx.changed()).await, Ok(Ok(()))) { break; }
                }
            }
            touch_slot_epoch(&prep.slot_mtx, req.lease_epoch, Some(true)).await;
            Ok(handle.info().await)
        }
    }

    pub async fn service_list(&self, req: WorkerServiceListRpcRequest) -> Result<Vec<ServiceInfo>> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch).await?;
        let handles: Vec<_> = Arc::clone(&slot_mtx.lock().await.services).lock().await.values().cloned().collect();
        let mut out = Vec::with_capacity(handles.len());
        for h in handles { out.push(h.info().await); }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn service_logs(&self, req: WorkerServiceLogsRpcRequest) -> Result<ServiceLogsResponse> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, None, req.lease_epoch).await?;
        let handle = Arc::clone(&slot_mtx.lock().await.services).lock().await.get(&req.name).cloned()
            .ok_or_else(|| OrchError::not_found(format!("service '{}' not found in sandbox '{}'", req.name, req.sandbox_id)))?;
        if req.require_keychain_isolated && !handle.state.lock().await.keychain_isolated {
            return Err(OrchError::forbidden(format!("service '{}' is not keychain-isolated", req.name)));
        }
        Ok(handle.logs(req.tail, req.since_seq).await)
    }

    pub async fn service_stop(&self, req: WorkerServiceStopRpcRequest) -> Result<bool> {
        self.ensure_not_fenced()?;
        let locked = self.lock_fenced_slot(
            &req.sandbox_id, None, req.lease_epoch, |p, _| Some(p.encrypted), false, None,
        ).await?;
        let removed = {
            let mut svcs = locked.services.lock().await;
            if let Some(h) = svcs.get(&req.name)
                && req.require_keychain_isolated && !h.state.lock().await.keychain_isolated
            {
                return Err(OrchError::forbidden(format!("service '{}' is not keychain-isolated", req.name)));
            }
            svcs.remove(&req.name)
        };
        if let Some(h) = removed {
            h.stop_gracefully().await;
            touch_slot_epoch(&locked.slot_mtx, req.lease_epoch, Some(true)).await;
            Ok(true)
        } else { Ok(false) }
    }

    pub async fn checkpoint(&self, req: WorkerCheckpointRpcRequest) -> Result<WorkerCheckpointRpcResponse> {
        self.ensure_not_fenced()?;
        let slot_mtx = self.get_fenced_slot_checked(&req.sandbox_id, Some(&req.rsandbox_id), req.lease_epoch).await?;
        let rev = self.checkpoint_slot_under_lock(&slot_mtx, Some(req.lease_epoch), req.kek_b64.as_deref(), false, false).await?;
        Ok(WorkerCheckpointRpcResponse { sync_revision: rev })
    }

    async fn release_slot_resources(&self, sandbox_id: &str, holder_key: &str, mounts: &[VolumeMountRequest], evict_rw: bool) {
        self.volumes.release_mounts_for_holder(sandbox_id, holder_key, mounts, evict_rw).await;
        self.remove_sandbox_cgroup(sandbox_id).await;
    }

    pub async fn shutdown(&self, req: WorkerShutdownRpcRequest) -> Result<WorkerShutdownRpcResponse> {
        let _transition = self.transition(&req.sandbox_id).await;
        let slot_opt = self.slots.read().await.get(&req.sandbox_id).cloned();
        rsandbox::image::validate_identifier(&req.rsandbox_id, "sandbox ID")?;
        let receipt = self.cfg.home_dir.join("checkpoints").join(format!("{}.{}.json", req.rsandbox_id, req.lease_epoch));

        if let Some(store) = self.store.as_ref() {
            let (st, rid, nid, exp, is_hib, cfg_path, rcpt) = (
                Arc::clone(store), req.rsandbox_id.clone(), self.cfg.node_id.clone(), req.lease_epoch,
                req.mode == ShutdownMode::Hibernate,
                self.cfg.home_dir.join("sandboxes").join(&req.rsandbox_id).join("config.json"), receipt.clone(),
            );
            let already_evicted = tokio::task::spawn_blocking(move || -> Result<Option<u64>> {
                if let Some(owner) = rsandbox::storage::object_store::sync::SyncEngine::read_fence(&rid, st.as_ref())?
                    && (owner.lease_epoch != exp || owner.node_id != nid)
                {
                    return Err(OrchError::lease_fenced("worker no longer owns this shutdown"));
                }
                if is_hib && !cfg_path.exists() {
                    let rev: u64 = serde_json::from_slice(&fs::read(&rcpt)?)?;
                    let manifest = rsandbox::storage::object_store::sync::SyncEngine::fetch_remote_manifest(&rid, st.as_ref())?;
                    if manifest.is_none_or(|m| m.revision != rev) {
                        return Err(OrchError::conflict("checkpoint receipt does not match remote revision"));
                    }
                    return Ok(Some(rev));
                }
                Ok(None)
            }).await.map_err(|e| OrchError::internal(format!("shutdown precheck join error: {e}")))??;

            if let Some(rev) = already_evicted {
                let removed = self.slots.write().await.remove(&req.sandbox_id);
                let holder = match removed {
                    Some(ref mtx) => mtx.lock().await.mount_holder_key.clone(),
                    None => format!("{}:ep:{}", req.sandbox_id, req.lease_epoch),
                };
                self.release_slot_resources(&req.sandbox_id, &holder, &req.mounts, true).await;
                return Ok(WorkerShutdownRpcResponse { sync_revision: Some(rev), evicted: true });
            }
        }

        struct ClosingResetGuard(Option<Arc<AtomicBool>>);
        impl Drop for ClosingResetGuard {
            fn drop(&mut self) { if let Some(f) = self.0.take() { f.store(false, Ordering::SeqCst); } }
        }
        let mut closing_guard = ClosingResetGuard(None);
        let (op_lock, active_execs, slot_sessions, slot_services, slot_ptys) = if let Some(ref mtx) = slot_opt {
            let s = mtx.lock().await;
            if req.lease_epoch < s.lease_epoch {
                return Err(OrchError::lease_fenced(format!("stale shutdown epoch {} < local epoch {}", req.lease_epoch, s.lease_epoch)));
            }
            s.closing.store(true, Ordering::SeqCst);
            closing_guard.0 = Some(Arc::clone(&s.closing));
            (Arc::clone(&s.op_lock), Arc::clone(&s.active_execs), Arc::clone(&s.sessions), Arc::clone(&s.services), Arc::clone(&s.ptys))
        } else {
            (Arc::new(RwLock::new(())), Arc::new(Mutex::new(HashMap::new())), Arc::new(Mutex::new(HashMap::new())), Arc::new(Mutex::new(HashMap::new())), Arc::new(Mutex::new(HashMap::new())))
        };

        close_all_slot_sessions_and_services(&slot_sessions, &slot_services, &slot_ptys).await;
        let _guard = drain_op_lock_write(op_lock, active_execs, req.grace_ms).await;
        let (mounts, slot_kek, holder_key) = if let Some(ref mtx) = slot_opt {
            let s = mtx.lock().await;
            (s.checkpoint_mounts(), s.kek_b64.clone(), s.mount_holder_key.clone())
        } else {
            (req.mounts.clone(), None, format!("{}:ep:{}", req.sandbox_id, req.lease_epoch))
        };
        let kek = req.kek_b64.as_deref().or_else(|| slot_kek.as_deref().map(String::as_str));

        let (mut sync_revision, mut evicted) = (None, false);
        match req.mode {
            ShutdownMode::Hibernate => {
                self.volumes.sync_rw_volumes_inner(&req.sandbox_id, &mounts, self.store.clone(), Some((&req.rsandbox_id, req.lease_epoch))).await?;
                if self.store.is_some() {
                    let rev = self.run_rsandbox_sync_push(&req.rsandbox_id, req.lease_epoch, kek).await?;
                    sync_revision = Some(rev);
                    let (rcpt, rid_p, ep) = (receipt, req.rsandbox_id.clone(), req.lease_epoch);
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let parent = rcpt.parent().unwrap();
                        fs::create_dir_all(parent)?;
                        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
                        serde_json::to_writer(tmp.as_file_mut(), &rev)?;
                        tmp.as_file().sync_all()?;
                        tmp.persist(&rcpt).map_err(|e| e.error)?;
                        prune_old_receipts(parent, &rid_p, Some(ep));
                        Ok(())
                    }).await.map_err(|e| OrchError::internal(format!("receipt write join error: {e}")))??;
                }
                if let Some(mtx) = slot_opt.as_ref() { mtx.lock().await.kek_b64 = None; }
                self.slots.write().await.remove(&req.sandbox_id);
                closing_guard.0 = None;
                let evict_res = if self.store.is_some() { self.run_rsandbox_sync_evict(&req.rsandbox_id, kek).await } else { Ok(()) };
                self.release_slot_resources(&req.sandbox_id, &holder_key, &mounts, true).await;
                evict_res?;
                evicted = self.store.is_some();
            }
            ShutdownMode::Stop => {
                self.volumes.sync_rw_volumes_inner(&req.sandbox_id, &mounts, self.store.clone(), Some((&req.rsandbox_id, req.lease_epoch))).await?;
                if self.store.is_some() { sync_revision = Some(self.run_rsandbox_sync_push(&req.rsandbox_id, req.lease_epoch, kek).await?); }
                let cleared = if let Some(mtx) = slot_opt {
                    let mut s = mtx.lock().await;
                    (s.dirty, s.kek_b64) = (false, None);
                    std::mem::take(&mut s.pending_volumes)
                } else {
                    Vec::new()
                };
                self.slots.write().await.remove(&req.sandbox_id);
                closing_guard.0 = None;
                if !cleared.is_empty() { self.volumes.evict_rw_volume_dirs(&req.sandbox_id, &cleared).await; }
                self.release_slot_resources(&req.sandbox_id, &holder_key, &mounts, false).await;
            }
            ShutdownMode::Destroy => {
                if !req.keep_remote { self.verify_remote_fence(&req.rsandbox_id, req.lease_epoch, "remote destroy").await?; }
                if let Some(mtx) = slot_opt.as_ref() { mtx.lock().await.kek_b64 = None; }
                self.slots.write().await.remove(&req.sandbox_id);
                closing_guard.0 = None;
                let (rid_d, keep_remote, owner_ep) = (req.rsandbox_id.clone(), req.keep_remote, (!req.keep_remote).then_some(req.lease_epoch));
                let destroy_res = match self.run_in_process(SyncMode::Manual, kek, owner_ep, move |mgr| mgr.destroy(&rid_d, keep_remote).map(|_| ())).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.code == OrchErrorCode::NotFound => {
                        if !req.keep_remote && let Some(store) = &self.store {
                            let (st, rid, ep) = (Arc::clone(store), req.rsandbox_id.clone(), req.lease_epoch);
                            tokio::task::spawn_blocking(move || -> rsandbox::error::Result<()> {
                                if let Some(f) = rsandbox::storage::object_store::sync::SyncEngine::read_fence(&rid, st.as_ref())? && f.lease_epoch > ep {
                                    return Err(SandboxError::new(CoreErrorCode::LeaseFenced, format!("cannot delete remote sandbox '{rid}' at stale epoch {ep} (active epoch {})", f.lease_epoch)));
                                }
                                rsandbox::storage::object_store::sync::SyncEngine::delete_remote_sandbox(&rid, None, st.as_ref())?;
                                Ok(())
                            }).await.map_err(|e| OrchError::internal(format!("delete join error: {e}")))?.map_err(OrchError::from)
                        } else {
                            Ok(())
                        }
                    }
                    Err(e) => Err(e),
                };
                let (ckpt_dir, rid_p) = (self.cfg.home_dir.join("checkpoints"), req.rsandbox_id.clone());
                let _ = tokio::task::spawn_blocking(move || prune_old_receipts(&ckpt_dir, &rid_p, None)).await;
                self.release_slot_resources(&req.sandbox_id, &holder_key, &mounts, true).await;
                destroy_res?;
                evicted = true;
            }
        }
        Ok(WorkerShutdownRpcResponse { sync_revision, evicted })
    }

    async fn quarantine_local_slot(&self, sandbox_id: &str, epoch: u64) {
        tracing::warn!(sandbox_id = %sandbox_id, node_id = %self.cfg.node_id, lease_epoch = epoch, "quarantining stale local sandbox slot");
        let Some(mtx) = self.slots.read().await.get(sandbox_id).cloned() else { return };
        let (op_lock, active_execs, q_sessions, q_reaping, q_services, q_ptys, mount_requests, holder_key) = {
            let mut s = mtx.lock().await;
            if s.lease_epoch != epoch { return; }
            s.closing.store(true, Ordering::SeqCst);
            s.kek_b64 = None;
            (Arc::clone(&s.op_lock), Arc::clone(&s.active_execs), Arc::clone(&s.sessions),
             Arc::clone(&s.reaping_sessions), Arc::clone(&s.services), Arc::clone(&s.ptys), s.mount_requests.clone(), s.mount_holder_key.clone())
        };
        let running: Vec<_> = active_execs.lock().await.values().map(|r| (r.pid, r.cgroup_leaf.clone())).collect();
        kill_running_list(&running, true);

        let tlock = get_or_create_transition_lock(&self.transitions, sandbox_id).await;
        if let Ok(_tg) = tlock.clone().try_lock_owned() && let Ok(_og) = op_lock.clone().try_write_owned() {
            discard_all_slot_sessions_and_services(&q_sessions, &q_reaping, &q_services, &q_ptys).await;
            finalize_quarantine_slot(&self.slots, &self.volumes, self.cgroup_mgr.as_ref(), sandbox_id, &mtx, &holder_key, &mount_requests).await;
            return;
        }
        let (vols, cg_mgr, slots, sbx_owned) = (Arc::clone(&self.volumes), self.cgroup_mgr.clone(), Arc::clone(&self.slots), sandbox_id.to_string());
        crate::telemetry::spawn_traced(async move {
            let _tg = tlock.lock_owned().await;
            discard_all_slot_sessions_and_services(&q_sessions, &q_reaping, &q_services, &q_ptys).await;
            let _og = drain_op_lock_write(op_lock, active_execs, 0).await;
            finalize_quarantine_slot(&slots, &vols, cg_mgr.as_ref(), &sbx_owned, &mtx, &holder_key, &mount_requests).await;
        });
    }

    async fn kill_all_active_execs(&self) {
        let slots: Vec<_> = self.slots.read().await.values().cloned().collect();
        let mut targets = Vec::with_capacity(slots.len());
        for mtx in slots {
            let (active, sessions, services, ptys) = { let s = mtx.lock().await; (Arc::clone(&s.active_execs), Arc::clone(&s.sessions), Arc::clone(&s.services), Arc::clone(&s.ptys)) };
            let running: Vec<_> = active.lock().await.values().map(|r| (r.pid, r.cgroup_leaf.clone())).collect();
            kill_running_list(&running, true);
            targets.push((sessions, services, ptys));
        }
        stream::iter(targets).for_each_concurrent(16, |(s, v, p)| async move { close_all_slot_sessions_and_services(&s, &v, &p).await }).await;
    }

    async fn prepare_exec_cgroup_leaf(
        &self, sandbox_id: &str, exec_id: &str, limits: &rsandbox::config::ResourceLimits, effective_mode: CgroupMode,
    ) -> Result<ExecLeafGuard> {
        if effective_mode == CgroupMode::Off { return Ok(ExecLeafGuard::new(None, None)); }
        let Some(ref mgr) = self.cgroup_mgr else {
            if effective_mode == CgroupMode::Required {
                return Err(OrchError::internal(format!("worker '{}' cannot enforce cgroups v2 (required by policy) for sandbox '{sandbox_id}'", self.cfg.node_id)));
            }
            return Ok(ExecLeafGuard::new(None, None));
        };
        let (m, sid, eid, lim) = (mgr.clone(), sandbox_id.to_string(), exec_id.to_string(), limits.clone());
        match tokio::task::spawn_blocking(move || m.create_exec_leaf(&sid, &eid, &lim, effective_mode))
            .await.map_err(|e| OrchError::internal(format!("cgroup leaf join error: {e}")))?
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
            )).with_pre_exec_fallback_safe());
        }
        Ok(())
    }

    async fn get_fenced_slot(&self, sandbox_id: &str, lease_epoch: u64) -> Result<Arc<Mutex<LocalSandboxSlot>>> {
        self.get_fenced_slot_checked(sandbox_id, None, lease_epoch).await
    }

    async fn get_fenced_slot_checked(&self, sandbox_id: &str, expected_rsandbox_id: Option<&str>, lease_epoch: u64) -> Result<Arc<Mutex<LocalSandboxSlot>>> {
        let slot_mtx = self.slots.read().await.get(sandbox_id).cloned()
            .ok_or_else(|| OrchError::not_found(format!(
                "sandbox '{sandbox_id}' is not loaded on worker '{}'",
                self.cfg.node_id
            )).with_pre_exec_fallback_safe())?;
        self.ensure_not_fenced()?;
        {
            let s = slot_mtx.lock().await;
            if s.closing.load(Ordering::Acquire) {
                return Err(OrchError::conflict(format!(
                    "sandbox '{sandbox_id}' is shutting down on worker '{}'",
                    self.cfg.node_id
                )).with_pre_exec_fallback_safe());
            }
            if lease_epoch != s.lease_epoch {
                return Err(OrchError::lease_fenced(format!(
                    "lease epoch mismatch for sandbox '{sandbox_id}': request={lease_epoch}, worker={}",
                    s.lease_epoch
                )).with_pre_exec_fallback_safe());
            }
            if let Some(rid) = expected_rsandbox_id && s.rsandbox_id != rid {
                return Err(OrchError::lease_fenced(format!(
                    "rsandbox_id mismatch for sandbox '{sandbox_id}': request={rid}, worker={}",
                    s.rsandbox_id
                )).with_pre_exec_fallback_safe());
            }
        }
        Ok(slot_mtx)
    }

    async fn verify_same_slot(&self, sandbox_id: &str, expected: &Arc<Mutex<LocalSandboxSlot>>, expected_rid: Option<&str>, epoch: u64) -> Result<()> {
        let cur = self.get_fenced_slot_checked(sandbox_id, expected_rid, epoch).await?;
        if !Arc::ptr_eq(&cur, expected) {
            return Err(OrchError::lease_fenced(format!(
                "sandbox '{sandbox_id}' slot was replaced while awaiting op_lock"
            )).with_pre_exec_fallback_safe());
        }
        Ok(())
    }

    fn next_exec_id(&self) -> String { format!("ex_{}_{}", Utc::now().timestamp_millis(), self.exec_seq.fetch_add(1, Ordering::Relaxed)) }

    async fn resolve_s3_creds_nonblocking(&self) -> Option<rsandbox::config::S3Credentials> {
        let provider = self.s3_creds_provider.as_ref().map(Arc::clone)?;
        tokio::task::spawn_blocking(move || provider().ok())
            .await
            .ok()
            .flatten()
            .filter(|fresh| !fresh.access_key.is_empty() && !fresh.secret_key.is_empty())
    }

    async fn base_rsandbox_cmd(&self, sync_mode: SyncMode) -> Command {
        let fresh_s3 = if self.cfg.store.is_some() {
            self.resolve_s3_creds_nonblocking().await
        } else {
            None
        };
        self.base_rsandbox_cmd_with_s3(sync_mode, fresh_s3.as_ref())
    }

    fn base_rsandbox_cmd_with_s3(&self, sync_mode: SyncMode, fresh_s3: Option<&rsandbox::config::S3Credentials>) -> Command {
        let mut cmd = Command::new(&self.cfg.rsandbox_bin);
        cmd.kill_on_drop(true)
            .env_remove("RSANDBOX_MASTER_KEY")
            .env_remove("RSANDBOX_KEY_FILE")
            .env_remove("RSANDBOX_KEY_REF")
            .env_remove("RSANDBOX_S3_SESSION_TOKEN")
            .env_remove("VAULT_TOKEN")
            .env_remove("VAULT_ADDR")
            .env_remove("VAULT_NAMESPACE")
            .env_remove("RSANDBOX_VAULT_ADDR")
            .env_remove("RSANDBOX_VAULT_K8S_ROLE")
            .env_remove("RSANDBOX_VAULT_TOKEN");
        // Strictly scrub ALL RSANDBOXD_*, RSANDBOX_VAULT_*, and VAULT_* environment variables
        // so worker Vault credentials / tokens are NEVER leaked to spawned `rsandbox` child processes.
        for (k, _) in std::env::vars_os() {
            if k.to_str().is_some_and(should_scrub_child_env_key) {
                cmd.env_remove(k);
            }
        }
        cmd.arg("--home").arg(&self.cfg.home_dir).arg("--sync-mode").arg(match sync_mode {
            SyncMode::Auto => "auto", SyncMode::Manual => "manual", SyncMode::Off => "off",
        });
        if let Some(ref sc) = self.cfg.store {
            cmd.arg("--store-url").arg(&sc.store_url);
            if let Some(ref ep) = sc.s3_endpoint { cmd.arg("--s3-endpoint").arg(ep); }
            cmd.arg("--s3-region").arg(&sc.s3_region);
            if let Some(fresh) = fresh_s3
                && !fresh.access_key.is_empty()
                && !fresh.secret_key.is_empty()
            {
                cmd.env("RSANDBOX_S3_ACCESS_KEY", &fresh.access_key);
                cmd.env("RSANDBOX_S3_SECRET_KEY", &fresh.secret_key);
                if let Some(ref st) = fresh.session_token {
                    cmd.env("RSANDBOX_S3_SESSION_TOKEN", st);
                }
            } else {
                if let Some(ref ak) = sc.s3_access_key { cmd.env("RSANDBOX_S3_ACCESS_KEY", ak); }
                if let Some(ref sk) = sc.s3_secret_key { cmd.env("RSANDBOX_S3_SECRET_KEY", sk); }
                if let Some(ref st) = self.s3_session_token { cmd.env("RSANDBOX_S3_SESSION_TOKEN", st.as_str()); }
            }
            cmd.env("RSANDBOX_S3_PATH_STYLE", if sc.s3_path_style { "true" } else { "false" });
        }
        cmd
    }

    async fn run_rsandbox_create(&self, profile: &SandboxProfile, extra_env: &BTreeMap<String, String>, kek_b64: Option<&str>) -> Result<(String, Option<u64>)> {
        let mut merged_env = profile.env.clone();
        merged_env.extend(extra_env.clone());
        let create_args = CreateArgs {
            name: None, image: profile.image.clone(), writable_rootfs: profile.writable_rootfs,
            sync_rootfs_upper: false, sync_sealed_bins: false, storage_driver: profile.storage_driver,
            allow_cmds: profile.allow_cmds.as_ref().filter(|c| !c.is_empty()).cloned(),
            net: Some(profile.network_policy), bind_cli_net: profile.bind_cli_net.clone(),
            max_net_mb: profile.max_net_mb, allow_private_net: profile.allow_private_net,
            limits_json: Some(serde_json::to_string(&profile.limits)?), quota_mb: 512, timeout_ms: 30_000,
            memory_mb: None, memory_high_mb: None, memory_swap_mb: None, address_space_mb: None,
            cpu_cores: None, cpu_weight: None, pids_max: None, cgroup_mode: profile.limits.cgroup_mode,
            encrypted: profile.encrypted, env: merged_env.into_iter().map(|(k, v)| format!("{k}={v}")).collect(),
        };
        let (cfg, rev) = self.run_in_process(SyncMode::Manual, kek_b64, None, move |mgr| mgr.create(&create_args)).await?;
        Ok((cfg.id, rev))
    }

    async fn run_rsandbox_sync_push(&self, rsandbox_id: &str, lease_epoch: u64, kek_b64: Option<&str>) -> Result<u64> {
        let rid = rsandbox_id.to_string();
        Ok(self.run_in_process(SyncMode::Manual, kek_b64, Some(lease_epoch), move |mgr| mgr.sync_push_with_fence(&rid, false, Some(lease_epoch))).await?.revision)
    }

    async fn run_rsandbox_sync_pull(&self, rsandbox_id: &str, force: bool, kek_b64: Option<&str>) -> Result<Option<u64>> {
        let rid = rsandbox_id.to_string();
        Ok(Some(self.run_in_process(SyncMode::Manual, kek_b64, None, move |mgr| mgr.sync_pull(&rid, force)).await?.revision))
    }

    async fn run_rsandbox_sync_evict(&self, rsandbox_id: &str, kek_b64: Option<&str>) -> Result<()> {
        let rid = rsandbox_id.to_string();
        self.run_in_process(SyncMode::Manual, kek_b64, None, move |mgr| mgr.sync_evict(&rid)).await.map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    async fn spawn_tracked_exec(
        &self, sandbox_id: &str, rsandbox_id: &str, exec_id: &str, lease_epoch: u64, req: &ExecRequest,
        display_command: Option<&[String]>, mounts: &[DataMountSpec], sync_mode: SyncMode, kek_b64: Option<&str>,
        resolved_keychain_values: Option<&BTreeMap<String, String>>,
        active_execs: Arc<Mutex<HashMap<String, RunningExec>>>, slot_closing: &AtomicBool,
        stream_stdio: bool, cgroup_leaf: Option<&Path>, cgroup_mode: CgroupMode,
    ) -> Result<(tokio::process::Child, ActiveExecGuard)> {
        self.ensure_not_fenced()?;
        if slot_closing.load(Ordering::Acquire) {
            return Err(OrchError::conflict(format!(
                "sandbox '{sandbox_id}' is shutting down on worker '{}'",
                self.cfg.node_id
            )).with_pre_exec_fallback_safe());
        }
        let mode = if stream_stdio { ExecCmdMode::StreamStdio } else { ExecCmdMode::UnaryJson };
        let (mut cmd, key_pipe_r, keychain_fd_r) = self.build_rsandbox_exec_cmd(
            rsandbox_id, lease_epoch, sync_mode, mode, &req.workdir, req.timeout_ms, req.max_output_bytes,
            req.keychain_keys.as_deref(), req.stdin.is_some(), &req.env, mounts, &req.command, kek_b64,
            resolved_keychain_values, cgroup_leaf, cgroup_mode, true,
        ).await?;
        cmd.stdin(if req.stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        apply_unix_pre_exec_with_fds(&mut cmd, key_pipe_r.as_ref(), None, keychain_fd_r.as_ref());

        let mut child = cmd.spawn().map_err(|e| OrchError::internal(format!("failed to spawn rsandbox exec: {e}")))?;
        drop(key_pipe_r);
        drop(keychain_fd_r);

        let (child_pid, leaf_owned) = (child.id(), cgroup_leaf.map(Path::to_path_buf));
        let active_guard = ActiveExecGuard {
            active_execs: Arc::clone(&active_execs), exec_id: exec_id.to_string(),
            pid: child_pid, cgroup_leaf: leaf_owned.clone(), armed: true,
        };
        if let Some(pid) = child_pid {
            active_execs.lock().await.insert(exec_id.to_string(), RunningExec {
                info: ActiveExecInfo {
                    exec_id: exec_id.to_string(), sandbox_id: sandbox_id.to_string(),
                    command: display_command.map(|c| c.to_vec()).unwrap_or_else(|| req.command.clone()),
                    started_at: Utc::now(),
                },
                pid, cgroup_leaf: leaf_owned,
            });
        }
        // Dekker store-load barrier: re-check self-fence & slot-closing AFTER registering PID.
        if self.is_fenced() {
            drop(active_guard);
            let _ = child.wait().await;
            return Err(OrchError::lease_fenced(format!("worker '{}' became self-fenced while spawning exec", self.cfg.node_id)));
        }
        if slot_closing.load(Ordering::SeqCst) {
            drop(active_guard);
            let _ = child.wait().await;
            return Err(OrchError::conflict(format!("sandbox '{sandbox_id}' started shutting down while spawning exec")));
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
        &self, sandbox_id: &str, rsandbox_id: &str, exec_id: &str, lease_epoch: u64, req: &ExecRequest,
        display_command: Option<&[String]>, mounts: &[DataMountSpec], sync_mode: SyncMode, kek_b64: Option<&str>,
        resolved_keychain_values: Option<&BTreeMap<String, String>>,
        active_execs: Arc<Mutex<HashMap<String, RunningExec>>>, slot_closing: &AtomicBool,
        slot_mtx: &Arc<Mutex<LocalSandboxSlot>>, extra_guard: &mut Option<MountsRollbackGuard>,
        leaf_guard: ExecLeafGuard, cgroup_mode: CgroupMode,
    ) -> Result<ExecResponse> {
        let (mut child, mut active_guard) = self.spawn_tracked_exec(
            sandbox_id, rsandbox_id, exec_id, lease_epoch, req, display_command, mounts, sync_mode,
            kek_b64, resolved_keychain_values, Arc::clone(&active_execs), slot_closing, false, leaf_guard.leaf_path(), cgroup_mode,
        ).await?;
        slot_mtx.lock().await.dirty = true;
        if let Some(g) = extra_guard.as_mut() { g.mark_spawned(Arc::clone(slot_mtx)); }

        struct UnaryExecCancelGuard {
            child: Option<tokio::process::Child>, pid: Option<u32>, leaf_path: Option<PathBuf>,
            active_execs: Arc<Mutex<HashMap<String, RunningExec>>>, exec_id: String,
            leaf_guard: Option<ExecLeafGuard>, extra_guard: Option<MountsRollbackGuard>,
        }
        impl Drop for UnaryExecCancelGuard {
            fn drop(&mut self) {
                let Some(mut child) = self.child.take() else { return };
                let (pid, lp, ae, eid, lg, eg) = (
                    self.pid, self.leaf_path.take(), Arc::clone(&self.active_execs),
                    std::mem::take(&mut self.exec_id), self.leaf_guard.take(), self.extra_guard.take(),
                );
                if let Some(ref p) = lp { kill_cgroup_dir(p); }
                if let Some(p) = pid { kill_process_group(p, true); }
                if let Ok(h) = tokio::runtime::Handle::try_current() {
                    h.spawn(async move {
                        let _ = child.wait().await;
                        ae.lock().await.remove(&eid);
                        if let Some(lg) = lg { let _ = lg.finish_and_remove().await; }
                        drop(eg);
                    });
                }
            }
        }

        let (stdout_pipe, stderr_pipe, child_pid, leaf_path) = (
            child.stdout.take(), child.stderr.take(), child.id(), leaf_guard.leaf_path().map(Path::to_path_buf),
        );
        active_guard.disarm();
        let mut cancel_guard = UnaryExecCancelGuard {
            child: Some(child), pid: child_pid, leaf_path, active_execs: Arc::clone(&active_execs),
            exec_id: exec_id.to_string(), leaf_guard: Some(leaf_guard), extra_guard: extra_guard.take(),
        };

        let (out_task, err_task) = (spawn_read_all(stdout_pipe), spawn_read_all(stderr_pipe));
        let status_res = cancel_guard.child.as_mut().unwrap().wait().await;
        let _ = cancel_guard.child.take();
        *extra_guard = cancel_guard.extra_guard.take();
        let leaf_guard = cancel_guard.leaf_guard.take().unwrap();
        active_execs.lock().await.remove(exec_id);
        let fallback_usage = leaf_guard.finish_and_remove().await;
        let (stdout_bytes, stderr_bytes) = (out_task.await.unwrap_or_default(), err_task.await.unwrap_or_default());
        let status = status_res.map_err(|e| OrchError::internal(format!("rsandbox exec wait failed: {e}")))?;

        let raw_out = String::from_utf8_lossy(&stdout_bytes);
        let parsed: Value = serde_json::from_str(raw_out.trim()).map_err(|_| OrchError::internal(format!(
            "rsandbox exec non-JSON output (status={:?}): stdout='{raw_out}' stderr='{}'",
            status.code(), String::from_utf8_lossy(&stderr_bytes)
        )))?;
        if parsed.get("ok").and_then(Value::as_bool) != Some(true) { return Err(parse_rsandbox_error_envelope(&parsed)); }
        let data = parsed.get("data").ok_or_else(|| OrchError::internal("rsandbox exec JSON missing 'data'"))?;
        let resource_usage: Option<ExecResourceUsage> = data.get("resource_usage").and_then(|v| serde_json::from_value(v.clone()).ok()).or(fallback_usage);
        let oom_killed = data.get("oom_killed").and_then(Value::as_bool).unwrap_or_else(|| resource_usage.as_ref().is_some_and(|u| u.oom_killed));
        Ok(ExecResponse {
            sandbox_id: sandbox_id.to_string(), exec_id: exec_id.to_string(), node_id: self.cfg.node_id.clone(), lease_epoch,
            exit_code: data.get("exit_code").and_then(Value::as_i64).map(|n| n as i32),
            signal: data.get("signal").and_then(Value::as_i64).map(|n| n as i32),
            timed_out: data.get("timed_out").and_then(Value::as_bool).unwrap_or(false),
            oom_killed, duration_ms: data.get("duration_ms").and_then(Value::as_u64).unwrap_or(0),
            stdout: data.get("stdout").and_then(Value::as_str).unwrap_or("").to_string(),
            stderr: data.get("stderr").and_then(Value::as_str).unwrap_or("").to_string(),
            stdout_truncated: data.get("stdout_truncated").and_then(Value::as_bool).unwrap_or(false),
            stderr_truncated: data.get("stderr_truncated").and_then(Value::as_bool).unwrap_or(false),
            sync_revision: parsed.get("sync_revision").and_then(Value::as_u64),
            resource_usage,
        })
    }
}

pub(crate) fn is_service_active(st: ServiceStatus) -> bool { matches!(st, ServiceStatus::Starting | ServiceStatus::Ready | ServiceStatus::Running) }

#[cfg(target_os = "linux")]
async fn count_active_services(svcs: &HashMap<String, Arc<ManagedServiceHandle>>) -> usize {
    let mut n = 0;
    for h in svcs.values() { if is_service_active(h.state.lock().await.status) { n += 1; } }
    n
}

#[cfg(target_os = "linux")]
async fn evict_inactive_services_for_new_slot(
    svcs: &mut HashMap<String, Arc<ManagedServiceHandle>>,
) -> Vec<Arc<ManagedServiceHandle>> {
    if svcs.len() < MAX_TOTAL_SERVICES_PER_SANDBOX {
        return Vec::new();
    }
    // Prefer evicting already-checkpointed exited services first; if still at cap (e.g., no-store
    // sandboxes or rapid short-lived services before periodic checkpoint), evict oldest exited
    // entries while caller marks `slot.dirty = true` so final writes are still checkpointed.
    let mut candidates: Vec<(bool, DateTime<Utc>, String)> = Vec::new();
    for (name, h) in svcs.iter() {
        let st = h.state.lock().await;
        if !is_service_active(st.status) {
            candidates.push((st.exited_uncheckpointed, st.updated_at, name.clone()));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    let mut evicted = Vec::new();
    for (_, _, name) in candidates {
        if svcs.len() < MAX_TOTAL_SERVICES_PER_SANDBOX {
            break;
        }
        if let Some(h) = svcs.remove(&name) {
            evicted.push(h);
        }
    }
    evicted
}

async fn get_or_create_transition_lock(transitions: &TransitionMap, id: &str) -> Arc<Mutex<()>> {
    let mut entries = transitions.lock().await;
    entries.retain(|_, lock| lock.strong_count() > 0);
    if let Some(existing) = entries.get(id).and_then(std::sync::Weak::upgrade) { return existing; }
    let lock = Arc::new(Mutex::new(()));
    entries.insert(id.into(), Arc::downgrade(&lock));
    lock
}

async fn transition_lock(transitions: &TransitionMap, id: &str) -> tokio::sync::OwnedMutexGuard<()> {
    get_or_create_transition_lock(transitions, id).await.lock_owned().await
}

#[allow(clippy::too_many_arguments)]
fn record_exec_outcome(
    mode: &'static str, sandbox_id: &str, node_id: &str, lease_epoch: u64, exec_id: &str,
    elapsed_secs: f64, duration_ms: u64, exit_code: Option<i32>, timed_out: bool, oom_killed: bool, usage: Option<&ExecResourceUsage>,
) {
    let outcome = if timed_out { "timeout" } else if oom_killed { "oom_killed" } else if exit_code == Some(0) { "ok" } else { "nonzero_exit" };
    crate::telemetry::record_exec(mode, outcome, elapsed_secs, oom_killed, usage.and_then(|u| u.pids_rejected), usage.and_then(|u| u.cpu_throttled_us));
    tracing::info!(sandbox_id = %sandbox_id, node_id = %node_id, lease_epoch, exec_id = %exec_id, mode, exit_code = ?exit_code, timed_out, oom_killed, duration_ms, "worker exec completed");
}

#[allow(clippy::too_many_arguments)]
fn record_exec_error(
    mode: &'static str, sandbox_id: &str, node_id: &str, lease_epoch: u64, exec_id: &str,
    elapsed_secs: f64, oom_killed: bool, usage: Option<&ExecResourceUsage>, error: &dyn std::fmt::Display,
) {
    crate::telemetry::record_exec(mode, "error", elapsed_secs, oom_killed, usage.and_then(|u| u.pids_rejected), usage.and_then(|u| u.cpu_throttled_us));
    tracing::warn!(sandbox_id = %sandbox_id, node_id = %node_id, lease_epoch, exec_id = %exec_id, mode, error = %error, "worker exec failed");
}

fn decode_kek_b64(kek_b64: Option<&str>) -> Result<Option<Kek>> {
    let Some(kb64) = kek_b64 else { return Ok(None) };
    let raw = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(kb64).map_err(|_| OrchError::bad_request("invalid base64 KEK payload"))?);
    if raw.len() > 4096 { return Err(OrchError::bad_request("KEK payload exceeds 4096-byte limit")); }
    Ok(Some(Kek::from_raw_material(&raw)?))
}

fn scan_local_images_and_digests(home_dir: &Path) -> (Vec<String>, BTreeMap<String, String>) {
    let mut digests = rsandbox::image::ImageManager::hydrated_image_digests(home_dir);
    let mut images: Vec<_> = digests.keys().cloned().collect();
    if let Ok(rd) = fs::read_dir(home_dir.join("images")) {
        for ent in rd.flatten() {
            let Some(name) = ent.file_name().to_str().map(str::to_string) else { continue };
            if digests.contains_key(&name) || name.starts_with('.') || rsandbox::image::validate_identifier(&name, "image").is_err() { continue; }
            let manifest_path = ent.path().join("manifest.json");
            if manifest_path.is_file() {
                if let Ok(raw) = fs::read(&manifest_path)
                    && let Ok(m) = serde_json::from_slice::<rsandbox::image::ImageManifest>(&raw)
                    && let Some(d) = m.digest
                {
                    digests.insert(name.clone(), d);
                }
                images.push(name);
                continue;
            }
            if let Ok(vrd) = fs::read_dir(ent.path().join(".versions")) {
                let mut newest: Option<(std::time::SystemTime, String)> = None;
                for vent in vrd.flatten() {
                    let vp = vent.path();
                    let Some(vname) = vent.file_name().to_str().map(str::to_string) else { continue };
                    if !vp.join("rootfs").is_dir() || vname.starts_with('.') { continue; }
                    let vdig = fs::read(vp.join("manifest.json")).ok()
                        .and_then(|r| serde_json::from_slice::<rsandbox::image::ImageManifest>(&r).ok())
                        .and_then(|m| m.digest).unwrap_or(vname);
                    let mtime = vent.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
                    if newest.as_ref().is_none_or(|(p, _)| mtime > *p) { newest = Some((mtime, vdig)); }
                }
                if let Some((_, d)) = newest { digests.insert(name.clone(), d); images.push(name); }
            }
        }
    }
    images.sort();
    (images, digests)
}

fn prune_old_receipts(dir: &Path, rsandbox_id: &str, keep_epoch: Option<u64>) {
    let prefix = format!("{rsandbox_id}.");
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        if let Some(ep) = ent.file_name().to_str().and_then(|s| s.strip_prefix(&prefix)?.strip_suffix(".json")?.parse::<u64>().ok())
            && keep_epoch.is_none_or(|keep| ep < keep)
        {
            let _ = fs::remove_file(ent.path());
        }
    }
}

async fn pump_utf8_stream<R: AsyncRead + Unpin>(mut reader: R, tx: mpsc::Sender<ExecStreamEvent>, is_stderr: bool) {
    let (mut buf, mut pending) = ([0u8; 4096], Vec::new());
    let emit = |data: String| if is_stderr { ExecStreamEvent::Stderr { data } } else { ExecStreamEvent::Stdout { data } };
    loop {
        let n = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = reader.read(&mut buf) => match res { Ok(n) if n > 0 => n, _ => break },
        };
        pending.extend_from_slice(&buf[..n]);
        let (mut chunk, mut offset) = (String::new(), 0usize);
        while offset < pending.len() {
            match std::str::from_utf8(&pending[offset..]) {
                Ok(valid) => { chunk.push_str(valid); offset = pending.len(); }
                Err(err) => {
                    if err.valid_up_to() > 0 {
                        chunk.push_str(std::str::from_utf8(&pending[offset..offset + err.valid_up_to()]).unwrap_or_default());
                        offset += err.valid_up_to();
                    }
                    if let Some(inv) = err.error_len() { chunk.push('\u{FFFD}'); offset += inv; } else { break; }
                }
            }
        }
        if offset > 0 { pending.drain(..offset); }
        if !chunk.is_empty()
            && !matches!(tokio::time::timeout(Duration::from_secs(30), tx.send(emit(chunk))).await, Ok(Ok(())))
        {
            return;
        }
    }
    if !pending.is_empty() {
        let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(emit(String::from_utf8_lossy(&pending).into_owned()))).await;
    }
}

fn parse_rsandbox_error_envelope(v: &Value) -> OrchError {
    let err = v.get("error");
    let msg = err.and_then(|e| e.get("message")).and_then(Value::as_str).unwrap_or("rsandbox command failed");
    if let Some(code_val) = err.and_then(|e| e.get("code"))
        && let Ok(core_code) = serde_json::from_value::<CoreErrorCode>(code_val.clone())
    {
        return OrchError::from(SandboxError::new(core_code, msg));
    }
    OrchError::internal(msg)
}

#[cfg(unix)]
fn prepare_key_pipe(kek_b64: &str) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut raw = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(kek_b64).map_err(|_| OrchError::bad_request("invalid base64 KEK payload"))?);
    if raw.len() > 4096 { return Err(OrchError::bad_request("KEK payload exceeds 4096-byte anonymous pipe buffer limit")); }
    let mut fds = [0i32; 2];
    #[cfg(target_os = "linux")]
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let rc = unsafe {
        let r = libc::pipe(fds.as_mut_ptr());
        if r == 0 { libc::fcntl(fds[0], libc::F_SETFD, libc::FD_CLOEXEC); libc::fcntl(fds[1], libc::F_SETFD, libc::FD_CLOEXEC); }
        r
    };
    if rc != 0 { return Err(OrchError::internal(format!("pipe() for --key-fd failed: {}", std::io::Error::last_os_error()))); }
    let (r_fd, w_fd) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let mut written = 0;
    while written < raw.len() {
        let n = unsafe { libc::write(w_fd.as_raw_fd(), raw[written..].as_ptr().cast(), raw.len() - written) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted { continue; }
            return Err(OrchError::internal("failed to write KEK to anonymous pipe"));
        }
        if n == 0 { return Err(OrchError::internal("unexpected zero write to KEK pipe")); }
        written += n as usize;
    }
    raw.zeroize();
    drop(w_fd);
    Ok(r_fd)
}

#[cfg(unix)]
fn prepare_keychain_fd(overrides: &BTreeMap<String, String>) -> Result<std::os::fd::OwnedFd> {
    use std::io::{Seek, SeekFrom, Write};
    #[cfg(not(target_os = "linux"))]
    use std::os::fd::AsRawFd;
    #[cfg(target_os = "linux")]
    use std::os::fd::FromRawFd;
    use std::os::fd::OwnedFd;
    const MAX_KEYCHAIN_FD_BYTES: usize = 4 * 1024 * 1024;
    let mut payload = Zeroizing::new(serde_json::to_vec(overrides)?);
    if payload.len() > MAX_KEYCHAIN_FD_BYTES {
        return Err(OrchError::bad_request("resolved Vault keychain payload exceeds 4 MiB limit"));
    }
    #[cfg(target_os = "linux")]
    let mut file = {
        let raw_fd = unsafe { libc::memfd_create(c"rsbx-kc".as_ptr(), libc::MFD_CLOEXEC) };
        if raw_fd < 0 {
            return Err(OrchError::internal(format!(
                "memfd_create() for --keychain-fd failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        unsafe { fs::File::from_raw_fd(raw_fd) }
    };
    #[cfg(not(target_os = "linux"))]
    let mut file = {
        let f = tempfile::tempfile().map_err(|e| OrchError::internal(format!("tempfile() for --keychain-fd failed: {e}")))?;
        unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC); }
        f
    };
    file.write_all(&payload).map_err(|e| OrchError::internal(format!("failed writing --keychain-fd payload: {e}")))?;
    file.seek(SeekFrom::Start(0)).map_err(|e| OrchError::internal(format!("failed rewinding --keychain-fd: {e}")))?;
    payload.zeroize();
    Ok(OwnedFd::from(file))
}

#[cfg(unix)]
fn apply_unix_pre_exec_with_fds(
    cmd: &mut Command,
    key_pipe_r: Option<&std::os::fd::OwnedFd>,
    sync_ctrl_r: Option<&std::os::fd::OwnedFd>,
    keychain_fd_r: Option<&std::os::fd::OwnedFd>,
) {
    use std::os::fd::AsRawFd;
    let raw_fds = [
        key_pipe_r.map(|f| f.as_raw_fd()),
        sync_ctrl_r.map(|f| f.as_raw_fd()),
        keychain_fd_r.map(|f| f.as_raw_fd()),
    ];
    unsafe {
        cmd.pre_exec(move || {
            let _ = libc::setpgid(0, 0);
            let mut srcs = raw_fds;
            // Phase 1: move any source FD that collides with target range 3..=5 to >= 6.
            for slot in &mut srcs {
                if let Some(fd) = *slot && (3..=5).contains(&fd) {
                    let moved = libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 6);
                    if moved < 0 { return Err(std::io::Error::last_os_error()); }
                    *slot = Some(moved);
                }
            }
            // Phase 2: collision-free dup2 onto exact targets 3, 4, 5 (clears FD_CLOEXEC).
            for (src_opt, dst) in srcs.into_iter().zip([3i32, 4, 5]) {
                if let Some(src) = src_opt && libc::dup2(src, dst) < 0 {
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
            if let Ok(h) = tokio::runtime::Handle::try_current() { h.spawn_blocking(move || { let _ = rsandbox::image::force_remove_dir_all(&dir); }); }
            else { let _ = rsandbox::image::force_remove_dir_all(&dir); }
        }
    }
}

async fn has_active_services(services: &ServiceMap) -> bool {
    let svcs = services.lock().await;
    for h in svcs.values() {
        if is_service_active(h.state.lock().await.status) { return true; }
    }
    false
}

async fn has_services_needing_checkpoint(services: &ServiceMap) -> bool {
    let svcs = services.lock().await;
    for h in svcs.values() {
        let st = h.state.lock().await;
        if is_service_active(st.status) || st.exited_uncheckpointed { return true; }
    }
    false
}

async fn collect_exited_uncheckpointed_services(services: &ServiceMap) -> Vec<Arc<ManagedServiceHandle>> {
    let svcs = services.lock().await;
    let mut out = Vec::new();
    for h in svcs.values() {
        let st = h.state.lock().await;
        if !is_service_active(st.status) && st.exited_uncheckpointed {
            out.push(Arc::clone(h));
        }
    }
    out
}

async fn sync_slot_encrypted_children(sessions: &SessionMap, services: &ServiceMap, ptys: &PtyCtrlMap, skip_session_id: Option<&str>, flush: bool) -> Result<()> {
    let sess_list: Vec<_> = sessions.lock().await.iter().filter(|(id, _)| skip_session_id != Some(id.as_str())).map(|(_, h)| Arc::clone(h)).collect();
    let svc_list: Vec<_> = services.lock().await.values().cloned().collect();
    let pty_list: Vec<_> = ptys.lock().await.values().cloned().collect();
    if flush {
        for s in sess_list { s.flush_encrypted().await.inspect_err(|e| tracing::warn!(error = %e, "encrypted session flush_encrypted failed"))?; }
        for v in svc_list { v.flush_encrypted().await.inspect_err(|e| tracing::warn!(error = %e, "encrypted service flush_encrypted failed"))?; }
        for p in pty_list {
            if p.closing.load(Ordering::Acquire) { continue; }
            if !p.ctrl.send_cmd(b'F', Duration::from_secs(15)).await? && !p.closing.load(Ordering::Acquire) {
                tracing::debug!("encrypted PTY FLUSH_NOW socket closed (PTY likely exited)");
            }
        }
    } else {
        for s in sess_list { let _ = s.sync_in_encrypted().await; }
        for v in svc_list { let _ = v.sync_in_encrypted().await; }
        for p in pty_list {
            if !p.closing.load(Ordering::Acquire) {
                let _ = p.ctrl.send_cmd(b'S', Duration::from_secs(15)).await;
            }
        }
    }
    Ok(())
}

async fn close_all_slot_sessions_and_services(sessions: &SessionMap, services: &ServiceMap, ptys: &PtyCtrlMap) {
    let drained_s: Vec<_> = sessions.lock().await.drain().map(|(_, v)| v).collect();
    let drained_v: Vec<_> = services.lock().await.drain().map(|(_, v)| v).collect();
    let drained_p: Vec<_> = ptys.lock().await.drain().map(|(_, v)| v).collect();
    tokio::join!(
        stream::iter(drained_s).for_each_concurrent(8, |s| async move { s.close_gracefully().await; }),
        stream::iter(drained_v).for_each_concurrent(8, |v| async move { v.stop_gracefully().await; }),
        stream::iter(drained_p).for_each_concurrent(8, |p| async move {
            p.closing.store(true, Ordering::SeqCst);
            let wait_secs = if p.encrypted { 15 } else { 3 };
            let _ = p.ctrl.send_cmd(b'T', Duration::from_secs(2)).await;
            if !p.ctrl.wait_eof(Duration::from_secs(wait_secs)).await {
                let _ = p.ctrl.send_cmd(b'K', Duration::from_secs(2)).await;
                if !p.ctrl.wait_eof(Duration::from_secs(wait_secs)).await {
                    if let Some(ref leaf) = p.cgroup_leaf { kill_cgroup_dir(leaf); }
                    if let Some(pid) = p.pid { kill_process_group(pid, true); }
                }
            }
            p.ctrl.close();
        }),
    );
}

async fn discard_all_slot_sessions_and_services(sessions: &SessionMap, reaping_sessions: &ReapingSessions, services: &ServiceMap, ptys: &PtyCtrlMap) {
    let mut drained_s: Vec<_> = sessions.lock().await.drain().map(|(_, v)| v).collect();
    drained_s.extend(reaping_sessions.lock().await.drain(..));
    let drained_v: Vec<_> = services.lock().await.drain().map(|(_, v)| v).collect();
    let drained_p: Vec<_> = ptys.lock().await.drain().map(|(_, v)| v).collect();
    tokio::join!(
        stream::iter(drained_s).for_each_concurrent(8, |s| async move { s.close_discarding_state().await; }),
        stream::iter(drained_v).for_each_concurrent(8, |v| async move { v.stop_discarding_state().await; }),
        stream::iter(drained_p).for_each_concurrent(8, |p| async move {
            p.discarded.store(true, Ordering::SeqCst);
            p.closing.store(true, Ordering::SeqCst);
            if let Some(pid) = p.pid { kill_process_group(pid, true); }
            if let Some(ref leaf) = p.cgroup_leaf { kill_cgroup_dir(leaf); }
            p.ctrl.close();
        }),
    );
}

#[cfg(unix)]
fn kill_process_group(pid: u32, force: bool) {
    let Ok(pid_t) = libc::pid_t::try_from(pid) else { return };
    if pid == 0 { return; }
    let sig = if force { libc::SIGKILL } else { libc::SIGTERM };
    unsafe { let _ = libc::kill(-pid_t, sig); let _ = libc::kill(pid_t, sig); }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: u32, _force: bool) {}

pub fn discover_rsandbox_binary(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit { return p.to_path_buf(); }
    if let Ok(exe) = std::env::current_exe() && let Some(dir) = exe.parent() {
        for cand in [dir.join("rsandbox"), dir.parent().map_or_else(PathBuf::new, |p| p.join("rsandbox"))] {
            if cand.is_file() { return cand; }
        }
    }
    PathBuf::from("rsandbox")
}

#[cfg(test)]
mod lease_tests {
    use super::*;

    fn test_worker(node_id: &str, home_dir: PathBuf, store_url: Option<String>, max_sandboxes: usize) -> Arc<WorkerEngine> {
        Arc::new(WorkerEngine::new(WorkerConfig {
            node_id: node_id.into(), rsandbox_bin: "rsandbox".into(), home_dir,
            store: store_url.map(|u| WorkerStoreConfig {
                store_url: u, s3_endpoint: None, s3_region: "us-east-1".into(),
                s3_access_key: None, s3_secret_key: None, s3_path_style: true,
            }),
            max_sandboxes, cache_budget_bytes: 0, allowed_host_mount_roots: Vec::new(),
            labels: BTreeMap::new(), lease_ttl_secs: 60, cgroup_root: None, cgroup_mode: CgroupMode::Auto,
        }).unwrap())
    }

    #[tokio::test]
    async fn contended_heartbeat_and_delayed_ack_preserve_workspace() {
        let home = tempfile::tempdir().unwrap();
        let worker = test_worker("node", home.path().into(), None, 1);
        let path = home.path().join("sandboxes/local/workspace/data");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "only local copy").unwrap();
        let slot = Arc::new(Mutex::new(LocalSandboxSlot::new(
            "instance".into(), "local".into(), 7, "instance:ep:7".into(),
            serde_json::from_value(serde_json::json!({"name": "default"})).unwrap(),
            Vec::new(), Vec::new(), true, false, None,
        )));
        worker.slots.write().await.insert("instance".into(), slot.clone());
        let busy = slot.lock().await;
        let heartbeat = worker.snapshot_heartbeat_request();
        tokio::pin!(heartbeat);
        assert!(tokio::time::timeout(Duration::from_millis(10), &mut heartbeat).await.is_err());
        drop(busy);
        let snapshot = heartbeat.await;
        assert_eq!(snapshot.held_leases["instance"], 7);
        slot.lock().await.lease_epoch = 8;
        worker.record_controller_ack(Instant::now(), &snapshot.held_leases, &BTreeMap::new()).await;
        assert!(worker.get_fenced_slot("instance", 8).await.is_ok());
        let latest = worker.snapshot_heartbeat_request().await;
        worker.record_controller_ack(Instant::now(), &latest.held_leases, &BTreeMap::new()).await;
        assert!(worker.get_fenced_slot("instance", 8).await.is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "only local copy");
    }

    #[tokio::test]
    async fn test_pass5_same_epoch_wake_preserves_writeback_and_stop_unloads_slot() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, bucket, rootfs) = (tmp.path().join("worker"), tmp.path().join("bucket"), tmp.path().join("rootfs"));
        fs::create_dir_all(&bucket).unwrap();
        fs::create_dir_all(rootfs.join("bin")).unwrap();
        fs::write(rootfs.join("bin/sh"), "#!/bin/sh\n").unwrap();
        let ctx = AppContext { home_dir: home.clone(), sync_mode: SyncMode::Manual, object_store_cfg: None, master_kek: None };
        rsandbox::image::import::import_image(&ctx, "p5-img", &rootfs, false, None).unwrap();

        let worker = test_worker("node-p5", home.clone(), Some(format!("file://{}", bucket.display())), 4);
        let prof: SandboxProfile = serde_json::from_value(serde_json::json!({ "name": "p5-wb", "image": "p5-img", "sync_strategy": "write_back" })).unwrap();

        let wake1 = worker.wake(WorkerWakeRequest {
            sandbox_id: "sbx_p5".into(), rsandbox_id: None, profile: prof.clone(), lease_epoch: 1,
            mounts: Vec::new(), env: BTreeMap::new(), kek_b64: None,
        }).await.unwrap();
        let rsbx_id = wake1.rsandbox_id.clone();

        let mut w_req = WorkerFsRpcRequest::new("write", "/workspace/dirty.txt");
        (w_req.sandbox_id, w_req.rsandbox_id, w_req.lease_epoch, w_req.content) = ("sbx_p5".into(), rsbx_id.clone(), 1, Some("UNCHECKPOINTED_DATA".into()));
        worker.fs_op(w_req).await.unwrap();

        let wake_dup = worker.wake(WorkerWakeRequest {
            sandbox_id: "sbx_p5".into(), rsandbox_id: Some(rsbx_id.clone()), profile: prof.clone(), lease_epoch: 1,
            mounts: Vec::new(), env: BTreeMap::new(), kek_b64: None,
        }).await.unwrap();
        assert_eq!(wake_dup.rsandbox_id, rsbx_id);
        assert!(!wake_dup.hydrated_from_remote);

        let mut r_req = WorkerFsRpcRequest::new("read", "/workspace/dirty.txt");
        (r_req.sandbox_id, r_req.rsandbox_id, r_req.lease_epoch, r_req.max_bytes) = ("sbx_p5".into(), rsbx_id.clone(), 1, 4096);
        assert_eq!(worker.fs_op(r_req).await.unwrap()["content"], "UNCHECKPOINTED_DATA");

        let stop_resp = worker.shutdown(WorkerShutdownRpcRequest {
            sandbox_id: "sbx_p5".into(), rsandbox_id: rsbx_id.clone(), lease_epoch: 1,
            mode: ShutdownMode::Stop, grace_ms: 500, keep_remote: false, mounts: Vec::new(), kek_b64: None,
        }).await.unwrap();
        assert!(!stop_resp.evicted);
        assert_eq!(worker.list_active_execs_fenced("sbx_p5", 1).await.unwrap_err().code, OrchErrorCode::NotFound);
        assert!(home.join("sandboxes").join(&rsbx_id).join("workspace/dirty.txt").is_file(), "Stop must preserve local workspace files for fast local restart");
    }

    #[test]
    fn effective_cgroup_mode_precedence_cannot_weaken_host_required() {
        assert_eq!(effective_cgroup_mode(CgroupMode::Required, CgroupMode::Off), CgroupMode::Required);
        assert_eq!(effective_cgroup_mode(CgroupMode::Required, CgroupMode::Auto), CgroupMode::Required);
        assert_eq!(effective_cgroup_mode(CgroupMode::Auto, CgroupMode::Required), CgroupMode::Required);
        assert_eq!(effective_cgroup_mode(CgroupMode::Auto, CgroupMode::Off), CgroupMode::Off);
        assert_eq!(effective_cgroup_mode(CgroupMode::Off, CgroupMode::Required), CgroupMode::Required);
        assert_eq!(effective_cgroup_mode(CgroupMode::Off, CgroupMode::Auto), CgroupMode::Off);
    }

    #[tokio::test]
    async fn test_pass6_transient_self_fence_preserves_dirty_slot_and_wake_validates_before_closing() {
        let tmp = tempfile::tempdir().unwrap();
        let (home, bucket) = (tmp.path().join("worker"), tmp.path().join("bucket"));
        fs::create_dir_all(&bucket).unwrap();
        let worker = test_worker("node-p6", home, Some(format!("file://{}", bucket.display())), 4);
        let prof: SandboxProfile = serde_json::from_value(serde_json::json!({
            "name": "p6-wb", "image": "p6-img", "sync_strategy": "write_back", "checkpoint_interval_secs": 1
        })).unwrap();
        let mut raw_slot = LocalSandboxSlot::new(
            "sbx_p6".into(), "rsbx_p6".into(), 3, "sbx_p6:ep:3:1".into(), prof.clone(), Vec::new(), Vec::new(), true, false, None,
        );
        raw_slot.last_checkpoint_at = Instant::now() - Duration::from_secs(10);
        let slot = Arc::new(Mutex::new(raw_slot));
        worker.slots.write().await.insert("sbx_p6".into(), Arc::clone(&slot));

        worker.fenced.store(true, Ordering::SeqCst);
        let err = worker.checkpoint_slot_under_lock(&slot, Some(3), None, true, true).await.unwrap_err();
        assert_eq!(err.code, OrchErrorCode::LeaseFenced);
        assert!(err.message.contains("is self-fenced"));
        worker.run_checkpoint_tick().await;
        assert!(worker.slots.read().await.contains_key("sbx_p6"), "transient self-fence must never quarantine a dirty Write-Back slot");
        worker.fenced.store(false, Ordering::SeqCst);

        let mut bad_prof = prof;
        bad_prof.limits.cpu_weight = Some(999_999);
        let wake_err = worker.wake(WorkerWakeRequest {
            sandbox_id: "sbx_p6".into(), rsandbox_id: Some("rsbx_p6".into()), profile: bad_prof,
            lease_epoch: 4, mounts: Vec::new(), env: BTreeMap::new(), kek_b64: None,
        }).await.unwrap_err();
        assert_eq!(wake_err.code, OrchErrorCode::BadRequest);
        assert!(!slot.lock().await.closing.load(Ordering::Acquire), "invalid higher-epoch wake must not strand existing slot in closing=true");
        assert!(worker.get_fenced_slot("sbx_p6", 3).await.is_ok());
    }

    #[tokio::test]
    async fn test_base_rsandbox_cmd_scrubs_vault_env_and_injects_live_s3_creds() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("dump_env.sh");
        fs::write(&script, "#!/bin/sh\nenv\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let s3_provider: rsandbox::config::S3CredentialsProvider = Arc::new(|| {
            Ok(rsandbox::config::S3Credentials {
                access_key: "AKIA_LIVE_V1".to_string(),
                secret_key: "SECRET_LIVE_V1".to_string(),
                session_token: Some("SESS_LIVE_V1".to_string()),
            })
        });
        let worker = WorkerEngine::new_with_s3_options(
            WorkerConfig {
                node_id: "node-scrub".into(),
                rsandbox_bin: script.clone(),
                home_dir: tmp.path().join("home"),
                store: Some(WorkerStoreConfig {
                    store_url: "s3://test-bucket/pfx".into(),
                    s3_endpoint: Some("http://127.0.0.1:9000".into()),
                    s3_region: "us-east-1".into(),
                    s3_access_key: None,
                    s3_secret_key: None,
                    s3_path_style: true,
                }),
                max_sandboxes: 4,
                cache_budget_bytes: 128 * 1024 * 1024,
                allowed_host_mount_roots: Vec::new(),
                labels: BTreeMap::new(),
                lease_ttl_secs: 60,
                cgroup_root: None,
                cgroup_mode: CgroupMode::Off,
            },
            None,
            Some(s3_provider),
        )
        .unwrap();

        let cmd = worker.base_rsandbox_cmd(SyncMode::Manual).await;
        // Inspect the std::process::Command env map directly via spawn output while checking scrubbed keys:
        // Explicitly verify that base_rsandbox_cmd injects live S3 creds and removes Vault vars:
        let std_cmd = cmd.as_std();
        let envs: BTreeMap<String, Option<String>> = std_cmd
            .get_envs()
            .map(|(k, v)| (k.to_string_lossy().to_string(), v.map(|x| x.to_string_lossy().to_string())))
            .collect();
        assert_eq!(envs.get("RSANDBOX_S3_ACCESS_KEY"), Some(&Some("AKIA_LIVE_V1".to_string())));
        assert_eq!(envs.get("RSANDBOX_S3_SECRET_KEY"), Some(&Some("SECRET_LIVE_V1".to_string())));
        assert_eq!(envs.get("RSANDBOX_S3_SESSION_TOKEN"), Some(&Some("SESS_LIVE_V1".to_string())));
        assert_eq!(envs.get("VAULT_TOKEN"), Some(&None));
        assert_eq!(envs.get("VAULT_ADDR"), Some(&None));
        assert_eq!(envs.get("RSANDBOX_VAULT_K8S_ROLE"), Some(&None));
        assert_eq!(envs.get("RSANDBOX_KEY_REF"), Some(&None));
        assert_eq!(envs.get("RSANDBOX_MASTER_KEY"), Some(&None));
        assert!(should_scrub_child_env_key("VAULT_CLIENT_KEY"));
        assert!(should_scrub_child_env_key("RSANDBOX_VAULT_SECRET_ID"));
        assert!(should_scrub_child_env_key("RSANDBOXD_API_TOKEN"));
        assert!(!should_scrub_child_env_key("PATH"));
    }
}
