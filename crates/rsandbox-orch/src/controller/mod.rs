mod local_backend;
mod mcp_exec;
mod reconcile;
pub(crate) mod redactor;
mod singleflight;

use crate::error::{OrchError, OrchErrorCode, Result};
use crate::kms::{KeyProvider, load_or_init_keychain_kek_b64};
use crate::mcp_schema;
use crate::model::{
    ActiveExecInfo, AuditListQuery, AuditListResponse, CreateSandboxRequest, CreateSessionRequest,
    DbExecRequest, DbQueryRequest, DbSchemaRequest, ExecRequest, ExecResponse, ExecStreamEvent,
    ForkSandboxRequest, FsGlobRequest, FsGrepRequest, FsMkdirRequest, FsPatchRequest,
    FsPathRequest, FsReadRequest, FsWriteRequest, ImagePullStreamEvent, KeychainSetRequest,
    LeaseTicketRequest, LeaseTicketResponse, MetricsSnapshot, NetEventsQuery, NodeRecord, NodeState, PtyTicketRequest, PtyTicketResponse, PullImageRequest,
    ReadinessResponse, SandboxInstance, SandboxProfile, SandboxState, SandboxType, ServiceInfo,
    ServiceLogsQuery, ServiceLogsResponse, SessionExecRequest, SessionExecResponse, SessionInfo,
    SessionStreamEvent, ShutdownMode, ShutdownSandboxRequest, SnapshotCreateRequest,
    StartSandboxRequest, StartServiceRequest, UpdateSandboxRequest, VolumeKind, VolumeMountRequest,
    WorkerCheckpointRpcRequest, WorkerDbRpcRequest, WorkerExecRpcRequest, WorkerForkRpcRequest,
    WorkerFsRpcRequest, WorkerHeartbeatRequest, WorkerHeartbeatResponse, WorkerKeychainRpcRequest,
    WorkerKillExecRpcRequest, WorkerNetEventsRpcRequest, WorkerRegisterRequest,
    WorkerServiceListRpcRequest, WorkerServiceLogsRpcRequest, WorkerServiceStartRpcRequest,
    WorkerServiceStopRpcRequest, WorkerSessionControlRpcRequest, WorkerSessionCreateRpcRequest,
    WorkerSessionExecRpcRequest, WorkerSessionListRpcRequest, WorkerSnapshotRpcRequest,
};
use crate::pg_store::{
    MAX_IDLE_TTL_SECS, PgCreateOutcome, PgMetricsCounts, PgStore, PgWakeDecision,
};
use crate::state::{AuditEvent, ClusterState, StateStore};
use crate::ticket::TicketSigner;
use crate::volume::is_nested_mount_target;
use crate::worker::WorkerEngine;
use crate::worker_client::WorkerTransport;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::stream::{self, StreamExt};
use rsandbox::config::MountAccessMode;
use rsandbox::storage::object_store::{ObjectStore, build_object_store, parse_object_store_config};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{
    Mutex as AsyncMutex, OwnedSemaphorePermit, RwLock, Semaphore, broadcast, mpsc, watch,
};
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct ControllerConfig {
    pub state_dir: PathBuf,
    pub store_url: Option<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: String,
    pub s3_access_key: Option<String>,
    pub s3_secret_key: Option<String>,
    pub s3_path_style: bool,
    pub api_token: Option<String>,
    pub mcp_token: Option<String>,
    pub cluster_token: String,
    pub node_timeout_secs: u64,
    pub standalone_direct_url: Option<String>,
    /// Optional global Controller cap on concurrently running sandboxes (`Running` / `Provisioning` /
    /// `Migrating`, excluding `Hibernated` / `Stopped` / `Created` / `WarmPooled`). Returns HTTP 429 when full.
    pub max_running_sandboxes: Option<usize>,
    /// Optional global default idle auto-hibernation timeout (seconds) applied to profiles that
    /// omit `idle_ttl_secs` (`0` disables auto-hibernation).
    pub default_idle_ttl_secs: Option<u64>,
    /// Optional PostgreSQL connection URL enabling Active-Active HA multi-replica mode.
    pub database_url: Option<String>,
    pub db_max_connections: usize,
    pub controller_id: Option<String>,
    pub controller_lease_ttl_secs: u64,
}

pub(super) type WakeOutcome = std::result::Result<Option<NodeRecord>, (OrchErrorCode, String)>;
pub(super) type PreloadedTarget = (SandboxInstance, Option<NodeRecord>, Option<SandboxProfile>);

#[derive(Debug, Clone)]
pub struct McpProgressEvent {
    pub session_id: Option<String>,
    pub sandbox_id: Option<String>,
    pub progress_token: Value,
    pub progress: u64,
    pub total: Option<u64>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) enum McpCancelTarget {
    Exec { sandbox_id: String, exec_id: String },
    Session { sandbox_id: String, session_id: String },
}

#[derive(Clone)]
pub(crate) struct McpCallContext {
    pub session_id: Option<String>,
    pub progress_token: Option<Value>,
    pub cancel_rx: watch::Receiver<bool>,
    pub active_target: Arc<std::sync::Mutex<Option<McpCancelTarget>>>,
    pub kill_dispatched: Arc<AtomicBool>,
}

impl McpCallContext {
    pub(crate) fn set_target(&self, target: McpCancelTarget) {
        let mut guard = self
            .active_target
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(target);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    /// Atomically claims responsibility for dispatching `kill_exec` / `session_interrupt`
    /// so `cancel_mcp_in_flight` and the in-flight streaming loop never double-interrupt.
    pub(crate) fn try_claim_kill_dispatch(&self) -> bool {
        !self.kill_dispatched.swap(true, Ordering::AcqRel)
    }
}

struct InFlightMcpEntry {
    seq: u64,
    cancel_tx: watch::Sender<bool>,
    active_target: Arc<std::sync::Mutex<Option<McpCancelTarget>>>,
    kill_dispatched: Arc<AtomicBool>,
}

pub(crate) struct McpInFlightGuard {
    ctrl: Arc<ControllerEngine>,
    key: String,
    seq: u64,
}

impl Drop for McpInFlightGuard {
    fn drop(&mut self) {
        let mut map = self
            .ctrl
            .mcp_in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entries) = map.get_mut(&self.key) {
            entries.retain(|e| e.seq != self.seq);
            if entries.is_empty() {
                map.remove(&self.key);
            }
        }
    }
}

const MAX_PENDING_MCP_CANCELS: usize = 4096;
const PENDING_MCP_CANCEL_TTL: Duration = Duration::from_secs(30);

fn mcp_in_flight_key(
    session_id: Option<&str>,
    pinned_sandbox_id: Option<&str>,
    request_id: &Value,
) -> String {
    let sess = session_id.unwrap_or("-");
    let scope = pinned_sandbox_id.unwrap_or("*");
    let id_part = match request_id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        _ => "other".to_string(),
    };
    format!("{sess}::{scope}::{id_part}")
}

/// Central Control Plane orchestrating single-node (`standalone`) and multi-node clusters:
/// - Unified state backend over local JSON (`StateStore`) or Active-Active HA PostgreSQL (`PgStore`)
/// - Profile governance + Warm Pool replenishment & claim
/// - Singleflight concurrent wake coalescing
/// - Storage-backed lease epoch fencing (`_meta/fence.json`)
/// - Idle TTL auto-hibernation, node drain, failover & migration
pub struct ControllerEngine {
    pub cfg: ControllerConfig,
    pub controller_id: String,
    pub(super) pg: Option<Arc<PgStore>>,
    pub(super) store_backend: Option<Arc<dyn ObjectStore>>,
    pub(super) state_store: StateStore,
    pub(super) state: RwLock<ClusterState>,
    /// Serializes group-committed non-blocking `spawn_blocking` local `state.json` writes.
    pub(super) persist_lock: AsyncMutex<()>,
    pub(super) persist_epoch: AtomicU64,
    pub(super) persisted_epoch: AtomicU64,
    /// Bounded async audit queue for local mode (never blocks Tokio workers with file I/O).
    local_audit_tx: std::sync::Mutex<Option<mpsc::Sender<AuditEvent>>>,
    local_audit_task: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
    kms: Arc<dyn KeyProvider>,
    /// Cluster-wide persistent fallback KEK used to wrap/unwrap per-sandbox `keychain_encryption`
    /// keys on non-`--encrypted` sandboxes when no explicit master KEK is configured in KMS.
    default_keychain_kek_b64: Zeroizing<String>,
    pub ticket_signer: TicketSigner,
    pub(super) local_worker: Option<Arc<WorkerEngine>>,
    /// Singleflight map: sandbox_id -> watch receiver awaiting active Provisioning/Wake completion.
    pub(super) in_flight_wakes:
        std::sync::Mutex<HashMap<String, watch::Receiver<Option<WakeOutcome>>>>,
    /// Short-TTL cache for published object-store image digests (prevents redundant S3 GETs).
    pub(super) image_digest_cache: std::sync::Mutex<HashMap<String, (Option<String>, Instant)>>,
    /// Debounces duplicate PG HA heartbeat ticks when background loops align.
    pub(super) last_ha_tick: AsyncMutex<Option<Instant>>,
    /// Debounces duplicate embedded `local_worker` heartbeats when background loops align.
    pub(super) last_local_hb: AsyncMutex<Option<Instant>>,
    /// Broadcast channel notifying connected MCP SSE clients with the changed `SandboxType` name.
    mcp_notify_tx: broadcast::Sender<String>,
    /// Broadcast channel streaming `notifications/progress` frames to connected MCP SSE clients.
    mcp_progress_tx: broadcast::Sender<McpProgressEvent>,
    /// Active in-flight MCP `tools/call` entries keyed by `(session_id, pinned_scope, request_id)`
    /// (stored as a Vec so duplicate request IDs never overwrite/drop another call's `cancel_tx`).
    mcp_in_flight: std::sync::Mutex<HashMap<String, Vec<InFlightMcpEntry>>>,
    /// Short-TTL cache for early `notifications/cancelled` arriving milliseconds before registration.
    pending_mcp_cancels: std::sync::Mutex<HashMap<String, Instant>>,
    /// Bounded concurrency permit pool for open MCP SSE streams (prevents FD/task exhaustion).
    mcp_sse_semaphore: Arc<Semaphore>,
    /// Bounded concurrency permit pool for remote OCI image pulls on the Controller.
    image_pull_semaphore: Arc<Semaphore>,
    /// Per-image-name locks serializing concurrent pulls of the same image name.
    image_pull_locks: AsyncMutex<HashMap<String, std::sync::Weak<AsyncMutex<()>>>>,
    /// Short-TTL cache for `list_images()` results (invalidated immediately by `pull_image`).
    image_list_cache: AsyncMutex<Option<(Vec<rsandbox::image::ImageManifest>, Instant)>>,
    /// Graceful daemon shutdown channel notifying open SSE/NDJSON streams to terminate cleanly.
    shutdown_tx: watch::Sender<bool>,
    pub(super) state_dirty: AtomicBool,
    id_seq: AtomicU64,
    pub(super) metric_singleflight_coalesced: AtomicU64,
    pub(super) metric_warm_pool_claims: AtomicU64,
    pub(super) metric_auto_hibernations: AtomicU64,
    pub(super) metric_mcp_tool_calls: AtomicU64,
    pub(super) metric_mcp_tool_errors: AtomicU64,
    pub(super) metric_rate_limited: AtomicU64,
    metrics_enabled: AtomicBool,
}

impl ControllerEngine {
    pub fn new(
        cfg: ControllerConfig,
        kms: Arc<dyn KeyProvider>,
        local_worker: Option<Arc<WorkerEngine>>,
    ) -> Result<Arc<Self>> {
        if cfg.database_url.is_some() {
            return Err(OrchError::bad_request(
                "PostgreSQL HA mode requires ControllerEngine::new_async",
            ));
        }
        let store_backend = Self::build_store_backend(&cfg)?;
        let controller_id = Self::resolve_controller_id(&cfg);

        let state_store = StateStore::new(&cfg.state_dir)?;
        let mut loaded = state_store.load()?;

        // In standalone mode, automatically register the embedded local worker into the node table
        if let Some(ref lw) = local_worker {
            let now = Utc::now();
            let (images, image_digests) = lw.scan_local_images_sync();
            loaded.nodes.insert(
                lw.cfg.node_id.clone(),
                NodeRecord {
                    image_digests,
                    node_id: lw.cfg.node_id.clone(),
                    rpc_url: "inprocess://local".to_string(),
                    direct_url: cfg.standalone_direct_url.clone(),
                    state: NodeState::Ready,
                    capabilities: lw.capabilities.clone(),
                    max_sandboxes: lw.cfg.max_sandboxes,
                    active_sandboxes: 0,
                    cache_used_bytes: 0,
                    cache_budget_bytes: lw.cfg.cache_budget_bytes,
                    labels: lw.cfg.labels.clone(),
                    images,
                    cached_sandboxes: Vec::new(),
                    cached_datasets: Vec::new(),
                    registered_at: now,
                    last_heartbeat_at: now,
                },
            );
            state_store.save(&loaded)?;
        }

        let default_keychain_kek_b64 =
            load_or_init_keychain_kek_b64(&cfg.state_dir.join(".keychain_master.key"))?;
        let ticket_signer = TicketSigner::new(&cfg.cluster_token);
        let (mcp_notify_tx, _) = broadcast::channel(64);
        let (mcp_progress_tx, _) = broadcast::channel(256);
        let (shutdown_tx, _) = watch::channel(false);
        let (audit_tx_opt, audit_task_opt) = Self::maybe_spawn_local_audit(&state_store);

        Ok(Arc::new(Self {
            cfg,
            controller_id,
            pg: None,
            store_backend,
            state_store,
            state: RwLock::new(loaded),
            persist_lock: AsyncMutex::new(()),
            persist_epoch: AtomicU64::new(0),
            persisted_epoch: AtomicU64::new(0),
            local_audit_tx: std::sync::Mutex::new(audit_tx_opt),
            local_audit_task: AsyncMutex::new(audit_task_opt),
            kms,
            default_keychain_kek_b64,
            ticket_signer,
            local_worker,
            in_flight_wakes: std::sync::Mutex::new(HashMap::new()),
            image_digest_cache: std::sync::Mutex::new(HashMap::new()),
            last_ha_tick: AsyncMutex::new(None),
            last_local_hb: AsyncMutex::new(None),
            mcp_notify_tx,
            mcp_progress_tx,
            mcp_in_flight: std::sync::Mutex::new(HashMap::new()),
            pending_mcp_cancels: std::sync::Mutex::new(HashMap::new()),
            mcp_sse_semaphore: Arc::new(Semaphore::new(1024)),
            image_pull_semaphore: Arc::new(Semaphore::new(2)),
            image_pull_locks: AsyncMutex::new(HashMap::new()),
            image_list_cache: AsyncMutex::new(None),
            shutdown_tx,
            state_dirty: AtomicBool::new(false),
            id_seq: AtomicU64::new(1),
            metric_singleflight_coalesced: AtomicU64::new(0),
            metric_warm_pool_claims: AtomicU64::new(0),
            metric_auto_hibernations: AtomicU64::new(0),
            metric_mcp_tool_calls: AtomicU64::new(0),
            metric_mcp_tool_errors: AtomicU64::new(0),
            metric_rate_limited: AtomicU64::new(0),
            metrics_enabled: AtomicBool::new(crate::telemetry::is_metrics_enabled()),
        }))
    }

    pub async fn new_async(
        cfg: ControllerConfig,
        kms: Arc<dyn KeyProvider>,
        local_worker: Option<Arc<WorkerEngine>>,
    ) -> Result<Arc<Self>> {
        let Some(ref db_url) = cfg.database_url else {
            return Self::new(cfg, kms, local_worker);
        };

        let store_backend = Self::build_store_backend(&cfg)?;
        let controller_id = Self::resolve_controller_id(&cfg);
        let state_store = StateStore::new(&cfg.state_dir)?;
        let explicit_kek = kms.resolve_key_b64(None)?;
        let (mcp_notify_tx, _) = broadcast::channel(64);
        let (mcp_progress_tx, _) = broadcast::channel(256);

        let (pg_store, shared_default_kek_b64) = PgStore::connect_and_init(
            db_url,
            cfg.db_max_connections.max(2),
            controller_id.clone(),
            cfg.standalone_direct_url.clone(),
            cfg.controller_lease_ttl_secs.max(2),
            &cfg.cluster_token,
            explicit_kek.as_deref().map(String::as_str),
            mcp_notify_tx.clone(),
        )
        .await?;

        if let Some(ref lw) = local_worker {
            let (images, image_digests) = lw.scan_local_images_async().await;
            pg_store
                .register_node(WorkerRegisterRequest {
                    node_id: lw.cfg.node_id.clone(),
                    rpc_url: "inprocess://local".to_string(),
                    direct_url: cfg.standalone_direct_url.clone(),
                    capabilities: lw.capabilities.clone(),
                    max_sandboxes: lw.cfg.max_sandboxes,
                    cache_budget_bytes: lw.cfg.cache_budget_bytes,
                    labels: lw.cfg.labels.clone(),
                    images,
                    image_digests,
                })
                .await?;
            let hb = lw.snapshot_heartbeat_request().await;
            let _ = pg_store
                .heartbeat_node(hb, store_backend.is_some())
                .await;
        }

        let ticket_signer = TicketSigner::new(&cfg.cluster_token);
        let (shutdown_tx, _) = watch::channel(false);
        Ok(Arc::new(Self {
            cfg,
            controller_id,
            pg: Some(pg_store),
            store_backend,
            state_store,
            state: RwLock::new(ClusterState::default()),
            persist_lock: AsyncMutex::new(()),
            persist_epoch: AtomicU64::new(0),
            persisted_epoch: AtomicU64::new(0),
            local_audit_tx: std::sync::Mutex::new(None),
            local_audit_task: AsyncMutex::new(None),
            kms,
            default_keychain_kek_b64: Zeroizing::new(shared_default_kek_b64),
            ticket_signer,
            local_worker,
            in_flight_wakes: std::sync::Mutex::new(HashMap::new()),
            image_digest_cache: std::sync::Mutex::new(HashMap::new()),
            last_ha_tick: AsyncMutex::new(None),
            last_local_hb: AsyncMutex::new(None),
            mcp_notify_tx,
            mcp_progress_tx,
            mcp_in_flight: std::sync::Mutex::new(HashMap::new()),
            pending_mcp_cancels: std::sync::Mutex::new(HashMap::new()),
            mcp_sse_semaphore: Arc::new(Semaphore::new(1024)),
            image_pull_semaphore: Arc::new(Semaphore::new(2)),
            image_pull_locks: AsyncMutex::new(HashMap::new()),
            image_list_cache: AsyncMutex::new(None),
            shutdown_tx,
            state_dirty: AtomicBool::new(false),
            id_seq: AtomicU64::new(1),
            metric_singleflight_coalesced: AtomicU64::new(0),
            metric_warm_pool_claims: AtomicU64::new(0),
            metric_auto_hibernations: AtomicU64::new(0),
            metric_mcp_tool_calls: AtomicU64::new(0),
            metric_mcp_tool_errors: AtomicU64::new(0),
            metric_rate_limited: AtomicU64::new(0),
            metrics_enabled: AtomicBool::new(crate::telemetry::is_metrics_enabled()),
        }))
    }

    fn maybe_spawn_local_audit(
        state_store: &StateStore,
    ) -> (
        Option<mpsc::Sender<AuditEvent>>,
        Option<tokio::task::JoinHandle<()>>,
    ) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return (None, None);
        };
        let (tx, mut rx) = mpsc::channel::<AuditEvent>(1024);
        let store = state_store.clone();
        let task = handle.spawn(async move {
            let mut lines: Vec<String> = Vec::with_capacity(64);
            // Channel closure (dropping `local_audit_tx` in `flush_state`) wakes `rx.recv()`
            // deterministically after draining all buffered audit events — zero lost-wakeup hangs.
            while let Some(first) = rx.recv().await {
                lines.clear();
                if let Ok(line) = serde_json::to_string(&first) {
                    lines.push(line);
                }
                while lines.len() < 64 {
                    match rx.try_recv() {
                        Ok(ev) => {
                            if let Ok(line) = serde_json::to_string(&ev) {
                                lines.push(line);
                            }
                        }
                        Err(_) => break,
                    }
                }
                if !lines.is_empty() {
                    let batch = std::mem::take(&mut lines);
                    let st = store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        st.append_events_lines(&batch);
                    })
                    .await;
                }
            }
        });
        (Some(tx), Some(task))
    }

    fn build_store_backend(cfg: &ControllerConfig) -> Result<Option<Arc<dyn ObjectStore>>> {
        if let Some(ref url) = cfg.store_url {
            let parsed = parse_object_store_config(
                url,
                cfg.s3_endpoint.clone(),
                cfg.s3_region.clone(),
                cfg.s3_access_key.clone(),
                cfg.s3_secret_key.clone(),
                cfg.s3_path_style,
            )?;
            Ok(Some(Arc::from(build_object_store(&parsed)?)))
        } else {
            Ok(None)
        }
    }

    fn resolve_controller_id(cfg: &ControllerConfig) -> String {
        if let Some(ref cid) = cfg.controller_id
            && !cid.trim().is_empty()
        {
            return cid.trim().to_string();
        }
        let rnd = rsandbox::crypto::random_token_hex(4).unwrap_or_else(|_| "0000".to_string());
        format!("ctrl-{}-{rnd}", std::process::id())
    }

    pub async fn readiness(&self) -> Result<ReadinessResponse> {
        if let Some(ref pg) = self.pg {
            let (is_leader, active_controllers) = pg.check_ready().await?;
            return Ok(ReadinessResponse {
                ok: true,
                ha_mode: "postgres_active_active".to_string(),
                controller_id: self.controller_id.clone(),
                is_reconcile_leader: is_leader,
                active_controllers,
            });
        }
        Ok(ReadinessResponse {
            ok: true,
            ha_mode: "local".to_string(),
            controller_id: self.controller_id.clone(),
            is_reconcile_leader: true,
            active_controllers: 1,
        })
    }

    pub fn local_worker(&self) -> Option<&Arc<WorkerEngine>> {
        self.local_worker.as_ref()
    }

    pub fn set_metrics_enabled(&self, enabled: bool) {
        self.metrics_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn metrics_enabled(&self) -> bool {
        self.metrics_enabled.load(Ordering::Relaxed)
    }

    pub fn store_configured(&self) -> bool {
        self.store_backend.is_some()
    }

    pub fn ha_mode_str(&self) -> &'static str {
        if self.pg.is_some() {
            "postgres_active_active"
        } else {
            "local"
        }
    }

    pub async fn list_audit_events(&self, query: AuditListQuery) -> Result<AuditListResponse> {
        if let Some(ref pg) = self.pg {
            return pg.list_audit_events(&query).await;
        }
        let store = self.state_store.clone();
        let ctrl_id = self.controller_id.clone();
        tokio::task::spawn_blocking(move || store.list_audit_events(&query, &ctrl_id))
            .await
            .map_err(|e| OrchError::internal(format!("audit log task panicked: {e}")))?
    }

    pub fn pg_pool_stats(&self) -> Option<(usize, usize, usize)> {
        self.pg.as_ref().map(|pg| pg.pool_stats())
    }

    pub fn subscribe_mcp_changes(&self) -> broadcast::Receiver<String> {
        self.mcp_notify_tx.subscribe()
    }

    pub fn subscribe_mcp_progress(&self) -> broadcast::Receiver<McpProgressEvent> {
        self.mcp_progress_tx.subscribe()
    }

    pub(crate) fn emit_mcp_progress(&self, ev: McpProgressEvent) {
        let _ = self.mcp_progress_tx.send(ev);
    }

    pub(crate) fn register_mcp_in_flight(
        self: &Arc<Self>,
        session_id: Option<&str>,
        pinned_sandbox_id: Option<&str>,
        request_id: &Value,
        progress_token: Option<Value>,
    ) -> (McpCallContext, McpInFlightGuard) {
        let key = mcp_in_flight_key(session_id, pinned_sandbox_id, request_id);
        let seq = self.id_seq.fetch_add(1, Ordering::Relaxed);
        let pre_cancelled = {
            let mut pending = self
                .pending_mcp_cancels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending
                .remove(&key)
                .is_some_and(|ts| ts.elapsed() <= PENDING_MCP_CANCEL_TTL)
        };
        let (cancel_tx, cancel_rx) = watch::channel(pre_cancelled);
        let active_target = Arc::new(std::sync::Mutex::new(None));
        let kill_dispatched = Arc::new(AtomicBool::new(false));
        {
            let mut map = self
                .mcp_in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.entry(key.clone()).or_default().push(InFlightMcpEntry {
                seq,
                cancel_tx,
                active_target: Arc::clone(&active_target),
                kill_dispatched: Arc::clone(&kill_dispatched),
            });
        }
        (
            McpCallContext {
                session_id: session_id.map(str::to_string),
                progress_token,
                cancel_rx,
                active_target,
                kill_dispatched,
            },
            McpInFlightGuard {
                ctrl: Arc::clone(self),
                key,
                seq,
            },
        )
    }

    pub(crate) fn cancel_mcp_in_flight(
        self: &Arc<Self>,
        session_id: Option<&str>,
        pinned_sandbox_id: Option<&str>,
        request_id: &Value,
    ) -> bool {
        let key = mcp_in_flight_key(session_id, pinned_sandbox_id, request_id);
        let targets: Vec<McpCancelTarget> = {
            let map = self
                .mcp_in_flight
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let Some(entries) = map.get(&key) else {
                drop(map);
                let mut pending = self
                    .pending_mcp_cancels
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                if pending.len() >= MAX_PENDING_MCP_CANCELS {
                    pending.retain(|_, ts| now.duration_since(*ts) <= PENDING_MCP_CANCEL_TTL);
                }
                if pending.len() < MAX_PENDING_MCP_CANCELS {
                    pending.insert(key, now);
                }
                return false;
            };
            let mut to_kill = Vec::new();
            for entry in entries {
                let _ = entry.cancel_tx.send(true);
                if let Some(t) = entry
                    .active_target
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone()
                    && !entry.kill_dispatched.swap(true, Ordering::AcqRel)
                {
                    to_kill.push(t);
                }
            }
            to_kill
        };
        for target in targets {
            let ctrl = Arc::clone(self);
            crate::telemetry::spawn_traced(async move {
                match target {
                    McpCancelTarget::Exec {
                        sandbox_id,
                        exec_id,
                    } => {
                        let _ = ctrl.kill_exec(&sandbox_id, &exec_id).await;
                    }
                    McpCancelTarget::Session {
                        sandbox_id,
                        session_id,
                    } => {
                        let _ = ctrl.session_interrupt(&sandbox_id, &session_id).await;
                    }
                }
            });
        }
        true
    }

    pub(crate) fn try_acquire_sse_permit(&self) -> Result<OwnedSemaphorePermit> {
        Arc::clone(&self.mcp_sse_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                OrchError::too_many_requests(
                    "maximum concurrent MCP SSE stream limit reached; retry later",
                )
            })
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    pub fn notify_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let map = self
            .mcp_in_flight
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for entries in map.values() {
            for entry in entries {
                let _ = entry.cancel_tx.send(true);
            }
        }
    }

    /// Lightweight lookup of a sandbox's canonical ID and bound `SandboxType` name.
    pub async fn get_sandbox_type_binding(
        &self,
        id_or_name: &str,
    ) -> Result<(String, Option<String>)> {
        let sbx = self.get_sandbox(id_or_name).await?;
        Ok((sbx.id, sbx.sandbox_type))
    }

    // ---------------- Profile Management ----------------

    /// Lists published images available from Object Storage (and local standalone worker if any).
    /// Uses a short 5s cache (invalidated on `pull_image`) and bounded 4-thread parallel S3 GETs.
    pub async fn list_images(&self) -> Result<Vec<rsandbox::image::ImageManifest>> {
        const IMAGE_LIST_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
        const MAX_LISTED_IMAGES: usize = 1024;
        {
            let guard = self.image_list_cache.lock().await;
            if let Some((ref cached, fetched_at)) = *guard
                && fetched_at.elapsed() < IMAGE_LIST_CACHE_TTL
            {
                return Ok(cached.clone());
            }
        }
        let store = self.store_backend.clone();
        let local_home = self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone());
        let manifests = tokio::task::spawn_blocking(
            move || -> Result<Vec<rsandbox::image::ImageManifest>> {
                let mut by_name: BTreeMap<String, rsandbox::image::ImageManifest> = BTreeMap::new();
                if let Some(ref st) = store {
                    let names: Vec<String> = st
                        .list_prefixes("images/", "/")?
                        .into_iter()
                        .filter_map(|prefix| {
                            let name = prefix.strip_prefix("images/")?.trim_end_matches('/');
                            if rsandbox::image::validate_identifier(name, "image").is_err() {
                                None
                            } else {
                                Some(name.to_string())
                            }
                        })
                        .take(MAX_LISTED_IMAGES)
                        .collect();
                    let fetched = std::sync::Mutex::new(Vec::with_capacity(names.len()));
                    rsandbox::storage::object_store::sync::run_parallel_items_bounded(
                        &names,
                        4,
                        |name| -> Result<()> {
                            if let Some(raw) = st.get(&format!("images/{name}/manifest.json"))?
                                && let Ok(m) =
                                    serde_json::from_slice::<rsandbox::image::ImageManifest>(&raw)
                                && m.name == *name
                            {
                                fetched
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .push((name.clone(), m));
                            }
                            Ok(())
                        },
                    )?;
                    for (name, m) in fetched.into_inner().unwrap_or_else(|e| e.into_inner()) {
                        by_name.insert(name, m);
                    }
                }
                if let Some(home_dir) = local_home {
                    let ctx = rsandbox::config::AppContext {
                        home_dir,
                        sync_mode: rsandbox::config::SyncMode::Off,
                        object_store_cfg: None,
                        master_kek: None,
                    };
                    for m in rsandbox::image::ImageManager::list(&ctx)? {
                        if by_name.len() >= MAX_LISTED_IMAGES && !by_name.contains_key(&m.name) {
                            break;
                        }
                        by_name.entry(m.name.clone()).or_insert(m);
                    }
                }
                Ok(by_name.into_values().collect())
            },
        )
        .await
        .map_err(|e| OrchError::internal(format!("image list task failed: {e}")))??;

        *self.image_list_cache.lock().await = Some((manifests.clone(), Instant::now()));
        Ok(manifests)
    }

    async fn image_pull_lock_for(&self, image_name: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.image_pull_locks.lock().await;
        locks.retain(|_, w| w.strong_count() > 0);
        if let Some(existing) = locks.get(image_name).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        let fresh = Arc::new(AsyncMutex::new(()));
        locks.insert(image_name.to_string(), Arc::downgrade(&fresh));
        fresh
    }

    /// Pulls an OCI / Docker image directly from a registry without Docker daemon and publishes it
    /// to the local standalone worker and/or shared cluster Object Storage so workers can hydrate it.
    pub async fn pull_image(&self, req: PullImageRequest) -> Result<rsandbox::image::ImageManifest> {
        // 1) Validate ALL arguments BEFORE acquiring per-image lock or concurrency semaphore.
        let local_worker_home = self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone());
        if local_worker_home.is_none() && self.store_backend.is_none() {
            return Err(OrchError::bad_request(
                "multi-node controller image pull requires --store-url so workers can hydrate the published image",
            ));
        }
        let max_unpacked_bytes = match req.max_unpacked_mb {
            Some(0) => {
                return Err(OrchError::bad_request(
                    "max_unpacked_mb must be greater than 0",
                ));
            }
            Some(mb) => mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| OrchError::bad_request("max_unpacked_mb overflow"))?,
            None => rsandbox::image::import::DEFAULT_OCI_MAX_UNPACKED_BYTES,
        };
        let parsed_ref = rsandbox::image::oci::OciReference::parse(&req.reference)?;
        let target_name = match req.name.as_deref() {
            Some(n) => {
                rsandbox::image::validate_identifier(n, "image name")?;
                n.to_string()
            }
            None => {
                let derived = rsandbox::image::oci::derive_local_image_name(&parsed_ref);
                rsandbox::image::validate_identifier(&derived, "image name")?;
                derived
            }
        };
        if let Some(ref plat) = req.platform {
            let _ = rsandbox::image::oci::OciPlatform::parse(plat)?;
        }

        // 2) Serialize concurrent pulls of the same image name BEFORE taking a global concurrency slot.
        let per_image_lock = self.image_pull_lock_for(&target_name).await;
        let per_image_guard = per_image_lock.lock_owned().await;
        let permit = self
            .image_pull_semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| OrchError::internal("image pull semaphore closed"))?;

        let PullImageRequest {
            reference,
            name,
            platform,
            username,
            password,
            registry_token,
            insecure_http,
            max_unpacked_mb: _,
            use_blob_cache,
            force,
        } = req;

        let shared_blob_cache_dir = if local_worker_home.is_none() {
            Some(self.cfg.state_dir.join("oci-blobs").join("sha256"))
        } else {
            None
        };
        let staging_parent = self.cfg.state_dir.join("oci-staging");
        let opts = rsandbox::image::oci::OciPullOptions {
            reference,
            name,
            platform,
            username,
            password: password.map(Zeroizing::new),
            registry_token: registry_token.map(Zeroizing::new),
            auth_file: None,
            use_docker_config: false,
            insecure_http,
            max_unpacked_bytes,
            use_blob_cache,
            force,
            shared_blob_cache_dir,
            pull_timeout: None,
        };
        let store = self.store_backend.clone();
        // Move `per_image_guard` and `permit` INTO `spawn_blocking` so client disconnect never
        // bypasses the concurrency cap or allows overlapping pulls of the same image name.
        let manifest = tokio::task::spawn_blocking(move || -> Result<rsandbox::image::ImageManifest> {
            let _hold_image_lock = per_image_guard;
            let _hold_permit = permit;
            // In multi-node Controller mode (no embedded worker), stage the unpacked rootfs in a
            // per-pull TempDir so multi-GB unpacked layers are purged immediately after S3 publish
            // while the bounded LRU compressed blob cache persists in `state_dir/oci-blobs`.
            let _ephemeral_stage;
            let home_dir = match local_worker_home {
                Some(h) => {
                    _ephemeral_stage = None;
                    h
                }
                None => {
                    std::fs::create_dir_all(&staging_parent)?;
                    let tmp = tempfile::Builder::new()
                        .prefix(".pull_")
                        .tempdir_in(&staging_parent)?;
                    let p = tmp.path().to_path_buf();
                    _ephemeral_stage = Some(tmp);
                    p
                }
            };
            let ctx = rsandbox::config::AppContext {
                home_dir,
                sync_mode: rsandbox::config::SyncMode::Off,
                object_store_cfg: None,
                master_kek: None,
            };
            rsandbox::image::oci::pull_oci_image(&ctx, &opts, store.as_deref())
                .map_err(OrchError::from)
        })
        .await
        .map_err(|e| OrchError::internal(format!("image pull task failed: {e}")))??;

        self.invalidate_image_digest_cache(&manifest.name);
        *self.image_list_cache.lock().await = None;
        if let Some(ref lw) = self.local_worker {
            let hb = lw.snapshot_heartbeat_request().await;
            let _ = self.heartbeat_node(hb).await;
        }
        self.audit(
            "image.pull",
            None,
            None,
            format!(
                "image={} source={} digest={}",
                manifest.name,
                manifest.source,
                manifest.digest.as_deref().unwrap_or("none")
            ),
        );
        Ok(manifest)
    }

    /// Streams structured per-layer OCI pull progress (`ImagePullStreamEvent`) over an `mpsc` channel.
    /// Existing `POST /v1/images/pull` remains untouched; this powers live progress UIs.
    pub async fn pull_image_stream(
        self: &Arc<Self>,
        req: PullImageRequest,
    ) -> Result<mpsc::Receiver<ImagePullStreamEvent>> {
        let local_worker_home = self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone());
        if local_worker_home.is_none() && self.store_backend.is_none() {
            return Err(OrchError::bad_request(
                "multi-node controller image pull requires --store-url so workers can hydrate the published image",
            ));
        }
        let max_unpacked_bytes = match req.max_unpacked_mb {
            Some(0) => {
                return Err(OrchError::bad_request(
                    "max_unpacked_mb must be greater than 0",
                ));
            }
            Some(mb) => mb
                .checked_mul(1024 * 1024)
                .ok_or_else(|| OrchError::bad_request("max_unpacked_mb overflow"))?,
            None => rsandbox::image::import::DEFAULT_OCI_MAX_UNPACKED_BYTES,
        };
        let parsed_ref = rsandbox::image::oci::OciReference::parse(&req.reference)?;
        let target_name = match req.name.as_deref() {
            Some(n) => {
                rsandbox::image::validate_identifier(n, "image name")?;
                n.to_string()
            }
            None => {
                let derived = rsandbox::image::oci::derive_local_image_name(&parsed_ref);
                rsandbox::image::validate_identifier(&derived, "image name")?;
                derived
            }
        };
        if let Some(ref plat) = req.platform {
            let _ = rsandbox::image::oci::OciPlatform::parse(plat)?;
        }

        let (tx, rx) = mpsc::channel::<ImagePullStreamEvent>(64);
        let ctrl = Arc::clone(self);
        crate::telemetry::spawn_traced(async move {
            let mut shutdown_rx = ctrl.subscribe_shutdown();
            let per_image_lock = ctrl.image_pull_lock_for(&target_name).await;
            let per_image_guard = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    let _ = tx.send(ImagePullStreamEvent::Error {
                        code: OrchErrorCode::Conflict.as_str().to_string(),
                        message: "daemon is shutting down".to_string(),
                    }).await;
                    return;
                }
                g = per_image_lock.lock_owned() => g,
            };
            let permit = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    let _ = tx.send(ImagePullStreamEvent::Error {
                        code: OrchErrorCode::Conflict.as_str().to_string(),
                        message: "daemon is shutting down".to_string(),
                    }).await;
                    return;
                }
                p = ctrl.image_pull_semaphore.clone().acquire_owned() => match p {
                    Ok(p) => p,
                    Err(_) => {
                        let _ = tx
                            .send(ImagePullStreamEvent::Error {
                                code: OrchErrorCode::Internal.as_str().to_string(),
                                message: "image pull semaphore closed".to_string(),
                            })
                            .await;
                        return;
                    }
                },
            };

            let PullImageRequest {
                reference,
                name,
                platform,
                username,
                password,
                registry_token,
                insecure_http,
                max_unpacked_mb: _,
                use_blob_cache,
                force,
            } = req;

            let shared_blob_cache_dir = if local_worker_home.is_none() {
                Some(ctrl.cfg.state_dir.join("oci-blobs").join("sha256"))
            } else {
                None
            };
            let staging_parent = ctrl.cfg.state_dir.join("oci-staging");
            let opts = rsandbox::image::oci::OciPullOptions {
                reference,
                name,
                platform,
                username,
                password: password.map(Zeroizing::new),
                registry_token: registry_token.map(Zeroizing::new),
                auth_file: None,
                use_docker_config: false,
                insecure_http,
                max_unpacked_bytes,
                use_blob_cache,
                force,
                shared_blob_cache_dir,
                pull_timeout: None,
            };
            let store = ctrl.store_backend.clone();
            let tx_blocking = tx.clone();

            let res = tokio::task::spawn_blocking(
                move || -> Result<rsandbox::image::ImageManifest> {
                    let _hold_image_lock = per_image_guard;
                    let _hold_permit = permit;
                    let _ephemeral_stage;
                    let home_dir = match local_worker_home {
                        Some(h) => {
                            _ephemeral_stage = None;
                            h
                        }
                        None => {
                            std::fs::create_dir_all(&staging_parent)?;
                            let tmp = tempfile::Builder::new()
                                .prefix(".pull_")
                                .tempdir_in(&staging_parent)?;
                            let p = tmp.path().to_path_buf();
                            _ephemeral_stage = Some(tmp);
                            p
                        }
                    };
                    let ctx = rsandbox::config::AppContext {
                        home_dir,
                        sync_mode: rsandbox::config::SyncMode::Off,
                        object_store_cfg: None,
                        master_kek: None,
                    };
                    let cb = |progress: rsandbox::image::oci::OciPullProgress| {
                        let ev = match progress {
                            rsandbox::image::oci::OciPullProgress::Resolving {
                                reference,
                                local_name,
                                platform,
                            } => ImagePullStreamEvent::Resolving {
                                reference,
                                local_name,
                                platform,
                            },
                            rsandbox::image::oci::OciPullProgress::ManifestResolved {
                                digest,
                                layer_count,
                                cached_layers,
                                to_download_layers,
                            } => ImagePullStreamEvent::ManifestResolved {
                                digest,
                                layer_count,
                                cached_layers,
                                to_download_layers,
                            },
                            rsandbox::image::oci::OciPullProgress::Layer {
                                index,
                                total,
                                digest,
                                status,
                            } => ImagePullStreamEvent::Layer {
                                index,
                                total,
                                digest,
                                status,
                            },
                            rsandbox::image::oci::OciPullProgress::Publishing {
                                local_name,
                                file_count,
                                total_bytes,
                            } => ImagePullStreamEvent::Publishing {
                                local_name,
                                file_count,
                                total_bytes,
                            },
                        };
                        let _ = tx_blocking.blocking_send(ev);
                    };
                    rsandbox::image::oci::pull_oci_image_with_progress(
                        &ctx,
                        &opts,
                        store.as_deref(),
                        Some(&cb),
                    )
                    .map_err(OrchError::from)
                },
            )
            .await;

            match res {
                Ok(Ok(manifest)) => {
                    ctrl.invalidate_image_digest_cache(&manifest.name);
                    *ctrl.image_list_cache.lock().await = None;
                    if let Some(ref lw) = ctrl.local_worker {
                        let hb = lw.snapshot_heartbeat_request().await;
                        let _ = ctrl.heartbeat_node(hb).await;
                    }
                    ctrl.audit(
                        "image.pull",
                        None,
                        None,
                        format!(
                            "image={} source={} digest={}",
                            manifest.name,
                            manifest.source,
                            manifest.digest.as_deref().unwrap_or("none")
                        ),
                    );
                    let _ = tx.send(ImagePullStreamEvent::Completed { manifest }).await;
                }
                Ok(Err(err)) => {
                    let _ = tx
                        .send(ImagePullStreamEvent::Error {
                            code: err.code.as_str().to_string(),
                            message: err.message,
                        })
                        .await;
                }
                Err(join_err) => {
                    let _ = tx
                        .send(ImagePullStreamEvent::Error {
                            code: OrchErrorCode::Internal.as_str().to_string(),
                            message: format!("image pull task failed: {join_err}"),
                        })
                        .await;
                }
            }
        });

        Ok(rx)
    }

    /// Deletes an image from local standalone worker storage and/or cluster Object Storage.
    /// Rejects with `409 Conflict` if referenced by any profile unless `force=true`.
    pub async fn delete_image(&self, name: &str, force: bool) -> Result<()> {
        rsandbox::image::validate_identifier(name, "image name")?;

        let per_image_lock = self.image_pull_lock_for(name).await;
        let per_image_guard = per_image_lock.lock_owned().await;

        if !force {
            let referencing_profiles: Vec<String> = self
                .try_list_profiles()
                .await?
                .into_iter()
                .filter(|p| p.image == name)
                .map(|p| p.name)
                .collect();
            if !referencing_profiles.is_empty() {
                return Err(OrchError::conflict(format!(
                    "image '{name}' is referenced by profile(s): {}; pass force=true to delete",
                    referencing_profiles.join(", ")
                )));
            }
        }

        let local_worker_home = self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone());
        let store = self.store_backend.clone();
        let image_name = name.to_string();

        tokio::task::spawn_blocking(move || -> Result<()> {
            let _hold = per_image_guard;
            let mut removed_any = false;
            if let Some(home_dir) = local_worker_home {
                let ctx = rsandbox::config::AppContext {
                    home_dir,
                    sync_mode: rsandbox::config::SyncMode::Off,
                    object_store_cfg: None,
                    master_kek: None,
                };
                match rsandbox::image::ImageManager::remove(&ctx, &image_name) {
                    Ok(()) => removed_any = true,
                    Err(e) if e.code == rsandbox::error::ErrorCode::ImageNotFound => {}
                    Err(e) => return Err(OrchError::from(e)),
                }
            }
            if let Some(st) = store
                && rsandbox::image::ImageManager::remove_from_store(&image_name, st.as_ref())?
            {
                removed_any = true;
            }
            if !removed_any {
                return Err(OrchError::not_found(format!(
                    "image '{image_name}' not found"
                )));
            }
            Ok(())
        })
        .await
        .map_err(|e| OrchError::internal(format!("image delete task failed: {e}")))??;

        self.invalidate_image_digest_cache(name);
        *self.image_list_cache.lock().await = None;
        if let Some(ref lw) = self.local_worker {
            let hb = lw.snapshot_heartbeat_request().await;
            let _ = self.heartbeat_node(hb).await;
        }
        self.audit(
            "image.delete",
            None,
            None,
            format!("image={name}, force={force}"),
        );
        Ok(())
    }

    // ---------------- Profile Management ----------------

    pub async fn upsert_profile(&self, mut profile: SandboxProfile) -> Result<SandboxProfile> {
        const MAX_WARM_POOL_PER_PROFILE: usize = 1024;
        validate_name(&profile.name, "profile name")?;
        validate_idle_ttl_value(profile.idle_ttl_secs)?;
        validate_env_map(&profile.env)?;
        if profile.min_warm_pool > MAX_WARM_POOL_PER_PROFILE {
            return Err(OrchError::bad_request(format!(
                "min_warm_pool ({}) exceeds maximum allowed ({MAX_WARM_POOL_PER_PROFILE})",
                profile.min_warm_pool
            )));
        }
        validate_mount_security(&profile.default_mounts, profile.encrypted)?;
        profile.limits.validate()?;
        if profile.allow_cmds.as_ref().is_some_and(Vec::is_empty) {
            return Err(OrchError::bad_request(
                "allow_cmds must contain at least one command",
            ));
        }
        for spec in &profile.bind_cli_net {
            let _ = rsandbox::config::parse_inline_cli_net_spec(spec)?;
        }
        profile.updated_at = Utc::now();
        if let Some(ref pg) = self.pg {
            pg.upsert_profile(&profile).await?;
        } else {
            {
                let mut st = self.state.write().await;
                st.profiles.insert(profile.name.clone(), profile.clone());
            }
            self.persist_snapshot().await?;
        }
        self.invalidate_image_digest_cache(&profile.image);
        self.audit("profile.upsert", None, None, format!("profile={}", profile.name));
        Ok(profile)
    }

    pub async fn try_list_profiles(&self) -> Result<Vec<SandboxProfile>> {
        if let Some(ref pg) = self.pg {
            return pg.list_profiles().await;
        }
        Ok(self.state.read().await.profiles.values().cloned().collect())
    }

    pub async fn get_profile(&self, name: &str) -> Result<SandboxProfile> {
        if let Some(ref pg) = self.pg {
            return pg.get_profile(name).await;
        }
        self.state
            .read()
            .await
            .profiles
            .get(name)
            .cloned()
            .ok_or_else(|| OrchError::not_found(format!("profile '{name}' not found")))
    }

    pub async fn delete_profile(self: &Arc<Self>, name: &str) -> Result<()> {
        let _ = self.get_profile(name).await?;

        // Fail fast if any SandboxType or user-owned active/hibernated sandbox references this
        // profile BEFORE touching hidden warm-pool slots.
        let types = self.try_list_types().await?;
        let referencing_types: Vec<String> = types
            .into_iter()
            .filter(|t| t.profile == name)
            .map(|t| t.name)
            .collect();
        if !referencing_types.is_empty() {
            return Err(OrchError::conflict(format!(
                "profile '{name}' is referenced by sandbox type(s): {}",
                referencing_types.join(", ")
            )));
        }
        let user_sbxs = self.try_list_sandboxes().await?;
        let active_user_cnt = user_sbxs
            .iter()
            .filter(|s| s.state != SandboxState::Terminated && s.profile == name)
            .count();
        if active_user_cnt > 0 {
            return Err(OrchError::conflict(format!(
                "profile '{name}' is still referenced by {active_user_cnt} active sandbox(es)"
            )));
        }

        // Evict hidden `WarmPooled` slots belonging to this profile so deleting an unused profile
        // with `min_warm_pool > 0` does not fail with a spurious 409 Conflict.
        let warm_ids: Vec<String> = self
            .backend_list_warm_pooled()
            .await?
            .into_iter()
            .filter(|s| s.profile == name)
            .map(|s| s.id)
            .collect();
        if !warm_ids.is_empty() {
            let ctrl_ref = Arc::clone(self);
            stream::iter(warm_ids)
                .for_each_concurrent(4, move |id| {
                    let ctrl = Arc::clone(&ctrl_ref);
                    async move {
                        let _ = ctrl
                            .shutdown_if_state(
                                &id,
                                ShutdownSandboxRequest {
                                    mode: ShutdownMode::Destroy,
                                    grace_ms: 2_000,
                                    keep_remote: false,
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

        if let Some(ref pg) = self.pg {
            pg.delete_profile(name, false).await?;
        } else {
            {
                let mut st = self.state.write().await;
                if !st.profiles.contains_key(name) {
                    return Err(OrchError::not_found(format!("profile '{name}' not found")));
                }
                let referencing_types: Vec<String> = st
                    .types
                    .values()
                    .filter(|t| t.profile == name)
                    .map(|t| t.name.clone())
                    .collect();
                if !referencing_types.is_empty() {
                    return Err(OrchError::conflict(format!(
                        "profile '{name}' is referenced by sandbox type(s): {}",
                        referencing_types.join(", ")
                    )));
                }
                let active_sbx_count = st
                    .sandboxes
                    .values()
                    .filter(|s| s.state != SandboxState::Terminated && s.profile == name)
                    .count();
                if active_sbx_count > 0 {
                    return Err(OrchError::conflict(format!(
                        "profile '{name}' is still referenced by {active_sbx_count} active sandbox(es)"
                    )));
                }
                st.profiles.remove(name);
            }
            self.persist_snapshot().await?;
        }
        self.audit("profile.delete", None, None, format!("profile={name}"));
        Ok(())
    }

    // ---------------- SandboxType & MCP Tool Registry ----------------

    pub async fn upsert_type(&self, mut stype: SandboxType) -> Result<SandboxType> {
        mcp_schema::validate_sandbox_type(&stype)?;
        stype.updated_at = Utc::now();
        if let Some(ref pg) = self.pg {
            // `pg.upsert_type` locks `orch_profiles FOR KEY SHARE` and validates
            // `validate_mount_security(&stype.default_mounts, prof.encrypted)` atomically
            // inside the transaction (preventing concurrent profile update/delete TOCTOU).
            pg.upsert_type(&stype).await?;
        } else {
            // Validate profile existence & mount security atomically under `state.write()`
            // to prevent concurrent `delete_profile` TOCTOU races.
            {
                let mut st = self.state.write().await;
                let prof = st.profiles.get(&stype.profile).ok_or_else(|| {
                    OrchError::not_found(format!("profile '{}' not found", stype.profile))
                })?;
                validate_mount_security(&stype.default_mounts, prof.encrypted)?;
                st.types.insert(stype.name.clone(), stype.clone());
            }
            self.persist_snapshot().await?;
        }
        self.audit(
            "type.upsert",
            None,
            None,
            format!(
                "type={}, profile={}, tools={}",
                stype.name,
                stype.profile,
                stype.tools.len()
            ),
        );
        let _ = self.mcp_notify_tx.send(stype.name.clone());
        Ok(stype)
    }

    pub async fn try_list_types(&self) -> Result<Vec<SandboxType>> {
        if let Some(ref pg) = self.pg {
            return pg.list_types().await;
        }
        Ok(self.state.read().await.types.values().cloned().collect())
    }

    pub async fn get_type(&self, name: &str) -> Result<SandboxType> {
        if let Some(ref pg) = self.pg {
            return pg.get_type(name).await;
        }
        self.state
            .read()
            .await
            .types
            .get(name)
            .cloned()
            .ok_or_else(|| OrchError::not_found(format!("sandbox type '{name}' not found")))
    }

    pub async fn delete_type(&self, name: &str, force: bool) -> Result<()> {
        if let Some(ref pg) = self.pg {
            pg.delete_type(name, force).await?;
        } else {
            {
                let mut st = self.state.write().await;
                if !st.types.contains_key(name) {
                    return Err(OrchError::not_found(format!(
                        "sandbox type '{name}' not found"
                    )));
                }
                if !force {
                    let active_refs = st
                        .sandboxes
                        .values()
                        .filter(|s| {
                            s.state != SandboxState::Terminated
                                && s.sandbox_type.as_deref() == Some(name)
                        })
                        .count();
                    if active_refs > 0 {
                        return Err(OrchError::conflict(format!(
                            "sandbox type '{name}' is still referenced by {active_refs} active sandbox(es); pass force=true to delete"
                        )));
                    }
                }
                st.types.remove(name);
            }
            self.persist_snapshot().await?;
        }
        self.audit(
            "type.delete",
            None,
            None,
            format!("type={name}, force={force}"),
        );
        let _ = self.mcp_notify_tx.send(name.to_string());
        Ok(())
    }

    pub(super) async fn purge_terminated_sandbox(&self, sandbox_id: &str) {
        if let Some(ref pg) = self.pg {
            pg.purge_terminated_sandbox(sandbox_id).await;
            return;
        }
        let mut st = self.state.write().await;
        if let Some(s) = st.sandboxes.get(sandbox_id)
            && s.state == SandboxState::Terminated
        {
            let old_name = s.name.clone();
            st.sandboxes.remove(sandbox_id);
            st.index_sandbox(sandbox_id, old_name.as_deref(), SandboxState::Terminated);
            self.state_dirty.store(true, Ordering::Release);
        }
    }

    // ---------------- Node Registry & Governance ----------------

    pub async fn register_node(&self, req: WorkerRegisterRequest) -> Result<NodeRecord> {
        validate_name(&req.node_id, "node_id")?;
        validate_worker_endpoint_url(&req.rpc_url, "rpc_url", true)?;
        if let Some(ref direct) = req.direct_url {
            validate_worker_endpoint_url(direct, "direct_url", false)?;
        }
        let node_id = req.node_id.clone();
        crate::telemetry::record_span_context(None, Some(&node_id), None);
        let rec = if let Some(ref pg) = self.pg {
            pg.register_node(req).await?
        } else {
            let now = Utc::now();
            let rec = {
                let mut st = self.state.write().await;
                let prev = st.nodes.get(&req.node_id).cloned();
                if prev
                    .as_ref()
                    .is_some_and(|n| n.capabilities.worker_protocol != req.capabilities.worker_protocol)
                    && st.sandboxes.values().any(|s| {
                        s.assigned_node.as_ref() == Some(&req.node_id)
                            && !matches!(s.state, SandboxState::Terminated | SandboxState::Hibernated)
                    })
                {
                    return Err(OrchError::conflict(
                        "drain the existing worker before changing its protocol",
                    ));
                }
                let new_state = if prev.as_ref().map(|n| n.state) == Some(NodeState::Draining) {
                    NodeState::Draining
                } else {
                    NodeState::Ready
                };
                let rec = NodeRecord {
                    image_digests: req.image_digests,
                    node_id: req.node_id.clone(),
                    rpc_url: req.rpc_url,
                    direct_url: req.direct_url,
                    state: new_state,
                    capabilities: req.capabilities,
                    max_sandboxes: req.max_sandboxes.max(1),
                    active_sandboxes: prev.as_ref().map_or(0, |n| n.active_sandboxes),
                    cache_used_bytes: 0,
                    cache_budget_bytes: req.cache_budget_bytes,
                    labels: req.labels,
                    images: req.images,
                    cached_sandboxes: Vec::new(),
                    cached_datasets: Vec::new(),
                    registered_at: prev.as_ref().map_or(now, |n| n.registered_at),
                    last_heartbeat_at: now,
                };
                st.nodes.insert(req.node_id.clone(), rec.clone());
                rec
            };
            self.persist_snapshot().await?;
            rec
        };
        self.audit("node.register", None, Some(&node_id), "registered".to_string());
        Ok(rec)
    }

    pub async fn heartbeat_node(&self, req: WorkerHeartbeatRequest) -> Result<WorkerHeartbeatResponse> {
        crate::telemetry::record_span_context(None, Some(&req.node_id), None);
        if let Some(ref pg) = self.pg {
            return pg.heartbeat_node(req, self.store_backend.is_some()).await;
        }
        let now = Utc::now();
        let mut st = self.state.write().await;
        if !st.nodes.contains_key(&req.node_id) {
            return Err(OrchError::not_found(format!(
                "node '{}' not registered",
                req.node_id
            )));
        }

        // Single pass over `st.sandboxes` computes `in_flight_provisioning` AND reconciles leases/activity.
        let has_store = self.store_backend.is_some();
        let busy_set: HashSet<&str> = req.busy_sandboxes.iter().map(String::as_str).collect();
        let mut in_flight_provisioning = 0usize;
        let mut valid_leases = BTreeMap::new();
        let mut terminated_indices: Vec<(String, Option<String>)> = Vec::new();
        for sbx in st.sandboxes.values_mut() {
            if sbx.assigned_node.as_deref() != Some(req.node_id.as_str()) {
                continue;
            }
            if sbx.state == SandboxState::Provisioning {
                in_flight_provisioning += 1;
            }
            let lease_valid_state = matches!(
                sbx.state,
                SandboxState::Running
                    | SandboxState::WarmPooled
                    | SandboxState::Provisioning
                    | SandboxState::Hibernating
                    | SandboxState::Stopping
                    | SandboxState::Migrating
            ) || (sbx.state == SandboxState::Failed && sbx.pending_shutdown.is_some());

            if lease_valid_state {
                if matches!(sbx.state, SandboxState::Running | SandboxState::WarmPooled)
                    && req.observed_at.is_some_and(|at| {
                        at <= now + ChronoDuration::seconds(2)
                            && at - sbx.updated_at >= ChronoDuration::seconds(2)
                    })
                    && req.held_leases.get(&sbx.id) != Some(&sbx.lease_epoch)
                {
                    if sbx.state == SandboxState::WarmPooled {
                        sbx.state = SandboxState::Terminated;
                        sbx.assigned_node = None;
                        terminated_indices.push((sbx.id.clone(), sbx.name.clone()));
                    } else if has_store && sbx.rsandbox_id.is_some() {
                        sbx.state = SandboxState::Hibernated;
                        sbx.assigned_node = None;
                    } else {
                        sbx.state = SandboxState::Stopped;
                    }
                    sbx.updated_at = now;
                    self.state_dirty.store(true, Ordering::Release);
                    continue;
                }

                valid_leases.insert(sbx.id.clone(), sbx.lease_epoch);
                if let Some(&reported_ts) = req.lease_activity.get(&sbx.id) {
                    let clamped = reported_ts.min(now);
                    if clamped > sbx.last_active_at {
                        sbx.last_active_at = clamped;
                        self.state_dirty.store(true, Ordering::Relaxed);
                    }
                }
                if busy_set.contains(sbx.id.as_str()) && now > sbx.last_active_at {
                    sbx.last_active_at = now;
                }
            }
        }
        for (id, name) in terminated_indices {
            st.index_sandbox(&id, name.as_deref(), SandboxState::Terminated);
        }

        let node = st.nodes.get_mut(&req.node_id).unwrap();
        if node.state == NodeState::Offline {
            node.state = NodeState::Ready;
        }
        node.active_sandboxes = req.active_sandboxes.saturating_add(in_flight_provisioning);
        node.cache_used_bytes = req.cache_used_bytes;
        node.images = req.images;
        node.image_digests = req.image_digests;
        node.cached_sandboxes = req.cached_sandboxes;
        node.cached_datasets = req.cached_datasets;
        node.last_heartbeat_at = now;
        let node_state = node.state;

        Ok(WorkerHeartbeatResponse {
            server_time: now,
            valid_leases,
            node_state,
        })
    }

    pub async fn try_list_nodes(&self) -> Result<Vec<NodeRecord>> {
        if let Some(ref pg) = self.pg {
            return pg.list_nodes().await;
        }
        Ok(self.state.read().await.nodes.values().cloned().collect())
    }

    pub async fn list_nodes(&self) -> Vec<NodeRecord> {
        self.try_list_nodes().await.unwrap_or_default()
    }

    /// Marks node `Draining` and gracefully hibernates all `Running` sandboxes hosted on it.
    pub async fn drain_node(self: &Arc<Self>, node_id: &str) -> Result<NodeRecord> {
        let has_store = self.store_backend.is_some();
        let to_evict = self
            .backend_set_node_draining_and_list_evictable(node_id, has_store)
            .await?;

        self.audit(
            "node.drain",
            None,
            Some(node_id),
            format!("draining {} sandboxes", to_evict.len()),
        );

        let ctrl_ref = Arc::clone(self);
        stream::iter(to_evict)
            .for_each_concurrent(4, move |target| {
                let ctrl = Arc::clone(&ctrl_ref);
                async move {
                    if let Some(pending) = target.pending_shutdown {
                        let _ = ctrl.shutdown_sandbox(&target.sandbox_id, pending).await;
                        return;
                    }
                    let mode = if ctrl.store_backend.is_some() {
                        ShutdownMode::Hibernate
                    } else {
                        ShutdownMode::Stop
                    };
                    if target.is_warm {
                        // Guard Destroy strictly on `WarmPooled`: if a concurrent `create_sandbox`
                        // claimed this warm slot into `Running` before drain acted, gracefully
                        // hibernate/stop it instead of destroying live user state!
                        let res = ctrl
                            .shutdown_if_state(
                                &target.sandbox_id,
                                ShutdownSandboxRequest {
                                    mode: ShutdownMode::Destroy,
                                    grace_ms: 2_000,
                                    keep_remote: false,
                                },
                                Some(SandboxState::WarmPooled),
                                false,
                                false,
                                false,
                            )
                            .await;
                        if res.is_ok() {
                            return;
                        }
                    }
                    let _ = ctrl
                        .shutdown_sandbox(
                            &target.sandbox_id,
                            ShutdownSandboxRequest {
                                mode,
                                grace_ms: 5_000,
                                keep_remote: false,
                            },
                        )
                        .await;
                }
            })
            .await;

        self.backend_verify_drain_complete(node_id, has_store).await
    }

    pub async fn uncordon_node(&self, node_id: &str) -> Result<NodeRecord> {
        let rec = if let Some(ref pg) = self.pg {
            pg.uncordon_node(node_id).await?
        } else {
            let rec = {
                let mut st = self.state.write().await;
                let node = st
                    .nodes
                    .get_mut(node_id)
                    .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
                node.state = NodeState::Ready;
                node.clone()
            };
            self.persist_snapshot().await?;
            rec
        };
        self.audit("node.uncordon", None, Some(node_id), "ready".to_string());
        Ok(rec)
    }

    // ---------------- Sandbox Lifecycle ----------------

    pub async fn create_sandbox(
        self: &Arc<Self>,
        req: CreateSandboxRequest,
        idempotency_key: Option<&str>,
    ) -> Result<SandboxInstance> {
        if let Some(ref name) = req.name {
            validate_name(name, "sandbox name")?;
        }
        validate_env_map(&req.env)?;
        let request_hash = if idempotency_key.is_some() {
            hex::encode(Sha256::digest(serde_json::to_vec(&req)?))
        } else {
            String::new()
        };

        let (profile_name, type_default_mounts) = if let Some(ref tname) = req.sandbox_type {
            let stype = self.get_type(tname).await?;
            let resolved_profile = if req.profile.trim().is_empty() {
                stype.profile.clone()
            } else if req.profile != stype.profile {
                return Err(OrchError::bad_request(format!(
                    "sandbox type '{}' requires profile '{}', got '{}'",
                    stype.name, stype.profile, req.profile
                )));
            } else {
                req.profile.clone()
            };
            (resolved_profile, stype.default_mounts)
        } else {
            if req.profile.trim().is_empty() {
                return Err(OrchError::bad_request(
                    "either 'profile' or 'sandbox_type' must be provided",
                ));
            }
            (req.profile.clone(), Vec::new())
        };

        let profile = self.get_profile(&profile_name).await?;
        let mut merged_mounts = profile.default_mounts.clone();
        merged_mounts.extend(type_default_mounts.clone());
        merged_mounts.extend(req.mounts.clone());
        validate_mount_security(&merged_mounts, profile.encrypted)?;

        let mut merged_env = profile.env.clone();
        merged_env.extend(req.env.clone());

        let mut merged_selector = profile.node_selector.clone();
        merged_selector.extend(req.node_selector.clone());

        let idle_ttl = req.idle_ttl_secs.unwrap_or(profile.idle_ttl_secs);
        validate_idle_ttl_value(idle_ttl)?;

        let can_claim_warm = profile.min_warm_pool > 0
            && req.auto_start
            && req.env.is_empty()
            && req.mounts.is_empty()
            && req.node_selector.is_empty()
            && type_default_mounts.is_empty();

        // Skip S3 manifest GET when warm pooling is unused (or when local mode has 0 warm slots).
        let should_fetch_digest = if !can_claim_warm {
            false
        } else if self.pg.is_some() {
            true
        } else {
            self.state.read().await.sandboxes.values().any(|s| {
                s.state == SandboxState::WarmPooled && s.profile == profile.name
            })
        };
        let published_digest = if should_fetch_digest {
            self.published_image_digest(&profile.image).await?
        } else {
            None
        };

        let id = self.next_sandbox_id();
        let now = Utc::now();
        let candidate = SandboxInstance {
            pending_shutdown: None,
            is_warm_provisioning: false,
            profile_updated_at: Some(profile.updated_at),
            image_digest: None,
            id: id.clone(),
            name: req.name,
            profile: profile.name.clone(),
            sandbox_type: req.sandbox_type,
            state: SandboxState::Created,
            rsandbox_id: None,
            assigned_node: None,
            last_node: None,
            lease_epoch: 0,
            sync_revision: None,
            encrypted: profile.encrypted,
            sync_strategy: profile.sync_strategy,
            idle_ttl_secs: idle_ttl,
            mounts: merged_mounts,
            env: merged_env,
            node_selector: merged_selector,
            created_at: now,
            updated_at: now,
            last_active_at: now,
            last_error: None,
            forked_from: None,
            forked_from_snapshot: None,
        };

        let outcome = match self
            .backend_create_or_claim_sandbox(
                candidate,
                req.auto_start,
                can_claim_warm,
                req.require_linux_exec,
                published_digest,
                &profile,
                idempotency_key,
                &request_hash,
            )
            .await
        {
            Ok(o) => o,
            Err(e) => {
                if e.code == OrchErrorCode::TooManyRequests {
                    self.metric_rate_limited.fetch_add(1, Ordering::Relaxed);
                }
                return Err(e);
            }
        };

        match outcome {
            PgCreateOutcome::Existing(existing_sbx) => {
                crate::telemetry::record_span_context(
                    Some(&existing_sbx.id),
                    existing_sbx.assigned_node.as_deref(),
                    Some(existing_sbx.lease_epoch),
                );
                // If an idempotent retry arrives while the original create is still mid-wake,
                // join Singleflight so the retry returns a Running sandbox instead of Created/Provisioning.
                if req.auto_start
                    && matches!(
                        existing_sbx.state,
                        SandboxState::Created | SandboxState::Provisioning
                    )
                {
                    return self
                        .start_sandbox(
                            &existing_sbx.id,
                            StartSandboxRequest {
                                mounts: None,
                                target_node: None,
                                require_linux_exec: req.require_linux_exec,
                            },
                        )
                        .await;
                }
                Ok(existing_sbx)
            }
            PgCreateOutcome::ClaimedWarm(claimed) => {
                crate::telemetry::record_span_context(
                    Some(&claimed.id),
                    claimed.assigned_node.as_deref(),
                    Some(claimed.lease_epoch),
                );
                self.metric_warm_pool_claims.fetch_add(1, Ordering::Relaxed);
                crate::telemetry::record_wake("warm_claim", 0.0);
                tracing::info!(
                    sandbox_id = %claimed.id,
                    node_id = claimed.assigned_node.as_deref().unwrap_or(""),
                    lease_epoch = claimed.lease_epoch,
                    profile = %claimed.profile,
                    "claimed pre-warmed sandbox from warm pool"
                );
                self.audit(
                    "sandbox.warm_claim",
                    Some(&claimed.id),
                    claimed.assigned_node.as_deref(),
                    format!("profile={}, type={:?}", profile.name, claimed.sandbox_type),
                );
                Ok(claimed)
            }
            PgCreateOutcome::Inserted(inserted) => {
                let ins_id = inserted.id.clone();
                crate::telemetry::record_span_context(Some(&ins_id), None, Some(inserted.lease_epoch));
                self.audit(
                    "sandbox.create",
                    Some(&ins_id),
                    None,
                    format!("profile={}", profile.name),
                );
                if req.auto_start {
                    match self
                        .start_sandbox(
                            &ins_id,
                            StartSandboxRequest {
                                mounts: None,
                                target_node: None,
                                require_linux_exec: req.require_linux_exec,
                            },
                        )
                        .await
                    {
                        Ok(sbx) => return Ok(sbx),
                        Err(e) => {
                            // Roll back any unmaterialized sandbox record (guarded in backend on
                            // `rsandbox_id.is_none() && state IN (Created, Failed)`) so initial
                            // startup errors never leave orphan records or poisoned idempotency keys.
                            let _ = self
                                .backend_rollback_created_sandbox(&ins_id, idempotency_key)
                                .await;
                            return Err(e);
                        }
                    }
                }
                Ok(inserted)
            }
        }
    }

    /// Forks an existing sandbox (running or hibernated, or a named point-in-time snapshot) into
    /// an independent child sandbox. Prefers the parent's assigned worker for fast local CoW
    /// reflink / re-encryption, seamlessly falling back to cross-node ObjectStore hydration.
    pub async fn fork_sandbox(
        self: &Arc<Self>,
        source_id_or_name: &str,
        req: ForkSandboxRequest,
        idempotency_key: Option<&str>,
    ) -> Result<SandboxInstance> {
        if let Some(ref name) = req.name {
            validate_name(name, "sandbox name")?;
        }
        if let Some(ref snap) = req.from_snapshot {
            rsandbox::image::validate_identifier(snap, "snapshot name")?;
        }
        validate_env_map(&req.env)?;

        let mut source = self.get_sandbox(source_id_or_name).await?;
        if matches!(
            source.state,
            SandboxState::Terminated | SandboxState::Terminating | SandboxState::WarmPooled
        ) {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' in state {:?} cannot be forked",
                source.id, source.state
            )));
        }

        if source.rsandbox_id.is_none() {
            if req.from_snapshot.is_some() {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' has never been started and has no snapshots to fork from",
                    source.id
                )));
            }
            source = self
                .start_sandbox(&source.id, StartSandboxRequest::default())
                .await?;
        }
        let source_rsbx_id = source
            .rsandbox_id
            .clone()
            .ok_or_else(|| OrchError::internal("source sandbox missing rsandbox_id"))?;

        let (profile_name, resolved_sandbox_type) = match (&req.sandbox_type, &req.profile) {
            (Some(tname), Some(pname)) => {
                let stype = self.get_type(tname).await?;
                if pname != &stype.profile {
                    return Err(OrchError::bad_request(format!(
                        "sandbox type '{}' requires profile '{}', got '{}'",
                        stype.name, stype.profile, pname
                    )));
                }
                (pname.clone(), Some(tname.clone()))
            }
            (Some(tname), None) => {
                let stype = self.get_type(tname).await?;
                (stype.profile, Some(tname.clone()))
            }
            (None, Some(pname)) => (pname.clone(), source.sandbox_type.clone()),
            (None, None) => (source.profile.clone(), source.sandbox_type.clone()),
        };

        let profile = self.get_profile(&profile_name).await?;
        let source_profile = self.get_profile(&source.profile).await.ok();
        if profile.encrypted != source.encrypted {
            return Err(OrchError::bad_request(format!(
                "fork target profile '{}' (encrypted={}) must match source sandbox '{}' (encrypted={})",
                profile.name, profile.encrypted, source.id, source.encrypted
            )));
        }
        if let Some(ref sp) = source_profile {
            if sp.image != profile.image {
                return Err(OrchError::bad_request(format!(
                    "fork target profile '{}' (image='{}') must match source profile '{}' (image='{}')",
                    profile.name, profile.image, sp.name, sp.image
                )));
            }
            if (profile.encrypted || req.copy_keychain) && sp.key_ref != profile.key_ref {
                return Err(OrchError::bad_request(format!(
                    "fork target profile '{}' (key_ref={:?}) must match source profile '{}' (key_ref={:?}) when encrypted or copy_keychain=true",
                    profile.name, profile.key_ref, sp.name, sp.key_ref
                )));
            }
        }

        let merged_mounts = match &req.mounts {
            Some(m) => m.clone(),
            None => source.mounts.clone(),
        };
        validate_mount_security(&merged_mounts, profile.encrypted)?;

        let mut merged_env = source.env.clone();
        merged_env.extend(req.env.clone());

        let mut merged_selector = source.node_selector.clone();
        merged_selector.extend(req.node_selector.clone());

        let idle_ttl = req.idle_ttl_secs.unwrap_or(source.idle_ttl_secs);
        validate_idle_ttl_value(idle_ttl)?;

        let request_hash = if idempotency_key.is_some() {
            let hash_input = serde_json::json!({
                "op": "fork",
                "source_id": source.id,
                "req": req,
            });
            hex::encode(Sha256::digest(serde_json::to_vec(&hash_input)?))
        } else {
            String::new()
        };

        let child_id = self.next_sandbox_id();
        let now = Utc::now();
        let candidate = SandboxInstance {
            pending_shutdown: None,
            is_warm_provisioning: false,
            profile_updated_at: Some(profile.updated_at),
            image_digest: source.image_digest.clone(),
            id: child_id.clone(),
            name: req.name.clone(),
            profile: profile.name.clone(),
            sandbox_type: resolved_sandbox_type,
            state: SandboxState::Created,
            rsandbox_id: None,
            assigned_node: None,
            last_node: None,
            lease_epoch: 0,
            sync_revision: None,
            encrypted: profile.encrypted,
            sync_strategy: profile.sync_strategy,
            idle_ttl_secs: idle_ttl,
            mounts: merged_mounts.clone(),
            env: merged_env.clone(),
            node_selector: merged_selector,
            created_at: now,
            updated_at: now,
            last_active_at: now,
            last_error: None,
            forked_from: Some(source.id.clone()),
            forked_from_snapshot: req.from_snapshot.clone(),
        };

        let outcome = self
            .backend_create_or_claim_sandbox(
                candidate,
                false,
                false,
                req.require_linux_exec,
                None,
                &profile,
                idempotency_key,
                &request_hash,
            )
            .await?;

        let inserted = match outcome {
            PgCreateOutcome::Existing(existing) => return Ok(existing),
            PgCreateOutcome::ClaimedWarm(claimed) => return Ok(claimed),
            PgCreateOutcome::Inserted(ins) => ins,
        };
        let ins_id = inserted.id.clone();

        let prefer_node = if source.state == SandboxState::Running {
            source.assigned_node.clone()
        } else {
            source.last_node.clone()
        };
        let begin_res = match prefer_node {
            Some(ref preferred) => {
                let first = self
                    .backend_begin_wake(
                        &ins_id,
                        &StartSandboxRequest {
                            mounts: None,
                            target_node: Some(preferred.clone()),
                            require_linux_exec: req.require_linux_exec,
                        },
                        None,
                        true,
                        false,
                    )
                    .await;
                match first {
                    Ok(dec) => Ok(dec),
                    Err(e)
                        if matches!(
                            e.code,
                            OrchErrorCode::NoCapacity | OrchErrorCode::WorkerUnavailable
                        ) =>
                    {
                        self.backend_begin_wake(
                            &ins_id,
                            &StartSandboxRequest {
                                mounts: None,
                                target_node: None,
                                require_linux_exec: req.require_linux_exec,
                            },
                            None,
                            true,
                            false,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            }
            None => {
                self.backend_begin_wake(
                    &ins_id,
                    &StartSandboxRequest {
                        mounts: None,
                        target_node: None,
                        require_linux_exec: req.require_linux_exec,
                    },
                    None,
                    true,
                    false,
                )
                .await
            }
        };

        let plan = match begin_res {
            Ok(PgWakeDecision::Leader(plan)) => *plan,
            Ok(PgWakeDecision::AlreadyRunning(sbx)) => return Ok(*sbx),
            Ok(PgWakeDecision::JoinRemoteWake) => {
                let _ = self
                    .backend_rollback_created_sandbox(&ins_id, idempotency_key)
                    .await;
                return Err(OrchError::conflict("unexpected concurrent wake on fresh fork"));
            }
            Err(e) => {
                if e.code == OrchErrorCode::TooManyRequests {
                    self.metric_rate_limited.fetch_add(1, Ordering::Relaxed);
                }
                let _ = self
                    .backend_rollback_created_sandbox(&ins_id, idempotency_key)
                    .await;
                return Err(e);
            }
        };

        // Execute worker fork + wake completion inside a detached traced task so an HTTP client
        // disconnect mid-fork never strands the child row in `Provisioning` or leaks a running slot.
        let ctrl_bg = Arc::clone(self);
        let ins_id_bg = ins_id.clone();
        let idem_bg = idempotency_key.map(str::to_string);
        let source_bg = source.clone();
        let req_bg = req.clone();
        let handle = crate::telemetry::spawn_traced(async move {
            let fork_rpc_res: Result<(String, Option<u64>, Option<String>)> = async {
                let same_node =
                    source_bg.assigned_node.as_deref() == Some(plan.chosen_node.node_id.as_str());
                if source_bg.state == SandboxState::Running
                    && !same_node
                    && req_bg.from_snapshot.is_none()
                {
                    if ctrl_bg.store_backend.is_none() {
                        return Err(OrchError::conflict(
                            "cross-node fork of a running sandbox requires object storage configured",
                        ));
                    }
                    let _ = ctrl_bg.checkpoint_sandbox(&source_bg.id).await?;
                }

                let kek_b64 = ctrl_bg.resolve_kek_from_profile(&plan.profile)?;
                let transport = ctrl_bg.transport_for_node(&plan.chosen_node);
                let wake_resp = transport
                    .fork(WorkerForkRpcRequest {
                        sandbox_id: ins_id_bg.clone(),
                        lease_epoch: plan.new_epoch,
                        source_sandbox_id: source_bg.id.clone(),
                        source_rsandbox_id: source_rsbx_id,
                        source_lease_epoch: if same_node {
                            Some(source_bg.lease_epoch)
                        } else {
                            None
                        },
                        from_snapshot: req_bg.from_snapshot.clone(),
                        copy_keychain: req_bg.copy_keychain,
                        profile: plan.profile.clone(),
                        mounts: plan.mounts.clone(),
                        env: merged_env,
                        kek_b64,
                    })
                    .await?;
                Ok((
                    wake_resp.rsandbox_id,
                    wake_resp.sync_revision,
                    wake_resp.image_digest,
                ))
            }
            .await;

            let running_child = match ctrl_bg
                .backend_complete_wake(
                    &ins_id_bg,
                    plan.new_epoch,
                    &plan.chosen_node.node_id,
                    plan.profile.updated_at,
                    fork_rpc_res,
                    false,
                )
                .await
            {
                Ok(child) => child,
                Err(e) => {
                    let _ = ctrl_bg
                        .backend_rollback_created_sandbox(&ins_id_bg, idem_bg.as_deref())
                        .await;
                    return Err(e);
                }
            };

            ctrl_bg.audit(
                "sandbox.fork",
                Some(&running_child.id),
                running_child.assigned_node.as_deref(),
                format!(
                    "from={}, snapshot={:?}, copy_keychain={}",
                    source_bg.id, req_bg.from_snapshot, req_bg.copy_keychain
                ),
            );

            if !req_bg.start {
                let mode = if ctrl_bg.store_backend.is_some() {
                    ShutdownMode::Hibernate
                } else {
                    ShutdownMode::Stop
                };
                return ctrl_bg
                    .shutdown_sandbox(
                        &running_child.id,
                        ShutdownSandboxRequest {
                            mode,
                            grace_ms: 2_000,
                            keep_remote: true,
                        },
                    )
                    .await;
            }

            Ok(running_child)
        });
        handle
            .await
            .map_err(|e| OrchError::internal(format!("fork task join error: {e}")))?
    }

    pub async fn try_list_sandboxes(&self) -> Result<Vec<SandboxInstance>> {
        if let Some(ref pg) = self.pg {
            return pg.list_sandboxes().await;
        }
        Ok(self
            .state
            .read()
            .await
            .sandboxes
            .values()
            .filter(|s| s.state != SandboxState::WarmPooled && !s.is_warm_provisioning)
            .cloned()
            .collect())
    }

    pub async fn list_sandboxes(&self) -> Vec<SandboxInstance> {
        self.try_list_sandboxes().await.unwrap_or_default()
    }

    pub async fn get_sandbox(&self, id_or_name: &str) -> Result<SandboxInstance> {
        if let Some(ref pg) = self.pg {
            return pg.get_sandbox(id_or_name).await;
        }
        let st = self.state.read().await;
        let id = st
            .resolve_sandbox_id(id_or_name)
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        st.sandboxes
            .get(&id)
            .cloned()
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))
    }

    /// Dynamically updates mutable sandbox runtime policies such as `idle_ttl_secs` (`0` disables auto-hibernation).
    pub async fn update_sandbox(
        &self,
        id_or_name: &str,
        req: UpdateSandboxRequest,
    ) -> Result<SandboxInstance> {
        let Some(new_idle_ttl) = req.idle_ttl_secs else {
            return self.get_sandbox(id_or_name).await;
        };
        validate_idle_ttl_value(new_idle_ttl)?;
        let updated = if let Some(ref pg) = self.pg {
            pg.update_sandbox_idle_ttl(id_or_name, new_idle_ttl).await?
        } else {
            let updated = {
                let mut st = self.state.write().await;
                let id = st
                    .resolve_sandbox_id(id_or_name)
                    .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
                let sbx = st
                    .sandboxes
                    .get_mut(&id)
                    .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
                if sbx.state == SandboxState::Terminated {
                    return Err(OrchError::conflict(format!(
                        "sandbox '{}' is Terminated and cannot be updated",
                        sbx.id
                    )));
                }
                sbx.idle_ttl_secs = new_idle_ttl;
                sbx.updated_at = Utc::now();
                sbx.clone()
            };
            self.persist_snapshot().await?;
            updated
        };
        self.audit(
            "sandbox.update",
            Some(&updated.id),
            updated.assigned_node.as_deref(),
            format!("idle_ttl_secs={new_idle_ttl}"),
        );
        Ok(updated)
    }

    /// Best-effort non-blocking pre-warm triggered when an Agent connects (`initialize`) to a
    /// pinned sandbox MCP endpoint `/mcp/sandboxes/{id}` whose sandbox is currently hibernated/stopped.
    pub async fn prewarm_if_hibernated(self: &Arc<Self>, id_or_name: &str) {
        let Ok(sbx) = self.get_sandbox(id_or_name).await else {
            return;
        };
        if sbx.pending_shutdown.is_some() {
            return;
        }
        if sbx.state == SandboxState::Running {
            self.touch_sandbox(&sbx.id, None).await;
            return;
        }
        if matches!(
            sbx.state,
            SandboxState::Hibernated
                | SandboxState::Stopped
                | SandboxState::Created
                | SandboxState::Hibernating
                | SandboxState::Stopping
        ) {
            let require_linux_exec = match sbx.sandbox_type.as_deref() {
                Some(tname) => self
                    .get_type(tname)
                    .await
                    .map(|st| {
                        st.tools.iter().any(|t| {
                            matches!(
                                t.binding,
                                crate::model::ToolBinding::ExecArgv { .. }
                                    | crate::model::ToolBinding::SessionExec { .. }
                                    | crate::model::ToolBinding::ServiceControl { .. }
                            )
                        })
                    })
                    .unwrap_or(false),
                None => false,
            };
            let ctrl = Arc::clone(self);
            let id = sbx.id;
            crate::telemetry::spawn_traced(async move {
                let _ = ctrl
                    .start_sandbox(
                        &id,
                        StartSandboxRequest {
                            mounts: None,
                            target_node: None,
                            require_linux_exec,
                        },
                    )
                    .await;
            });
        }
    }

    /// Refreshes `last_active_at` if the sandbox is currently `Running` (e.g. MCP session `ping`).
    pub async fn touch_if_running(&self, id_or_name: &str) {
        if let Ok(sbx) = self.get_sandbox(id_or_name).await
            && sbx.state == SandboxState::Running
        {
            self.touch_sandbox(&sbx.id, None).await;
        }
    }

    // ---------------- Data-Plane RPCs with Recovery ----------------

    /// Unified sandbox RPC runner with single-JOIN / preloaded hot-path target resolution,
    /// automatic wake, pre- and post-RPC activity touching, read-only failover retry, and
    /// non-idempotent `OutcomeUnknown` safety.
    pub(super) async fn run_sandbox_rpc_with_recovery<T, F, Fut>(
        self: &Arc<Self>,
        id_or_name: &str,
        mut preloaded: Option<PreloadedTarget>,
        auto_wake: bool,
        require_linux_exec: bool,
        is_read_only: bool,
        mut invoke: F,
    ) -> Result<(SandboxInstance, NodeRecord, T)>
    where
        F: FnMut(SandboxInstance, NodeRecord, WorkerTransport, String, Option<String>) -> Fut,
        Fut: std::future::Future<Output = Result<(T, Option<u64>)>>,
    {
        let mut exclude_node: Option<String> = None;
        for attempt in 0..2 {
            let (sbx, node, transport, kek_b64) = self
                .resolve_running_target(
                    id_or_name,
                    preloaded.take(),
                    auto_wake,
                    require_linux_exec,
                    exclude_node.as_deref(),
                    true,
                )
                .await?;
            let rsbx_id = sbx
                .rsandbox_id
                .clone()
                .ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;

            // Touch before RPC (debounced) so long-running commands/transfers aren't auto-hibernated mid-flight.
            self.touch_sandbox(&sbx.id, None).await;

            match invoke(sbx.clone(), node.clone(), transport, rsbx_id, kek_b64).await {
                Ok((val, sync_rev)) => {
                    self.touch_sandbox(&sbx.id, sync_rev).await;
                    return Ok((sbx, node, val));
                }
                Err(e)
                    if !is_read_only
                        && matches!(
                            e.code,
                            OrchErrorCode::WorkerUnavailable | OrchErrorCode::LeaseFenced
                        ) =>
                {
                    return Err(OrchError::new(
                        OrchErrorCode::OutcomeUnknown,
                        format!(
                            "operation outcome unknown; check sandbox state before retrying: {}",
                            e.message
                        ),
                    ));
                }
                Err(e)
                    if attempt == 0
                        && auto_wake
                        && is_recoverable_worker_slot_error(&e) =>
                {
                    if e.code == OrchErrorCode::WorkerUnavailable {
                        exclude_node = sbx.assigned_node.clone();
                    }
                    self.mark_stale_for_rewake(&sbx.id, sbx.lease_epoch).await;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    pub async fn exec_sandbox(
        self: &Arc<Self>,
        id_or_name: &str,
        req: ExecRequest,
    ) -> Result<ExecResponse> {
        self.exec_sandbox_with_preloaded(id_or_name, None, req).await
    }

    pub(super) async fn exec_sandbox_with_preloaded(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        req: ExecRequest,
    ) -> Result<ExecResponse> {
        validate_env_map(&req.env)?;
        let auto_wake = req.auto_wake;
        let (_, _, resp) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                preloaded,
                auto_wake,
                true,
                false,
                move |sbx, node, transport, rsbx_id, kek_b64| {
                    let req = req.clone();
                    async move {
                        if req.keychain_keys.is_some()
                            && !node.capabilities.supports_current_protocol()
                        {
                            return Err(OrchError::conflict(
                                "scoped exec requires an upgraded worker",
                            ));
                        }
                        let resp = transport
                            .exec(WorkerExecRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                exec: req,
                                kek_b64,
                            })
                            .await?;
                        let rev = resp.sync_revision;
                        Ok((resp, rev))
                    }
                },
            )
            .await?;
        Ok(resp)
    }

    pub async fn exec_sandbox_stream(
        self: &Arc<Self>,
        id_or_name: &str,
        req: ExecRequest,
    ) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        self.exec_sandbox_stream_with_preloaded(id_or_name, None, req)
            .await
    }

    pub(super) async fn exec_sandbox_stream_with_preloaded(
        self: &Arc<Self>,
        id_or_name: &str,
        mut preloaded: Option<PreloadedTarget>,
        req: ExecRequest,
    ) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        validate_env_map(&req.env)?;
        let auto_wake = req.auto_wake;
        let mut sbx_id = String::new();
        let mut upstream_rx = None;
        let mut first_event = None;

        for attempt in 0..2 {
            let (sbx, node, transport, kek_b64) = self
                .resolve_running_target(
                    id_or_name,
                    preloaded.take(),
                    auto_wake,
                    true,
                    None,
                    true,
                )
                .await?;
            if req.keychain_keys.is_some() && !node.capabilities.supports_current_protocol() {
                return Err(OrchError::conflict(
                    "scoped exec requires an upgraded worker",
                ));
            }
            let rsbx_id = sbx
                .rsandbox_id
                .clone()
                .ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;

            self.touch_sandbox(&sbx.id, None).await;
            let rpc_req = WorkerExecRpcRequest {
                sandbox_id: sbx.id.clone(),
                rsandbox_id: rsbx_id,
                lease_epoch: sbx.lease_epoch,
                exec: req.clone(),
                kek_b64,
            };
            match transport.exec_stream(rpc_req).await {
                Ok(mut rx) => {
                    if attempt == 0 && auto_wake {
                        let first = rx.recv().await;
                        if let Some(ExecStreamEvent::Error {
                            ref code,
                            ref message,
                        }) = first
                            && code == OrchErrorCode::NotFound.as_str()
                            && message.contains("is not loaded on worker")
                        {
                            self.mark_stale_for_rewake(&sbx.id, sbx.lease_epoch).await;
                            continue;
                        }
                        first_event = first;
                    }
                    sbx_id = sbx.id;
                    upstream_rx = Some(rx);
                    break;
                }
                Err(e)
                    if attempt == 0
                        && auto_wake
                        && e.code == OrchErrorCode::NotFound
                        && e.message.contains("is not loaded on worker") =>
                {
                    self.mark_stale_for_rewake(&sbx.id, sbx.lease_epoch).await;
                    continue;
                }
                Err(e)
                    if matches!(
                        e.code,
                        OrchErrorCode::WorkerUnavailable | OrchErrorCode::LeaseFenced
                    ) =>
                {
                    return Err(OrchError::new(
                        OrchErrorCode::OutcomeUnknown,
                        format!(
                            "operation outcome unknown; check sandbox state before retrying: {}",
                            e.message
                        ),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        let mut upstream_rx = upstream_rx
            .ok_or_else(|| OrchError::internal("exec stream failed after retry"))?;

        // Observe terminal `Exit.sync_revision` and final activity timestamp without blocking
        // streaming, and propagate downstream client disconnect immediately even while the
        // remote command is silent so `upstream_rx` drops and kills the remote child.
        let (tx, rx) = mpsc::channel::<ExecStreamEvent>(64);
        let ctrl_tap = Arc::clone(self);
        crate::telemetry::spawn_traced(async move {
            if let Some(ev) = first_event {
                if let ExecStreamEvent::Exit { sync_revision, .. } = &ev {
                    ctrl_tap.touch_sandbox(&sbx_id, *sync_revision).await;
                }
                if tx.send(ev).await.is_err() {
                    return;
                }
            }
            loop {
                let maybe_ev = tokio::select! {
                    biased;
                    _ = tx.closed() => break,
                    ev = upstream_rx.recv() => ev,
                };
                let Some(ev) = maybe_ev else {
                    break;
                };
                if let ExecStreamEvent::Exit { sync_revision, .. } = &ev {
                    ctrl_tap.touch_sandbox(&sbx_id, *sync_revision).await;
                }
                if tx.send(ev).await.is_err() {
                    break;
                }
            }
        });
        Ok(rx)
    }

    pub async fn list_execs(&self, id_or_name: &str) -> Result<Vec<ActiveExecInfo>> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Ok(Vec::new());
        }
        let (_, transport, _) = self
            .build_active_target(&sbx, node_opt, None, false)
            .await?;
        transport.list_execs(&sbx.id, Some(sbx.lease_epoch)).await
    }

    pub async fn kill_exec(&self, id_or_name: &str, exec_id: &str) -> Result<bool> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Ok(false);
        }
        let (_, transport, _) = self
            .build_active_target(&sbx, node_opt, None, false)
            .await?;
        transport
            .kill_exec(WorkerKillExecRpcRequest {
                sandbox_id: sbx.id.clone(),
                exec_id: exec_id.to_string(),
                lease_epoch: sbx.lease_epoch,
            })
            .await
    }

    pub async fn fs_read(self: &Arc<Self>, id_or_name: &str, req: FsReadRequest) -> Result<Value> {
        Ok(self
            .run_fs_with_recovery(
                id_or_name,
                None,
                req.auto_wake,
                "read",
                req.path,
                None,
                false,
                false,
                req.max_bytes,
            )
            .await?
            .0)
    }

    pub async fn fs_write(
        self: &Arc<Self>,
        id_or_name: &str,
        req: FsWriteRequest,
    ) -> Result<Value> {
        Ok(self
            .run_fs_with_recovery_ext(
                id_or_name,
                None,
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
            )
            .await?
            .0)
    }

    pub async fn fs_patch(
        self: &Arc<Self>,
        id_or_name: &str,
        req: FsPatchRequest,
    ) -> Result<Value> {
        Ok(self
            .run_fs_with_recovery_ext(
                id_or_name,
                None,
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
            )
            .await?
            .0)
    }

    pub async fn fs_glob(self: &Arc<Self>, id_or_name: &str, req: FsGlobRequest) -> Result<Value> {
        let base_path = req
            .base_path
            .clone()
            .unwrap_or_else(|| "/workspace".to_string());
        let opts = rsandbox::storage::patch::FsGlobOptions {
            pattern: req.pattern,
            base_path: req.base_path,
            include_dirs: req.include_dirs,
            max_results: req.max_results,
        };
        Ok(self
            .run_fs_with_recovery_ext(
                id_or_name,
                None,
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
                Some(opts),
                None,
            )
            .await?
            .0)
    }

    pub async fn fs_grep(self: &Arc<Self>, id_or_name: &str, req: FsGrepRequest) -> Result<Value> {
        let base_path = req
            .base_path
            .clone()
            .unwrap_or_else(|| "/workspace".to_string());
        let opts = rsandbox::storage::patch::FsGrepOptions {
            pattern: req.pattern,
            fixed_strings: req.fixed_strings,
            case_insensitive: req.case_insensitive,
            base_path: req.base_path,
            glob: req.glob,
            context_before: req.context_before,
            context_after: req.context_after,
            max_matches: req.max_matches,
            max_file_bytes: req.max_file_bytes,
        };
        Ok(self
            .run_fs_with_recovery_ext(
                id_or_name,
                None,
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
                Some(opts),
            )
            .await?
            .0)
    }

    pub async fn fs_list(self: &Arc<Self>, id_or_name: &str, req: FsPathRequest) -> Result<Value> {
        Ok(self
            .run_fs_with_recovery(
                id_or_name,
                None,
                req.auto_wake,
                "list",
                req.path,
                None,
                false,
                false,
                0,
            )
            .await?
            .0)
    }

    pub async fn fs_delete(
        self: &Arc<Self>,
        id_or_name: &str,
        req: FsPathRequest,
    ) -> Result<Value> {
        Ok(self
            .run_fs_with_recovery(
                id_or_name,
                None,
                req.auto_wake,
                "delete",
                req.path,
                None,
                false,
                req.recursive,
                0,
            )
            .await?
            .0)
    }

    pub async fn fs_mkdir(
        self: &Arc<Self>,
        id_or_name: &str,
        req: FsMkdirRequest,
    ) -> Result<Value> {
        Ok(self
            .run_fs_with_recovery(
                id_or_name,
                None,
                req.auto_wake,
                "mkdir",
                req.path,
                None,
                false,
                false,
                0,
            )
            .await?
            .0)
    }

    pub async fn snapshot_list(
        self: &Arc<Self>,
        id_or_name: &str,
        auto_wake: bool,
    ) -> Result<Value> {
        let (_, _, out) = self
            .run_snapshot_with_recovery(id_or_name, auto_wake, "list", None)
            .await?;
        Ok(out)
    }

    pub async fn snapshot_create(
        self: &Arc<Self>,
        id_or_name: &str,
        req: SnapshotCreateRequest,
    ) -> Result<Value> {
        rsandbox::image::validate_identifier(&req.name, "snapshot name")?;
        let (sbx, node, out) = self
            .run_snapshot_with_recovery(id_or_name, req.auto_wake, "create", Some(req.name.clone()))
            .await?;
        self.audit(
            "snapshot.create",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("snapshot={}", req.name),
        );
        Ok(out)
    }

    pub async fn snapshot_restore(
        self: &Arc<Self>,
        id_or_name: &str,
        snap_name: &str,
        auto_wake: bool,
    ) -> Result<Value> {
        rsandbox::image::validate_identifier(snap_name, "snapshot name")?;
        let (sbx, node, out) = self
            .run_snapshot_with_recovery(id_or_name, auto_wake, "restore", Some(snap_name.to_string()))
            .await?;
        self.audit(
            "snapshot.restore",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("snapshot={snap_name}"),
        );
        Ok(out)
    }

    pub async fn snapshot_delete(
        self: &Arc<Self>,
        id_or_name: &str,
        snap_name: &str,
        auto_wake: bool,
    ) -> Result<Value> {
        rsandbox::image::validate_identifier(snap_name, "snapshot name")?;
        let (sbx, node, out) = self
            .run_snapshot_with_recovery(id_or_name, auto_wake, "delete", Some(snap_name.to_string()))
            .await?;
        self.audit(
            "snapshot.delete",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("snapshot={snap_name}"),
        );
        Ok(out)
    }

    async fn run_snapshot_with_recovery(
        self: &Arc<Self>,
        id_or_name: &str,
        auto_wake: bool,
        op: &str,
        name: Option<String>,
    ) -> Result<(SandboxInstance, NodeRecord, Value)> {
        let is_ro = op == "list";
        let op_owned = op.to_string();
        self.run_sandbox_rpc_with_recovery(
            id_or_name,
            None,
            auto_wake,
            false,
            is_ro,
            move |sbx, _node, transport, rsbx_id, kek_b64| {
                let op_s = op_owned.clone();
                let name_s = name.clone();
                async move {
                    let out = transport
                        .snapshot_op(WorkerSnapshotRpcRequest {
                            sandbox_id: sbx.id,
                            rsandbox_id: rsbx_id,
                            lease_epoch: sbx.lease_epoch,
                            op: op_s,
                            name: name_s,
                            kek_b64,
                        })
                        .await?;
                    Ok((out, None))
                }
            },
        )
        .await
    }

    pub async fn net_events_list(
        self: &Arc<Self>,
        id_or_name: &str,
        query: NetEventsQuery,
    ) -> Result<Value> {
        let limit = query.limit.unwrap_or(100).clamp(1, 1000);
        let action = query.action.clone();
        let (_, _, out) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                query.auto_wake,
                false,
                true,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let action_s = action.clone();
                    async move {
                        let out = transport
                            .net_events_list(WorkerNetEventsRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                limit,
                                action: action_s,
                                kek_b64,
                            })
                            .await?;
                        Ok((out, None))
                    }
                },
            )
            .await?;
        Ok(out)
    }

    /// Mints a short-lived (default 30s) single-purpose HMAC ticket for WebSocket PTY attach.
    /// Auto-wakes hibernated sandboxes when `req.auto_wake` is true.
    pub async fn issue_pty_ticket(
        self: &Arc<Self>,
        id_or_name: &str,
        req: PtyTicketRequest,
    ) -> Result<PtyTicketResponse> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        let (sbx, node) = if sbx.state == SandboxState::Running {
            let (node, _, _) = self.build_active_target(&sbx, node_opt, None, false).await?;
            (sbx, node)
        } else if req.auto_wake {
            let woke = self
                .start_sandbox(
                    &sbx.id,
                    StartSandboxRequest {
                        require_linux_exec: true,
                        ..StartSandboxRequest::default()
                    },
                )
                .await?;
            let (fresh_sbx, fresh_node_opt, _) = self.load_sandbox_target(&woke.id).await?;
            let (node, _, _) = self
                .build_active_target(&fresh_sbx, fresh_node_opt, None, false)
                .await?;
            (fresh_sbx, node)
        } else {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is {:?} (pass auto_wake=true or start it first)",
                sbx.id, sbx.state
            )));
        };

        if !node.capabilities.linux_namespaces {
            return Err(OrchError::bad_request(
                "interactive PTY terminal requires a Linux execution worker node",
            ));
        }

        let rsbx_id = sbx
            .rsandbox_id
            .clone()
            .ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        let ttl = req.ttl_secs.unwrap_or(30).clamp(10, 120);
        let (ticket, expires_at) = self.ticket_signer.sign_pty(
            &sbx.id,
            &rsbx_id,
            &node.node_id,
            sbx.lease_epoch,
            ttl,
        )?;
        let ws_path = format!("/v1/sandboxes/{}/pty", sbx.id);
        let direct_ws_url = if self.local_worker.is_none() {
            node.direct_url
                .as_deref()
                .filter(|u| !u.is_empty())
                .map(|u| {
                    let base = u.trim_end_matches('/');
                    let ws_base = if let Some(rest) = base.strip_prefix("https://") {
                        format!("wss://{rest}")
                    } else if let Some(rest) = base.strip_prefix("http://") {
                        format!("ws://{rest}")
                    } else {
                        base.to_string()
                    };
                    format!("{ws_base}/worker/v1/sandboxes/{}/pty", sbx.id)
                })
        } else {
            None
        };
        self.audit(
            "sandbox.pty_ticket",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("lease_epoch={} ttl={ttl}s", sbx.lease_epoch),
        );
        Ok(PtyTicketResponse {
            ticket,
            sandbox_id: sbx.id,
            node_id: node.node_id,
            lease_epoch: sbx.lease_epoch,
            expires_at,
            ws_path,
            direct_ws_url,
        })
    }

    // ---------------- Stateful Persistent Sessions & Managed Background Services ----------------

    pub async fn session_create(
        self: &Arc<Self>,
        id_or_name: &str,
        req: CreateSessionRequest,
    ) -> Result<SessionInfo> {
        validate_env_map(&req.env)?;
        let auto_wake = req.auto_wake;
        let (sbx, node, info) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                auto_wake,
                true,
                false,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let req = req.clone();
                    async move {
                        let out = transport
                            .session_create(WorkerSessionCreateRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                req,
                                kek_b64,
                            })
                            .await?;
                        Ok((out, None))
                    }
                },
            )
            .await?;
        self.audit(
            "session.create",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("session_id={}, kind={}", info.session_id, info.kind.as_str()),
        );
        Ok(info)
    }

    pub async fn session_list(
        self: &Arc<Self>,
        id_or_name: &str,
    ) -> Result<Vec<SessionInfo>> {
        let sbx = self.get_sandbox(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Ok(Vec::new());
        }
        let (_, _, list) = self
            .run_sandbox_rpc_with_recovery(
                &sbx.id,
                None,
                false,
                false,
                true,
                move |sbx, _node, transport, _rsbx_id, _kek_b64| async move {
                    let out = transport
                        .session_list(WorkerSessionListRpcRequest {
                            sandbox_id: sbx.id,
                            lease_epoch: sbx.lease_epoch,
                        })
                        .await?;
                    Ok((out, None))
                },
            )
            .await?;
        Ok(list)
    }

    pub async fn session_exec(
        self: &Arc<Self>,
        id_or_name: &str,
        session_id: &str,
        req: SessionExecRequest,
    ) -> Result<SessionExecResponse> {
        let sid = session_id.to_string();
        let auto_wake = req.auto_wake;
        let (_, _, resp) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                auto_wake,
                true,
                false,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let req = req.clone();
                    let sid = sid.clone();
                    async move {
                        let out = transport
                            .session_exec(WorkerSessionExecRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                session_id: sid,
                                req,
                                kek_b64,
                            })
                            .await?;
                        Ok((out, None))
                    }
                },
            )
            .await?;
        Ok(resp)
    }

    pub async fn session_exec_stream(
        self: &Arc<Self>,
        id_or_name: &str,
        session_id: &str,
        req: SessionExecRequest,
    ) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        let (sbx, _node, transport, kek_b64) = self
            .resolve_running_target(id_or_name, None, req.auto_wake, true, None, true)
            .await?;
        let rsbx_id = sbx
            .rsandbox_id
            .clone()
            .ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        self.touch_sandbox(&sbx.id, None).await;
        let mut inner_rx = transport
            .session_exec_stream(WorkerSessionExecRpcRequest {
                sandbox_id: sbx.id.clone(),
                rsandbox_id: rsbx_id,
                lease_epoch: sbx.lease_epoch,
                session_id: session_id.to_string(),
                req,
                kek_b64,
            })
            .await?;
        let (tx, rx) = mpsc::channel::<SessionStreamEvent>(64);
        let ctrl = Arc::clone(self);
        let sbx_id = sbx.id;
        crate::telemetry::spawn_traced(async move {
            while let Some(ev) = tokio::select! {
                biased;
                _ = tx.closed() => None,
                ev = inner_rx.recv() => ev,
            } {
                let is_exit = matches!(ev, SessionStreamEvent::Exit { .. });
                if tx.send(ev).await.is_err() {
                    break;
                }
                if is_exit {
                    ctrl.touch_sandbox(&sbx_id, None).await;
                }
            }
        });
        Ok(rx)
    }

    pub async fn session_interrupt(
        self: &Arc<Self>,
        id_or_name: &str,
        session_id: &str,
    ) -> Result<bool> {
        let sid = session_id.to_string();
        let (_, _, interrupted) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                false,
                false,
                true,
                move |sbx, _node, transport, _rsbx_id, _kek_b64| {
                    let sid = sid.clone();
                    async move {
                        let ok = transport
                            .session_interrupt(WorkerSessionControlRpcRequest {
                                sandbox_id: sbx.id,
                                lease_epoch: sbx.lease_epoch,
                                session_id: sid,
                            })
                            .await?;
                        Ok((ok, None))
                    }
                },
            )
            .await?;
        Ok(interrupted)
    }

    pub async fn session_close(
        self: &Arc<Self>,
        id_or_name: &str,
        session_id: &str,
    ) -> Result<bool> {
        let sid = session_id.to_string();
        let (sbx, node, closed) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                false,
                false,
                false,
                move |sbx, _node, transport, _rsbx_id, _kek_b64| {
                    let sid = sid.clone();
                    async move {
                        let ok = transport
                            .session_close(WorkerSessionControlRpcRequest {
                                sandbox_id: sbx.id,
                                lease_epoch: sbx.lease_epoch,
                                session_id: sid,
                            })
                            .await?;
                        Ok((ok, None))
                    }
                },
            )
            .await?;
        self.audit(
            "session.close",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("session_id={session_id}, closed={closed}"),
        );
        Ok(closed)
    }

    pub async fn service_start(
        self: &Arc<Self>,
        id_or_name: &str,
        req: StartServiceRequest,
    ) -> Result<ServiceInfo> {
        rsandbox::image::validate_identifier(&req.name, "service name")?;
        validate_env_map(&req.env)?;
        if req.command.is_empty() {
            return Err(OrchError::bad_request(
                "service start requires a non-empty command",
            ));
        }
        let auto_wake = req.auto_wake;
        let (sbx, node, info) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                auto_wake,
                true,
                false,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let req = req.clone();
                    async move {
                        let out = transport
                            .service_start(WorkerServiceStartRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                req,
                                kek_b64,
                            })
                            .await?;
                        Ok((out, None))
                    }
                },
            )
            .await?;
        self.audit(
            "service.start",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("service={}", info.name),
        );
        Ok(info)
    }

    pub async fn service_list(
        self: &Arc<Self>,
        id_or_name: &str,
    ) -> Result<Vec<ServiceInfo>> {
        let sbx = self.get_sandbox(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Ok(Vec::new());
        }
        let (_, _, list) = self
            .run_sandbox_rpc_with_recovery(
                &sbx.id,
                None,
                false,
                false,
                true,
                move |sbx, _node, transport, _rsbx_id, _kek_b64| async move {
                    let out = transport
                        .service_list(WorkerServiceListRpcRequest {
                            sandbox_id: sbx.id,
                            lease_epoch: sbx.lease_epoch,
                        })
                        .await?;
                    Ok((out, None))
                },
            )
            .await?;
        Ok(list)
    }

    pub async fn service_logs(
        self: &Arc<Self>,
        id_or_name: &str,
        service_name: &str,
        query: ServiceLogsQuery,
    ) -> Result<ServiceLogsResponse> {
        rsandbox::image::validate_identifier(service_name, "service name")?;
        let name = service_name.to_string();
        let (_, _, out) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                query.auto_wake,
                false,
                true,
                move |sbx, _node, transport, _rsbx_id, _kek_b64| {
                    let name = name.clone();
                    async move {
                        let logs = transport
                            .service_logs(WorkerServiceLogsRpcRequest {
                                sandbox_id: sbx.id,
                                lease_epoch: sbx.lease_epoch,
                                name,
                                tail: query.tail,
                                since_seq: query.since_seq,
                            })
                            .await?;
                        Ok((logs, None))
                    }
                },
            )
            .await?;
        Ok(out)
    }

    pub async fn service_stop(
        self: &Arc<Self>,
        id_or_name: &str,
        service_name: &str,
    ) -> Result<bool> {
        rsandbox::image::validate_identifier(service_name, "service name")?;
        let name = service_name.to_string();
        let (sbx, node, stopped) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                None,
                false,
                false,
                false,
                move |sbx, _node, transport, _rsbx_id, _kek_b64| {
                    let name = name.clone();
                    async move {
                        let ok = transport
                            .service_stop(WorkerServiceStopRpcRequest {
                                sandbox_id: sbx.id,
                                lease_epoch: sbx.lease_epoch,
                                name,
                            })
                            .await?;
                        Ok((ok, None))
                    }
                },
            )
            .await?;
        self.audit(
            "service.stop",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("service={service_name}, stopped={stopped}"),
        );
        Ok(stopped)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_fs_with_recovery(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        auto_wake: bool,
        op: &str,
        path: String,
        content: Option<String>,
        append: bool,
        recursive: bool,
        max_bytes: usize,
    ) -> Result<(Value, String)> {
        self.run_fs_with_recovery_ext(
            id_or_name,
            preloaded,
            auto_wake,
            op,
            path,
            content,
            rsandbox::storage::patch::FsContentEncoding::Utf8,
            append,
            recursive,
            max_bytes,
            None,
            false,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_fs_with_recovery_ext(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        auto_wake: bool,
        op: &str,
        path: String,
        content: Option<String>,
        encoding: rsandbox::storage::patch::FsContentEncoding,
        append: bool,
        recursive: bool,
        max_bytes: usize,
        patch_spec: Option<rsandbox::storage::patch::FsPatchSpec>,
        dry_run: bool,
        glob_opts: Option<rsandbox::storage::patch::FsGlobOptions>,
        grep_opts: Option<rsandbox::storage::patch::FsGrepOptions>,
    ) -> Result<(Value, String)> {
        let is_ro = matches!(op, "read" | "list" | "stat" | "glob" | "grep")
            || (op == "patch" && dry_run);
        let op_owned = op.to_string();
        let mut content_slot = content;
        let mut attempt_idx = 0usize;
        let (_, node, val) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                preloaded,
                auto_wake,
                false,
                is_ro,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let op_s = op_owned.clone();
                    let path_s = path.clone();
                    let content_s = if !auto_wake || attempt_idx > 0 {
                        content_slot.take()
                    } else {
                        content_slot.clone()
                    };
                    let patch_s = patch_spec.clone();
                    let glob_s = glob_opts.clone();
                    let grep_s = grep_opts.clone();
                    attempt_idx += 1;
                    async move {
                        let val = transport
                            .fs_op(WorkerFsRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                op: op_s,
                                path: path_s,
                                content: content_s,
                                encoding,
                                append,
                                recursive,
                                max_bytes,
                                patch_spec: patch_s,
                                dry_run,
                                glob_opts: glob_s,
                                grep_opts: grep_s,
                                kek_b64,
                            })
                            .await?;
                        Ok((val, None))
                    }
                },
            )
            .await?;
        Ok((val, node.node_id))
    }

    pub async fn db_query(
        self: &Arc<Self>,
        id_or_name: &str,
        req: DbQueryRequest,
    ) -> Result<Value> {
        let auto_wake = req.auto_wake;
        Ok(self
            .run_db_with_recovery(
                id_or_name,
                None,
                auto_wake,
                "query",
                req.into_sqlite_payload(),
            )
            .await?
            .0)
    }

    pub async fn db_exec(
        self: &Arc<Self>,
        id_or_name: &str,
        req: DbExecRequest,
    ) -> Result<Value> {
        let auto_wake = req.auto_wake;
        Ok(self
            .run_db_with_recovery(
                id_or_name,
                None,
                auto_wake,
                "exec",
                req.into_sqlite_payload(),
            )
            .await?
            .0)
    }

    pub async fn db_schema(
        self: &Arc<Self>,
        id_or_name: &str,
        req: DbSchemaRequest,
    ) -> Result<Value> {
        let auto_wake = req.auto_wake;
        Ok(self
            .run_db_with_recovery(
                id_or_name,
                None,
                auto_wake,
                "schema",
                req.into_sqlite_payload(),
            )
            .await?
            .0)
    }

    pub async fn keychain_set(
        self: &Arc<Self>,
        id_or_name: &str,
        key: &str,
        req: KeychainSetRequest,
    ) -> Result<Value> {
        rsandbox::config::validate_keychain_key(key)
            .map_err(|e| OrchError::bad_request(e.message))?;
        let (sbx, node, out) = self
            .run_keychain_with_recovery(
                id_or_name,
                None,
                req.auto_wake,
                "set",
                req.db_path,
                Some(key.to_string()),
                Vec::new(),
                Some(req.value),
            )
            .await?;
        self.audit(
            "keychain.set",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("key={key}"),
        );
        Ok(out)
    }

    pub async fn keychain_get(
        self: &Arc<Self>,
        id_or_name: &str,
        key: &str,
        db_path: Option<String>,
        auto_wake: bool,
    ) -> Result<Value> {
        rsandbox::config::validate_keychain_key(key)
            .map_err(|e| OrchError::bad_request(e.message))?;
        let (sbx, node, out) = self
            .run_keychain_with_recovery(
                id_or_name,
                None,
                auto_wake,
                "get",
                db_path.unwrap_or_else(|| {
                    rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.to_string()
                }),
                Some(key.to_string()),
                Vec::new(),
                None,
            )
            .await?;
        self.audit(
            "keychain.get",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("key={key}"),
        );
        Ok(out)
    }

    pub async fn keychain_get_many(
        self: &Arc<Self>,
        id_or_name: &str,
        keys: Vec<String>,
        db_path: Option<String>,
        auto_wake: bool,
    ) -> Result<BTreeMap<String, String>> {
        self.keychain_get_many_with_preloaded(id_or_name, None, keys, db_path, auto_wake)
            .await
            .map(|(entries, _)| entries)
    }

    pub(super) async fn keychain_get_many_with_preloaded(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        keys: Vec<String>,
        db_path: Option<String>,
        auto_wake: bool,
    ) -> Result<(BTreeMap<String, String>, Option<(SandboxInstance, NodeRecord)>)> {
        if keys.is_empty() {
            return Ok((BTreeMap::new(), None));
        }
        for k in &keys {
            rsandbox::config::validate_keychain_key(k)
                .map_err(|e| OrchError::bad_request(e.message))?;
        }
        let (sbx, node, out) = self
            .run_keychain_with_recovery(
                id_or_name,
                preloaded,
                auto_wake,
                "get_many",
                db_path.unwrap_or_else(|| {
                    rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.to_string()
                }),
                None,
                keys.clone(),
                None,
            )
            .await?;
        self.audit(
            "keychain.get_many",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("keys={}", keys.join(",")),
        );
        let mut map = BTreeMap::new();
        if let Some(entries) = out.get("entries").and_then(|v| v.as_object()) {
            for (k, entry) in entries {
                if let Some(val) = entry.get("value").and_then(|v| v.as_str()) {
                    map.insert(k.clone(), val.to_string());
                }
            }
        }
        Ok((map, Some((sbx, node))))
    }

    pub async fn keychain_list(
        self: &Arc<Self>,
        id_or_name: &str,
        db_path: Option<String>,
        auto_wake: bool,
    ) -> Result<Value> {
        let (_, _, out) = self
            .run_keychain_with_recovery(
                id_or_name,
                None,
                auto_wake,
                "list",
                db_path.unwrap_or_else(|| {
                    rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.to_string()
                }),
                None,
                Vec::new(),
                None,
            )
            .await?;
        Ok(out)
    }

    pub async fn keychain_delete(
        self: &Arc<Self>,
        id_or_name: &str,
        key: &str,
        db_path: Option<String>,
        auto_wake: bool,
    ) -> Result<Value> {
        rsandbox::config::validate_keychain_key(key)
            .map_err(|e| OrchError::bad_request(e.message))?;
        let (sbx, node, out) = self
            .run_keychain_with_recovery(
                id_or_name,
                None,
                auto_wake,
                "delete",
                db_path.unwrap_or_else(|| {
                    rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.to_string()
                }),
                Some(key.to_string()),
                Vec::new(),
                None,
            )
            .await?;
        self.audit(
            "keychain.delete",
            Some(&sbx.id),
            Some(&node.node_id),
            format!("key={key}"),
        );
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_keychain_with_recovery(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        auto_wake: bool,
        op: &str,
        db_path: String,
        key: Option<String>,
        keys: Vec<String>,
        value: Option<String>,
    ) -> Result<(SandboxInstance, NodeRecord, Value)> {
        let is_ro = matches!(op, "get" | "get_many" | "list");
        let op_owned = op.to_string();
        let mut value_slot = value.map(Zeroizing::new);
        let mut attempt_idx = 0usize;
        let (sbx, node, val) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                preloaded,
                auto_wake,
                false,
                is_ro,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let op_s = op_owned.clone();
                    let db_s = db_path.clone();
                    let key_s = key.clone();
                    let keys_s = keys.clone();
                    let val_s = if !auto_wake || attempt_idx > 0 {
                        value_slot.take().map(|z| z.to_string())
                    } else {
                        value_slot.as_ref().map(|z| z.to_string())
                    };
                    attempt_idx += 1;
                    async move {
                        let out = transport
                            .keychain_op(WorkerKeychainRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                op: op_s,
                                db_path: db_s,
                                key: key_s,
                                keys: keys_s,
                                value: val_s,
                                kek_b64,
                            })
                            .await?;
                        Ok((out, None))
                    }
                },
            )
            .await?;
        Ok((sbx, node, val))
    }

    pub(super) async fn run_db_with_recovery(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        auto_wake: bool,
        op: &str,
        payload: rsandbox::storage::sqlite::SqlitePayload,
    ) -> Result<(Value, String)> {
        let is_ro = matches!(op, "query" | "schema");
        let op_owned = op.to_string();
        let mut payload_slot = Some(payload);
        let mut attempt_idx = 0usize;
        let (_, node, val) = self
            .run_sandbox_rpc_with_recovery(
                id_or_name,
                preloaded,
                auto_wake,
                false,
                is_ro,
                move |sbx, _node, transport, rsbx_id, kek_b64| {
                    let op_s = op_owned.clone();
                    let pl = if !auto_wake || attempt_idx > 0 {
                        payload_slot.take().expect("db payload present")
                    } else {
                        payload_slot.as_ref().expect("db payload present").clone()
                    };
                    attempt_idx += 1;
                    async move {
                        let out = transport
                            .db_op(WorkerDbRpcRequest {
                                sandbox_id: sbx.id,
                                rsandbox_id: rsbx_id,
                                lease_epoch: sbx.lease_epoch,
                                op: op_s,
                                payload: pl,
                                kek_b64,
                            })
                            .await?;
                        Ok((out, None))
                    }
                },
            )
            .await?;
        Ok((val, node.node_id))
    }

    async fn mark_stale_for_rewake(&self, sandbox_id: &str, failed_epoch: u64) {
        if let Some(ref pg) = self.pg {
            pg.mark_stale_for_rewake(sandbox_id, failed_epoch, self.store_backend.is_some())
                .await;
            return;
        }
        let mut st = self.state.write().await;
        if st
            .sandboxes
            .get(sandbox_id)
            .and_then(|s| s.assigned_node.as_ref())
            .and_then(|id| st.nodes.get(id))
            .is_some_and(|n| !n.capabilities.supports_current_protocol())
        {
            return;
        }
        if let Some(s) = st.sandboxes.get_mut(sandbox_id)
            && s.lease_epoch == failed_epoch
            && s.state == SandboxState::Running
        {
            if self.store_backend.is_some() && s.rsandbox_id.is_some() {
                s.state = SandboxState::Hibernated;
                s.assigned_node = None;
            } else {
                s.state = SandboxState::Stopped;
            }
            s.updated_at = Utc::now();
            self.state_dirty.store(true, Ordering::Release);
        }
    }

    pub async fn checkpoint_sandbox(&self, id_or_name: &str) -> Result<SandboxInstance> {
        let (sbx, node_opt, prof_opt) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is in state {:?}, cannot checkpoint",
                sbx.id, sbx.state
            )));
        }
        let (_node, transport, kek_b64) = self
            .build_active_target(&sbx, node_opt, prof_opt, true)
            .await?;
        let rsbx_id = sbx
            .rsandbox_id
            .clone()
            .ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        let resp = transport
            .checkpoint(WorkerCheckpointRpcRequest {
                sandbox_id: sbx.id.clone(),
                rsandbox_id: rsbx_id,
                lease_epoch: sbx.lease_epoch,
                kek_b64,
            })
            .await?;
        self.touch_sandbox(&sbx.id, resp.sync_revision).await;
        if let Some(ref pg) = self.pg {
            let _ = pg.flush_touches().await;
        }
        self.get_sandbox(&sbx.id).await
    }

    pub async fn issue_lease_ticket(
        &self,
        id_or_name: &str,
        req: LeaseTicketRequest,
    ) -> Result<LeaseTicketResponse> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' must be running to issue a direct worker lease ticket",
                sbx.id
            )));
        }
        let (node, _, _) = self
            .build_active_target(&sbx, node_opt, None, false)
            .await?;
        if !node.capabilities.supports_current_protocol() {
            return Err(OrchError::conflict(
                "direct tickets require an upgraded worker",
            ));
        }
        let direct_url = node
            .direct_url
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if node.rpc_url.starts_with("http") {
                    Some(node.rpc_url.clone())
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                OrchError::bad_request(format!(
                    "node '{}' does not advertise a direct HTTP endpoint",
                    node.node_id
                ))
            })?;
        let rsbx_id = sbx
            .rsandbox_id
            .clone()
            .ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        let (ticket, expires_at) = self.ticket_signer.sign(
            &sbx.id,
            &rsbx_id,
            &node.node_id,
            sbx.lease_epoch,
            req.ttl_secs,
        )?;
        Ok(LeaseTicketResponse {
            sandbox_id: sbx.id,
            node_id: node.node_id,
            lease_epoch: sbx.lease_epoch,
            worker_direct_url: direct_url,
            ticket,
            expires_at,
        })
    }

    fn build_metrics_snapshot(&self, counts: PgMetricsCounts) -> MetricsSnapshot {
        MetricsSnapshot {
            nodes_total: counts.nodes_total,
            nodes_ready: counts.nodes_ready,
            sandboxes_total: counts.sandboxes_total,
            sandboxes_running: counts.sandboxes_running,
            sandboxes_hibernated: counts.sandboxes_hibernated,
            sandboxes_warm_pooled: counts.sandboxes_warm_pooled,
            singleflight_coalesced_total: self
                .metric_singleflight_coalesced
                .load(Ordering::Relaxed),
            warm_pool_claims_total: self.metric_warm_pool_claims.load(Ordering::Relaxed),
            auto_hibernations_total: self.metric_auto_hibernations.load(Ordering::Relaxed),
            sandbox_types_total: counts.sandbox_types_total,
            mcp_tool_calls_total: self.metric_mcp_tool_calls.load(Ordering::Relaxed),
            mcp_tool_errors_total: self.metric_mcp_tool_errors.load(Ordering::Relaxed),
            max_running_sandboxes: self.cfg.max_running_sandboxes,
            rate_limited_rejections_total: self.metric_rate_limited.load(Ordering::Relaxed),
            controller_id: Some(self.controller_id.clone()),
            ha_mode: if self.pg.is_some() {
                "postgres_active_active".to_string()
            } else {
                "local".to_string()
            },
            is_reconcile_leader: self.pg.as_ref().is_none_or(|p| p.is_reconcile_leader()),
            active_controllers: counts.active_controllers,
        }
    }

    pub async fn try_metrics(&self) -> Result<MetricsSnapshot> {
        let counts = self.backend_metrics_counts().await?;
        Ok(self.build_metrics_snapshot(counts))
    }

    pub async fn metrics(&self) -> MetricsSnapshot {
        self.try_metrics().await.unwrap_or_else(|_| {
            self.build_metrics_snapshot(PgMetricsCounts {
                nodes_total: 0,
                nodes_ready: 0,
                sandboxes_total: 0,
                sandboxes_running: 0,
                sandboxes_hibernated: 0,
                sandboxes_warm_pooled: 0,
                sandbox_types_total: 0,
                active_controllers: 1,
            })
        })
    }

    // ---------------- Internal Helpers ----------------

    /// Loads `(SandboxInstance, Option<NodeRecord>, Option<SandboxProfile>)` in 1 round-trip
    /// (single SQL LEFT JOIN in PG mode; single RwLock read in local mode).
    pub(super) async fn load_sandbox_target(&self, id_or_name: &str) -> Result<PreloadedTarget> {
        if let Some(ref pg) = self.pg {
            return pg.get_active_target(id_or_name).await;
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
        let node = sbx
            .assigned_node
            .as_deref()
            .and_then(|nid| st.nodes.get(nid).cloned());
        let profile = st.profiles.get(&sbx.profile).cloned();
        Ok((sbx, node, profile))
    }

    async fn resolve_running_target(
        self: &Arc<Self>,
        id_or_name: &str,
        preloaded: Option<PreloadedTarget>,
        auto_wake: bool,
        require_linux_exec: bool,
        exclude_node: Option<&str>,
        need_kek: bool,
    ) -> Result<(SandboxInstance, NodeRecord, WorkerTransport, Option<String>)> {
        let (sbx, node_opt, prof_opt) = match preloaded {
            Some(triple) => triple,
            None => self.load_sandbox_target(id_or_name).await?,
        };
        if sbx.state == SandboxState::Running {
            let (node, transport, kek) = self
                .build_active_target(&sbx, node_opt, prof_opt, need_kek)
                .await?;
            if let Some(ex) = exclude_node
                && node.node_id == ex
            {
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is Running on excluded node '{ex}'",
                    sbx.id
                )));
            }
            if require_linux_exec && !node.capabilities.linux_namespaces {
                return Err(OrchError::no_capacity(format!(
                    "sandbox '{}' is Running on non-Linux node '{}' which cannot execute Linux commands",
                    sbx.id, node.node_id
                )));
            }
            return Ok((sbx, node, transport, kek));
        }
        if !auto_wake {
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is {:?} and auto_wake=false",
                sbx.id, sbx.state
            )));
        }
        let (woken, woken_node) = self
            .start_sandbox_with_target(
                &sbx.id,
                StartSandboxRequest {
                    mounts: None,
                    target_node: None,
                    require_linux_exec,
                },
                exclude_node,
                false,
            )
            .await?;
        let (node, transport, kek) = self
            .build_active_target(&woken, woken_node, prof_opt, need_kek)
            .await?;
        Ok((woken, node, transport, kek))
    }

    async fn build_active_target(
        &self,
        sbx: &SandboxInstance,
        preloaded_node: Option<NodeRecord>,
        preloaded_profile: Option<SandboxProfile>,
        need_kek: bool,
    ) -> Result<(NodeRecord, WorkerTransport, Option<String>)> {
        let nid = sbx.assigned_node.as_deref().ok_or_else(|| {
            OrchError::conflict(format!("sandbox '{}' has no assigned worker node", sbx.id))
        })?;
        let node = if let Some(n) = preloaded_node
            && n.node_id == nid
        {
            n
        } else {
            self.backend_get_node(nid)
                .await?
                .ok_or_else(|| OrchError::worker_unavailable(format!("worker '{nid}' not found")))?
        };
        let transport = self.transport_for_node(&node);
        let kek = if need_kek {
            let prof = match preloaded_profile {
                Some(p) if p.name == sbx.profile => p,
                _ => self.get_profile(&sbx.profile).await?,
            };
            self.resolve_kek_from_profile(&prof)?
        } else {
            None
        };
        crate::telemetry::record_span_context(
            Some(&sbx.id),
            Some(&node.node_id),
            Some(sbx.lease_epoch),
        );
        Ok((node, transport, kek))
    }

    pub(super) fn resolve_kek_from_profile(&self, prof: &SandboxProfile) -> Result<Option<String>> {
        // Always propagate KMS errors (e.g. Forbidden for an unconfigured explicit `key_ref`)
        // so named tenant key isolation fails closed even for non-encrypted profiles!
        let resolved = self.kms.resolve_key_b64(prof.key_ref.as_deref())?;
        if !prof.encrypted {
            return match resolved {
                Some(k) => Ok(Some(k.to_string())),
                None => Ok(Some(self.default_keychain_kek_b64.to_string())),
            };
        }
        let k = resolved.ok_or_else(|| {
            OrchError::forbidden(
                "encrypted profile requires controller master KEK (--key-file or RSANDBOX_MASTER_KEY)",
            )
        })?;
        Ok(Some(k.to_string()))
    }

    pub(super) async fn resolve_kek_for_profile(&self, profile_name: &str) -> Result<Option<String>> {
        let prof = self.get_profile(profile_name).await?;
        self.resolve_kek_from_profile(&prof)
    }

    pub(super) fn transport_for_node(&self, node: &NodeRecord) -> WorkerTransport {
        if let Some(ref lw) = self.local_worker
            && lw.cfg.node_id == node.node_id
        {
            return WorkerTransport::InProcess(Arc::clone(lw));
        }
        WorkerTransport::Http {
            rpc_url: node.rpc_url.clone(),
            cluster_token: self.cfg.cluster_token.clone(),
        }
    }

    /// Persists any deferred in-memory state updates, drains local audit logs, and releases HA leases on shutdown.
    pub async fn flush_state(&self) -> Result<()> {
        self.notify_shutdown();
        if let Some(ref pg) = self.pg {
            pg.shutdown().await;
            return Ok(());
        }
        if self.state_dirty.swap(false, Ordering::AcqRel) {
            self.persist_snapshot().await?;
        }
        // Drop the audit sender so the background writer drains queued events and exits immediately.
        *self
            .local_audit_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(handle) = self.local_audit_task.lock().await.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        }
        Ok(())
    }

    /// Hot-path activity update: avoids synchronous `fsync(state.json)` or per-call DB writes,
    /// batching into 500ms flushes in PG mode or debouncing local write locks (< 1s without sync_rev).
    async fn touch_sandbox(&self, sandbox_id: &str, sync_rev: Option<u64>) {
        if let Some(ref pg) = self.pg {
            pg.queue_touch(sandbox_id, sync_rev).await;
            return;
        }
        let now = Utc::now();
        if sync_rev.is_none() {
            let st = self.state.read().await;
            if let Some(s) = st.sandboxes.get(sandbox_id)
                && now - s.last_active_at < ChronoDuration::seconds(1)
            {
                return;
            }
        }
        let mut st = self.state.write().await;
        if let Some(s) = st.sandboxes.get_mut(sandbox_id) {
            s.last_active_at = now;
            if let Some(r) = sync_rev {
                s.sync_revision = Some(r);
                s.updated_at = now;
            }
            self.state_dirty.store(true, Ordering::Release);
        }
    }

    pub(super) fn audit(
        &self,
        kind: &str,
        sandbox_id: Option<&str>,
        node_id: Option<&str>,
        detail: String,
    ) {
        let ev = AuditEvent {
            timestamp: Utc::now(),
            kind: kind.to_string(),
            sandbox_id: sandbox_id.map(str::to_string),
            node_id: node_id.map(str::to_string),
            detail,
        };
        if let Some(ref pg) = self.pg {
            pg.append_audit_async(ev);
            return;
        }
        if let Ok(guard) = self.local_audit_tx.lock()
            && let Some(ref tx) = *guard
        {
            let _ = tx.try_send(ev);
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let store = self.state_store.clone();
            handle.spawn_blocking(move || store.append_event(&ev));
        } else {
            self.state_store.append_event(&ev);
        }
    }

    pub(super) fn next_sandbox_id(&self) -> String {
        let seq = self.id_seq.fetch_add(1, Ordering::Relaxed);
        let mut seed = Vec::new();
        seed.extend_from_slice(&Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        seed.extend_from_slice(&std::process::id().to_le_bytes());
        seed.extend_from_slice(self.controller_id.as_bytes());
        seed.extend_from_slice(&seq.to_le_bytes());
        let h = hex::encode(Sha256::digest(&seed));
        format!("orch_{}", &h[..12])
    }
}

fn is_recoverable_worker_slot_error(e: &OrchError) -> bool {
    match e.code {
        OrchErrorCode::WorkerUnavailable | OrchErrorCode::LeaseFenced => true,
        OrchErrorCode::NotFound => e.message.contains("is not loaded on worker"),
        _ => false,
    }
}

fn validate_idle_ttl_value(secs: u64) -> Result<()> {
    if secs > MAX_IDLE_TTL_SECS {
        return Err(OrchError::bad_request(format!(
            "idle_ttl_secs ({secs}) exceeds maximum allowed value ({MAX_IDLE_TTL_SECS})"
        )));
    }
    Ok(())
}

fn validate_name(name: &str, label: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(OrchError::bad_request(format!(
            "invalid {label} '{name}': must be 1..64 ASCII alphanumeric, '-' or '_'"
        )));
    }
    Ok(())
}

pub(crate) fn validate_env_map(env: &BTreeMap<String, String>) -> Result<()> {
    const MAX_ENV_ENTRIES: usize = 512;
    const MAX_ENV_KEY_BYTES: usize = 256;
    const MAX_ENV_VALUE_BYTES: usize = 64 * 1024;
    if env.len() > MAX_ENV_ENTRIES {
        return Err(OrchError::bad_request(format!(
            "environment map exceeds maximum allowed entries ({MAX_ENV_ENTRIES})"
        )));
    }
    for (k, v) in env {
        if k.is_empty()
            || k.len() > MAX_ENV_KEY_BYTES
            || k.contains('=')
            || k.contains('\0')
            || k.chars().any(|c| c.is_control())
        {
            return Err(OrchError::bad_request(format!(
                "invalid environment variable key '{k}'"
            )));
        }
        if v.len() > MAX_ENV_VALUE_BYTES || v.contains('\0') {
            return Err(OrchError::bad_request(format!(
                "invalid environment variable value for key '{k}'"
            )));
        }
    }
    Ok(())
}

fn validate_worker_endpoint_url(url: &str, field: &str, allow_inprocess: bool) -> Result<()> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control()) {
        return Err(OrchError::bad_request(format!(
            "invalid {field} '{url}'"
        )));
    }
    if allow_inprocess && trimmed == "inprocess://local" {
        return Ok(());
    }
    let uri: axum::http::Uri = trimmed
        .parse()
        .map_err(|e| OrchError::bad_request(format!("invalid {field} '{url}': {e}")))?;
    let scheme = uri.scheme_str().unwrap_or("");
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(OrchError::bad_request(format!(
            "invalid {field} '{url}': scheme must be http or https"
        )));
    }
    if uri.host().is_none_or(str::is_empty) {
        return Err(OrchError::bad_request(format!(
            "invalid {field} '{url}': missing host"
        )));
    }
    Ok(())
}

pub(crate) fn validate_mount_security(
    mounts: &[VolumeMountRequest],
    sandbox_encrypted: bool,
) -> Result<()> {
    let mut seen_names = BTreeSet::new();
    let mut seen_targets = BTreeSet::new();
    let mut seen_rw_sources: Vec<String> = Vec::new();
    for m in mounts {
        validate_name(&m.name, "volume name")?;
        if !seen_names.insert(m.name.clone()) {
            return Err(OrchError::bad_request(format!(
                "duplicate volume name '{}'",
                m.name
            )));
        }
        if matches!(m.kind, VolumeKind::ObjectStoreRo | VolumeKind::ObjectStoreRw) {
            let norm = m.source.trim().trim_matches('/');
            rsandbox::storage::object_store::volume_write::validate_prefix(norm)?;
            if m.kind == VolumeKind::ObjectStoreRw {
                for existing in &seen_rw_sources {
                    if existing == norm || is_nested_mount_target(existing, norm) {
                        return Err(OrchError::bad_request(format!(
                            "overlapping object_store_rw volume sources '{existing}' and '{norm}'"
                        )));
                    }
                }
                seen_rw_sources.push(norm.to_string());
            }
        }
        let target = rsandbox::config::validate_data_mount_target(&m.resolved_target())?;
        if !seen_targets.insert(target.clone()) {
            return Err(OrchError::bad_request(format!(
                "duplicate volume mount target '{target}'"
            )));
        }
        for existing in &seen_targets {
            if existing != &target && is_nested_mount_target(existing, &target) {
                return Err(OrchError::bad_request(format!(
                    "overlapping volume mount targets '{existing}' and '{target}'"
                )));
            }
        }
        if sandbox_encrypted
            && m.kind == VolumeKind::HostPath
            && m.resolved_mode() == MountAccessMode::Rw
            && !m.plaintext
        {
            return Err(OrchError::bad_request(format!(
                "mounting RW host_path '{}' in an --encrypted sandbox requires explicit plaintext=true",
                m.name
            )));
        }
    }
    Ok(())
}
