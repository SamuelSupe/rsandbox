mod local_backend;
mod mcp_exec;
mod reconcile;
pub mod redactor;
mod singleflight;
pub(crate) mod transitions;

use crate::error::{OrchError, OrchErrorCode, Result};
use crate::kms::{KeyProvider, load_or_init_keychain_kek_b64};
use crate::mcp_schema;
use crate::model::{
    ActiveExecInfo, AuditOutcome, AuditListQuery, AuditListResponse, CreateSandboxRequest, CreateSessionRequest,
    DbExecRequest, DbQueryRequest, DbSchemaRequest, ExecRequest, ExecResponse, ExecStreamEvent,
    ForkSandboxRequest, FsDownloadRequest, FsGlobRequest, FsGrepRequest, FsMkdirRequest, FsPatchRequest,
    FsPathRequest, FsReadRequest, FsWriteRequest, ImagePullStreamEvent, KeychainSetRequest,
    LeaseTicketRequest, LeaseTicketResponse, MetricsSnapshot, NetEventsQuery, NodeRecord,
    NodeState, PtyTicketRequest, PtyTicketResponse, PullImageRequest, ReadinessResponse,
    SandboxInstance, SandboxProfile, SandboxState, SandboxType, ServiceInfo, ServiceLogsQuery,
    ServiceLogsResponse, SessionExecRequest, SessionExecResponse, SessionInfo, SessionStreamEvent,
    ShutdownMode, ShutdownSandboxRequest, SnapshotCreateRequest, StartSandboxRequest,
    StartServiceRequest, UpdateSandboxRequest, VolumeKind, VolumeMountRequest,
    WorkerCheckpointRpcRequest, WorkerDbRpcRequest, WorkerExecRpcRequest, WorkerForkRpcRequest,
    WorkerFsDownloadRpcRequest, WorkerFsRpcRequest, WorkerHeartbeatRequest, WorkerHeartbeatResponse, WorkerKeychainRpcRequest,
    WorkerKillExecRpcRequest, WorkerNetEventsRpcRequest, WorkerRegisterRequest,
    WorkerServiceListRpcRequest, WorkerServiceLogsRpcRequest, WorkerServiceStartRpcRequest,
    WorkerServiceStopRpcRequest, WorkerSessionControlRpcRequest, WorkerSessionCreateRpcRequest,
    WorkerSessionExecRpcRequest, WorkerSessionListRpcRequest, WorkerSnapshotRpcRequest,
    WorkerWakeRequest,
};
use crate::pg_store::{MAX_IDLE_TTL_SECS, PgCreateOutcome, PgMetricsCounts, PgStore, PgWakeDecision};
use crate::state::{AuditEvent, ClusterState, StateStore};
use crate::ticket::TicketSigner;
use crate::volume::is_nested_mount_target;
use crate::worker::WorkerEngine;
use crate::worker_client::WorkerTransport;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::stream::{self, StreamExt};
use rsandbox::config::MountAccessMode;
use rsandbox::image::ImageManifest;
use rsandbox::image::oci::{OciPlatform, OciPullOptions, OciPullProgress, OciReference};
use rsandbox::storage::object_store::{
    ObjectStore, build_object_store_with_s3_provider, parse_object_store_config_with_session,
};
use rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH;
use serde_json::Value;
use sha2::{Digest, Sha256};
use singleflight::InFlightWakeGuard;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{
    Mutex as AsyncMutex, OwnedMutexGuard, OwnedSemaphorePermit, RwLock, Semaphore, broadcast, mpsc,
    watch,
};
use zeroize::Zeroizing;

macro_rules! ensure_bad {
    ($cond:expr, $($arg:tt)+) => {
        if !($cond) { return Err(OrchError::bad_request(format!($($arg)+))); }
    };
}

macro_rules! sandbox_rpc {
    ($self:expr, $id:expr, $wake:expr, $linux:expr, $ro:expr, [$($cap:ident),*], |$sbx:ident, $tr:ident, $rsbx:ident, $kek:ident| $call:expr) => {
        $self
            .run_sandbox_rpc_with_recovery($id, None, $wake, $linux, $ro, move |$sbx, _, $tr, $rsbx, $kek| {
                $(let $cap = $cap.clone();)*
                async move { Ok(($call.await?, None)) }
            })
            .await
    };
}

pub(super) fn lock_sync<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn take_or_clone<T: Clone>(slot: &mut Option<T>, single_use: bool) -> Option<T> {
    if single_use { slot.take() } else { slot.clone() }
}

fn idempotency_hash(key: Option<&str>, payload: &impl serde::Serialize) -> Result<String> {
    Ok(if key.is_some() { hex::encode(Sha256::digest(serde_json::to_vec(payload)?)) } else { String::new() })
}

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
    pub max_running_sandboxes: Option<usize>,
    pub default_idle_ttl_secs: Option<u64>,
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
    pub(crate) fn set_target(&self, target: McpCancelTarget) { *lock_sync(&self.active_target) = Some(target); }
    pub(crate) fn is_cancelled(&self) -> bool { *self.cancel_rx.borrow() }
    pub(crate) fn try_claim_kill_dispatch(&self) -> bool { !self.kill_dispatched.swap(true, Ordering::AcqRel) }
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
        if self.key.is_empty() { return; }
        let mut map = lock_sync(&self.ctrl.mcp_in_flight);
        if let Some(entries) = map.get_mut(&self.key) {
            entries.retain(|e| e.seq != self.seq);
            if entries.is_empty() { map.remove(&self.key); }
        }
    }
}

const MAX_PENDING_MCP_CANCELS: usize = 4096;
const PENDING_MCP_CANCEL_TTL: Duration = Duration::from_secs(30);

fn mcp_in_flight_key(session_id: Option<&str>, pinned_sandbox_id: Option<&str>, request_id: &Value) -> String {
    let id_part = match request_id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        _ => "other".to_string(),
    };
    format!("{}::{}::{id_part}", session_id.unwrap_or("-"), pinned_sandbox_id.unwrap_or("*"))
}

fn offline_app_ctx(home_dir: PathBuf) -> rsandbox::config::AppContext {
    rsandbox::config::AppContext { home_dir, sync_mode: rsandbox::config::SyncMode::Off, object_store_cfg: None, master_kek: None }
}

fn build_node_record(req: WorkerRegisterRequest, prev: Option<&NodeRecord>, now: DateTime<Utc>) -> NodeRecord {
    let cordoned = prev.is_some_and(|n| n.cordoned || n.state == NodeState::Draining);
    NodeRecord {
        node_id: req.node_id, rpc_url: req.rpc_url, direct_url: req.direct_url,
        state: if cordoned { NodeState::Draining } else { NodeState::Ready },
        cordoned,
        capabilities: req.capabilities, max_sandboxes: req.max_sandboxes.max(1),
        active_sandboxes: prev.map_or(0, |n| n.active_sandboxes), cache_used_bytes: 0,
        cache_budget_bytes: req.cache_budget_bytes, labels: req.labels, images: req.images,
        image_digests: req.image_digests, cached_sandboxes: Vec::new(), cached_datasets: Vec::new(),
        registered_at: prev.map_or(now, |n| n.registered_at), last_heartbeat_at: now,
    }
}

fn local_worker_register_req(lw: &WorkerEngine, direct_url: Option<String>, images: Vec<String>, image_digests: BTreeMap<String, String>) -> WorkerRegisterRequest {
    WorkerRegisterRequest {
        node_id: lw.cfg.node_id.clone(), rpc_url: "inprocess://local".to_string(), direct_url,
        capabilities: lw.capabilities.clone(), max_sandboxes: lw.cfg.max_sandboxes,
        cache_budget_bytes: lw.cfg.cache_budget_bytes, labels: lw.cfg.labels.clone(), images, image_digests,
    }
}

fn check_profile_refs<'a>(
    name: &str,
    types: impl IntoIterator<Item = &'a SandboxType>,
    sbxs: impl IntoIterator<Item = &'a SandboxInstance>,
) -> Result<()> {
    let ref_types: Vec<&str> = types.into_iter().filter(|t| t.profile == name).map(|t| t.name.as_str()).collect();
    if !ref_types.is_empty() {
        return Err(OrchError::conflict(format!("profile '{name}' is referenced by sandbox type(s): {}", ref_types.join(", "))));
    }
    let active = sbxs.into_iter().filter(|s| s.state != SandboxState::Terminated && s.profile == name).count();
    if active > 0 {
        return Err(OrchError::conflict(format!("profile '{name}' is still referenced by {active} active sandbox(es)")));
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct AuthTokenSnapshot {
    pub api_token: Option<Zeroizing<String>>,
    pub mcp_token: Option<Zeroizing<String>>,
}

/// Live-refreshable management & MCP Bearer token store (zeroized on replacement/drop).
pub struct LiveAuthTokens {
    inner: std::sync::RwLock<AuthTokenSnapshot>,
}

impl LiveAuthTokens {
    pub fn new(api_token: Option<String>, mcp_token: Option<String>) -> Self {
        Self {
            inner: std::sync::RwLock::new(AuthTokenSnapshot {
                api_token: api_token.map(Zeroizing::new),
                mcp_token: mcp_token.map(Zeroizing::new),
            }),
        }
    }

    pub fn snapshot(&self) -> AuthTokenSnapshot {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn update(&self, api_token: Option<String>, mcp_token: Option<String>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = AuthTokenSnapshot {
            api_token: api_token.map(Zeroizing::new),
            mcp_token: mcp_token.map(Zeroizing::new),
        };
    }
}

/// Optional Vault & dynamic credential providers attached to `ControllerEngine`.
#[derive(Default)]
pub struct ControllerVaultOptions {
    pub secret_resolver: Option<Arc<rsandbox::secret::SecretResolver>>,
    pub oci_allowed_prefixes: Vec<String>,
    pub s3_session_token: Option<String>,
    pub s3_creds_provider: Option<rsandbox::config::S3CredentialsProvider>,
    pub pg_dsn_provider: Option<Arc<crate::pg_store::PgDsnProvider>>,
    pub external_default_keychain_kek_b64: Option<Zeroizing<String>>,
    pub live_auth: Option<Arc<LiveAuthTokens>>,
    pub oidc: Option<Arc<crate::oidc::OidcManager>>,
}

/// Central Control Plane orchestrating single-node (`standalone`) and multi-node clusters.
pub struct ControllerEngine {
    pub cfg: ControllerConfig,
    pub live_auth: Arc<LiveAuthTokens>,
    pub oidc: Option<Arc<crate::oidc::OidcManager>>,
    pub secret_resolver: Option<Arc<rsandbox::secret::SecretResolver>>,
    oci_allowed_prefixes: Vec<String>,
    pub controller_id: String,
    pub(super) pg: Option<Arc<PgStore>>,
    pub(super) store_backend: Option<Arc<dyn ObjectStore>>,
    pub(super) state_store: StateStore,
    pub(super) state: RwLock<ClusterState>,
    pub(super) persist_lock: AsyncMutex<()>,
    pub(super) persist_epoch: AtomicU64,
    pub(super) persisted_epoch: AtomicU64,
    local_audit_tx: std::sync::Mutex<Option<mpsc::Sender<AuditEvent>>>,
    local_audit_task: AsyncMutex<Option<tokio::task::JoinHandle<()>>>,
    kms: Arc<dyn KeyProvider>,
    default_keychain_kek_b64: Zeroizing<String>,
    pub ticket_signer: TicketSigner,
    pub(super) local_worker: Option<Arc<WorkerEngine>>,
    pub(super) in_flight_wakes: std::sync::Mutex<HashMap<String, watch::Receiver<Option<WakeOutcome>>>>,
    pub(super) image_digest_cache: std::sync::Mutex<HashMap<String, (Option<String>, Instant)>>,
    pub(super) last_ha_tick: AsyncMutex<Option<Instant>>,
    pub(super) last_local_hb: AsyncMutex<Option<Instant>>,
    mcp_notify_tx: broadcast::Sender<String>,
    mcp_progress_tx: broadcast::Sender<McpProgressEvent>,
    mcp_in_flight: std::sync::Mutex<HashMap<String, Vec<InFlightMcpEntry>>>,
    pending_mcp_cancels: std::sync::Mutex<HashMap<String, Instant>>,
    pub(super) redactor_cache: redactor::RedactorCache,
    mcp_sse_semaphore: Arc<Semaphore>,
    image_pull_semaphore: Arc<Semaphore>,
    image_pull_locks: AsyncMutex<HashMap<String, std::sync::Weak<AsyncMutex<()>>>>,
    image_list_cache: AsyncMutex<Option<(Vec<ImageManifest>, Instant)>>,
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
    #[allow(clippy::too_many_arguments)]
    fn assemble(
        cfg: ControllerConfig, live_auth: Arc<LiveAuthTokens>, oidc: Option<Arc<crate::oidc::OidcManager>>,
        secret_resolver: Option<Arc<rsandbox::secret::SecretResolver>>, oci_allowed_prefixes: Vec<String>,
        controller_id: String, pg: Option<Arc<PgStore>>,
        store_backend: Option<Arc<dyn ObjectStore>>, state_store: StateStore, initial_state: ClusterState,
        local_audit: (Option<mpsc::Sender<AuditEvent>>, Option<tokio::task::JoinHandle<()>>),
        kms: Arc<dyn KeyProvider>, default_keychain_kek_b64: Zeroizing<String>,
        local_worker: Option<Arc<WorkerEngine>>,
        mcp_notify_tx: broadcast::Sender<String>, mcp_progress_tx: broadcast::Sender<McpProgressEvent>,
    ) -> Arc<Self> {
        let ticket_signer = TicketSigner::new(&cfg.cluster_token);
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            cfg, live_auth, oidc, secret_resolver, oci_allowed_prefixes,
            controller_id, pg, store_backend, state_store, state: RwLock::new(initial_state),
            persist_lock: AsyncMutex::new(()), persist_epoch: AtomicU64::new(0), persisted_epoch: AtomicU64::new(0),
            local_audit_tx: std::sync::Mutex::new(local_audit.0), local_audit_task: AsyncMutex::new(local_audit.1),
            kms, default_keychain_kek_b64, ticket_signer, local_worker,
            in_flight_wakes: std::sync::Mutex::new(HashMap::new()),
            image_digest_cache: std::sync::Mutex::new(HashMap::new()),
            last_ha_tick: AsyncMutex::new(None), last_local_hb: AsyncMutex::new(None),
            mcp_notify_tx, mcp_progress_tx,
            mcp_in_flight: std::sync::Mutex::new(HashMap::new()),
            pending_mcp_cancels: std::sync::Mutex::new(HashMap::new()),
            redactor_cache: redactor::RedactorCache::default(),
            mcp_sse_semaphore: Arc::new(Semaphore::new(1024)), image_pull_semaphore: Arc::new(Semaphore::new(2)),
            image_pull_locks: AsyncMutex::new(HashMap::new()), image_list_cache: AsyncMutex::new(None),
            shutdown_tx, state_dirty: AtomicBool::new(false), id_seq: AtomicU64::new(1),
            metric_singleflight_coalesced: AtomicU64::new(0), metric_warm_pool_claims: AtomicU64::new(0),
            metric_auto_hibernations: AtomicU64::new(0), metric_mcp_tool_calls: AtomicU64::new(0),
            metric_mcp_tool_errors: AtomicU64::new(0), metric_rate_limited: AtomicU64::new(0),
            metrics_enabled: AtomicBool::new(crate::telemetry::is_metrics_enabled()),
        })
    }

    pub fn new(cfg: ControllerConfig, kms: Arc<dyn KeyProvider>, local_worker: Option<Arc<WorkerEngine>>) -> Result<Arc<Self>> {
        Self::new_with_options(cfg, kms, local_worker, ControllerVaultOptions::default())
    }

    pub fn new_with_options(
        cfg: ControllerConfig, kms: Arc<dyn KeyProvider>, local_worker: Option<Arc<WorkerEngine>>, opts: ControllerVaultOptions,
    ) -> Result<Arc<Self>> {
        ensure_bad!(cfg.database_url.is_none() && opts.pg_dsn_provider.is_none(), "PostgreSQL HA mode requires ControllerEngine::new_async");
        let store_backend = Self::build_store_backend(&cfg, opts.s3_session_token.clone(), opts.s3_creds_provider.clone())?;
        let controller_id = Self::resolve_controller_id(&cfg);
        let state_store = StateStore::new(&cfg.state_dir)?;
        let mut loaded = state_store.load()?;

        if let Some(ref lw) = local_worker {
            let (images, digests) = lw.scan_local_images_sync();
            let req = local_worker_register_req(lw, cfg.standalone_direct_url.clone(), images, digests);
            loaded.nodes.insert(lw.cfg.node_id.clone(), build_node_record(req, None, Utc::now()));
            state_store.save(&loaded)?;
        }

        let default_kek = match opts.external_default_keychain_kek_b64 {
            Some(ext) => ext,
            None => load_or_init_keychain_kek_b64(&cfg.state_dir.join(".keychain_master.key"))?,
        };
        let live_auth = opts.live_auth.unwrap_or_else(|| Arc::new(LiveAuthTokens::new(cfg.api_token.clone(), cfg.mcp_token.clone())));
        let local_audit = Self::maybe_spawn_local_audit(&state_store);
        Ok(Self::assemble(
            cfg, live_auth, opts.oidc, opts.secret_resolver, opts.oci_allowed_prefixes,
            controller_id, None, store_backend, state_store, loaded, local_audit, kms,
            default_kek, local_worker, broadcast::channel(64).0, broadcast::channel(256).0,
        ))
    }

    pub fn is_auth_required(&self) -> bool {
        self.live_auth.snapshot().api_token.is_some() || self.oidc.is_some()
    }

    pub fn local_state(&self) -> &RwLock<ClusterState> { &self.state }

    pub async fn new_async(cfg: ControllerConfig, kms: Arc<dyn KeyProvider>, local_worker: Option<Arc<WorkerEngine>>) -> Result<Arc<Self>> {
        Self::new_async_with_options(cfg, kms, local_worker, ControllerVaultOptions::default()).await
    }

    pub async fn new_async_with_options(
        cfg: ControllerConfig, kms: Arc<dyn KeyProvider>, local_worker: Option<Arc<WorkerEngine>>, opts: ControllerVaultOptions,
    ) -> Result<Arc<Self>> {
        let dsn_provider = match (opts.pg_dsn_provider.clone(), cfg.database_url.as_ref()) {
            (Some(p), _) => p,
            (None, Some(db_url)) => Arc::new(crate::pg_store::PgDsnProvider::static_url(db_url.clone())),
            (None, None) => return Self::new_with_options(cfg, kms, local_worker, opts),
        };
        let store_backend = Self::build_store_backend(&cfg, opts.s3_session_token.clone(), opts.s3_creds_provider.clone())?;
        let controller_id = Self::resolve_controller_id(&cfg);
        let state_store = StateStore::new(&cfg.state_dir)?;
        let kms_for_init = Arc::clone(&kms);
        let explicit_kek = tokio::task::spawn_blocking(move || kms_for_init.resolve_key_b64(None))
            .await
            .map_err(|e| OrchError::internal(format!("KMS init task failed: {e}")))??;
        let (mcp_notify_tx, _) = broadcast::channel(64);
        let (mcp_progress_tx, _) = broadcast::channel(256);

        let (pg_store, shared_kek) = PgStore::connect_and_init_with_provider(
            dsn_provider, cfg.db_max_connections.max(2), controller_id.clone(), cfg.standalone_direct_url.clone(),
            cfg.controller_lease_ttl_secs.max(2), &cfg.cluster_token,
            explicit_kek.as_deref().map(String::as_str), None,
            opts.external_default_keychain_kek_b64.as_deref().map(String::as_str),
            mcp_notify_tx.clone(),
        ).await?;

        if let Some(ref lw) = local_worker {
            let (images, digests) = lw.scan_local_images_async().await;
            pg_store.register_node(local_worker_register_req(lw, cfg.standalone_direct_url.clone(), images, digests)).await?;
        }

        let live_auth = opts.live_auth.unwrap_or_else(|| Arc::new(LiveAuthTokens::new(cfg.api_token.clone(), cfg.mcp_token.clone())));
        if let Some(ref oidc) = opts.oidc {
            if let Ok(revoked) = pg_store.list_revoked_oidc_sessions().await {
                oidc.load_revoked_sids(revoked);
            }
            let oidc_bg = Arc::clone(oidc);
            let pg_bg = Arc::clone(&pg_store);
            let mut bus_rx = pg_store.subscribe_bus();
            let ctrl_arc = Self::assemble(
                cfg, live_auth, opts.oidc, opts.secret_resolver, opts.oci_allowed_prefixes,
                controller_id, Some(pg_store), store_backend, state_store, ClusterState::default(),
                (None, None), kms, Zeroizing::new(shared_kek), local_worker, mcp_notify_tx, mcp_progress_tx,
            );
            let mut sd_rx = ctrl_arc.subscribe_shutdown();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = sd_rx.changed() => if *sd_rx.borrow() { break; },
                        ev = bus_rx.recv() => match ev {
                            Ok(crate::pg_store::PgBusEvent::OidcSessionRevoked { sid, exp_unix, .. }) => {
                                oidc_bg.revoke_session(&sid, exp_unix);
                            }
                            Ok(crate::pg_store::PgBusEvent::ListenReconnected { .. })
                            | Err(broadcast::error::RecvError::Lagged(_)) => {
                                match pg_bg.list_revoked_oidc_sessions().await {
                                    Ok(revoked) => oidc_bg.load_revoked_sids(revoked),
                                    Err(e) => tracing::warn!(error = %e, "failed reloading revoked OIDC sessions after PG bus reconnect/lag"),
                                }
                            }
                            Ok(_) => {}
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            });
            return Ok(ctrl_arc);
        }

        Ok(Self::assemble(
            cfg, live_auth, opts.oidc, opts.secret_resolver, opts.oci_allowed_prefixes,
            controller_id, Some(pg_store), store_backend, state_store, ClusterState::default(),
            (None, None), kms, Zeroizing::new(shared_kek), local_worker, mcp_notify_tx, mcp_progress_tx,
        ))
    }

    fn maybe_spawn_local_audit(state_store: &StateStore) -> (Option<mpsc::Sender<AuditEvent>>, Option<tokio::task::JoinHandle<()>>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return (None, None) };
        let (tx, mut rx) = mpsc::channel::<AuditEvent>(1024);
        let store = state_store.clone();
        let task = handle.spawn(async move {
            let mut lines = Vec::with_capacity(64);
            while let Some(first) = rx.recv().await {
                lines.clear();
                if let Ok(line) = serde_json::to_string(&first) { lines.push(line); }
                while lines.len() < 64 {
                    match rx.try_recv() {
                        Ok(ev) => { if let Ok(line) = serde_json::to_string(&ev) { lines.push(line); } }
                        Err(_) => break,
                    }
                }
                if !lines.is_empty() {
                    let (batch, st) = (std::mem::take(&mut lines), store.clone());
                    let _ = tokio::task::spawn_blocking(move || st.append_events_lines(&batch)).await;
                }
            }
        });
        (Some(tx), Some(task))
    }

    fn build_store_backend(
        cfg: &ControllerConfig,
        s3_session_token: Option<String>,
        s3_creds_provider: Option<rsandbox::config::S3CredentialsProvider>,
    ) -> Result<Option<Arc<dyn ObjectStore>>> {
        cfg.store_url.as_ref().map(|url| {
            let (mut ak, mut sk, mut st) = (
                cfg.s3_access_key.clone(),
                cfg.s3_secret_key.clone(),
                s3_session_token,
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
                url, cfg.s3_endpoint.clone(), cfg.s3_region.clone(),
                ak, sk, st, cfg.s3_path_style,
            )?;
            Ok(Arc::from(build_object_store_with_s3_provider(&parsed, s3_creds_provider)?))
        }).transpose()
    }

    fn resolve_controller_id(cfg: &ControllerConfig) -> String {
        if let Some(cid) = cfg.controller_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return cid.to_string();
        }
        let rnd = rsandbox::crypto::random_token_hex(4).unwrap_or_else(|_| "0000".to_string());
        format!("ctrl-{}-{rnd}", std::process::id())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_sandbox_instance(
        id: String, name: Option<String>, profile: &SandboxProfile, sandbox_type: Option<String>,
        idle_ttl_secs: u64, mounts: Vec<VolumeMountRequest>, env: BTreeMap<String, String>,
        node_selector: BTreeMap<String, String>,
    ) -> SandboxInstance {
        let now = Utc::now();
        SandboxInstance {
            pending_shutdown: None, shutdown_generation: 0, is_warm_provisioning: false, fork_pending_hibernate: false, requires_versioned_blobs: false, profile_updated_at: Some(profile.updated_at),
            image_digest: None, id, name, profile: profile.name.clone(), sandbox_type, state: SandboxState::Created,
            rsandbox_id: None, assigned_node: None, last_node: None, lease_epoch: 0, sync_revision: None,
            encrypted: profile.encrypted, sync_strategy: profile.sync_strategy, idle_ttl_secs, mounts, env,
            node_selector, created_at: now, updated_at: now, last_active_at: now, last_error: None,
            forked_from: None, forked_from_snapshot: None, has_vault_keychain: false,
        }
    }

    pub async fn readiness(&self) -> Result<ReadinessResponse> {
        let (is_reconcile_leader, active_controllers) = match &self.pg {
            Some(pg) => pg.check_ready().await?,
            None => (true, 1),
        };
        Ok(ReadinessResponse {
            ok: true, ha_mode: self.ha_mode_str().to_string(), controller_id: self.controller_id.clone(),
            is_reconcile_leader, active_controllers,
        })
    }

    pub fn local_worker(&self) -> Option<&Arc<WorkerEngine>> { self.local_worker.as_ref() }
    pub fn set_metrics_enabled(&self, enabled: bool) { self.metrics_enabled.store(enabled, Ordering::Relaxed); }
    pub fn metrics_enabled(&self) -> bool { self.metrics_enabled.load(Ordering::Relaxed) }
    pub fn store_configured(&self) -> bool { self.store_backend.is_some() }
    pub fn ha_mode_str(&self) -> &'static str { if self.pg.is_some() { "postgres_active_active" } else { "local" } }
    pub fn pg_pool_stats(&self) -> Option<(usize, usize, usize)> { self.pg.as_ref().map(|pg| pg.pool_stats()) }
    pub fn subscribe_mcp_changes(&self) -> broadcast::Receiver<String> { self.mcp_notify_tx.subscribe() }
    pub fn subscribe_mcp_progress(&self) -> broadcast::Receiver<McpProgressEvent> { self.mcp_progress_tx.subscribe() }
    pub(crate) fn emit_mcp_progress(&self, ev: McpProgressEvent) { let _ = self.mcp_progress_tx.send(ev); }
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> { self.shutdown_tx.subscribe() }

    pub async fn list_audit_events(&self, query: AuditListQuery) -> Result<AuditListResponse> {
        if let Some(ref pg) = self.pg { return pg.list_audit_events(&query).await; }
        let (store, ctrl_id) = (self.state_store.clone(), self.controller_id.clone());
        tokio::task::spawn_blocking(move || store.list_audit_events(&query, &ctrl_id))
            .await
            .map_err(|e| OrchError::internal(format!("audit log task panicked: {e}")))?
    }

    pub(crate) fn register_mcp_in_flight(
        self: &Arc<Self>, session_id: Option<&str>, pinned_sandbox_id: Option<&str>,
        request_id: &Value, progress_token: Option<Value>,
    ) -> (McpCallContext, McpInFlightGuard) {
        let seq = self.id_seq.fetch_add(1, Ordering::Relaxed);
        let active_target = Arc::new(std::sync::Mutex::new(None));
        let kill_dispatched = Arc::new(AtomicBool::new(false));
        // Sessionless requests (no `Mcp-Session-Id`) do not share `mcp_in_flight` or
        // `pending_mcp_cancels` keys, preventing cross-client cancellation collisions.
        let Some(sid) = session_id else {
            let (_cancel_tx, cancel_rx) = watch::channel(false);
            return (
                McpCallContext { session_id: None, progress_token: None, cancel_rx, active_target, kill_dispatched },
                McpInFlightGuard { ctrl: Arc::clone(self), key: String::new(), seq },
            );
        };
        let key = mcp_in_flight_key(Some(sid), pinned_sandbox_id, request_id);
        let pre_cancelled = lock_sync(&self.pending_mcp_cancels)
            .remove(&key)
            .is_some_and(|ts| ts.elapsed() <= PENDING_MCP_CANCEL_TTL);
        let (cancel_tx, cancel_rx) = watch::channel(pre_cancelled);
        lock_sync(&self.mcp_in_flight).entry(key.clone()).or_default().push(InFlightMcpEntry {
            seq, cancel_tx, active_target: Arc::clone(&active_target), kill_dispatched: Arc::clone(&kill_dispatched),
        });
        (
            McpCallContext { session_id: Some(sid.to_string()), progress_token, cancel_rx, active_target, kill_dispatched },
            McpInFlightGuard { ctrl: Arc::clone(self), key, seq },
        )
    }

    pub(crate) fn cancel_mcp_in_flight(
        self: &Arc<Self>, session_id: Option<&str>, pinned_sandbox_id: Option<&str>, request_id: &Value,
    ) -> bool {
        let Some(sid) = session_id else {
            return false;
        };
        let key = mcp_in_flight_key(Some(sid), pinned_sandbox_id, request_id);
        let targets: Vec<McpCancelTarget> = {
            let map = lock_sync(&self.mcp_in_flight);
            let Some(entries) = map.get(&key) else {
                drop(map);
                let mut pending = lock_sync(&self.pending_mcp_cancels);
                let now = Instant::now();
                if pending.len() >= MAX_PENDING_MCP_CANCELS {
                    pending.retain(|_, ts| now.duration_since(*ts) <= PENDING_MCP_CANCEL_TTL);
                }
                if pending.len() < MAX_PENDING_MCP_CANCELS { pending.insert(key, now); }
                return false;
            };
            entries.iter().filter_map(|e| {
                let _ = e.cancel_tx.send(true);
                let target = lock_sync(&e.active_target).clone()?;
                (!e.kill_dispatched.swap(true, Ordering::AcqRel)).then_some(target)
            }).collect()
        };
        for target in targets {
            let ctrl = Arc::clone(self);
            crate::telemetry::spawn_traced(async move {
                match target {
                    McpCancelTarget::Exec { sandbox_id, exec_id } => { let _ = ctrl.kill_exec(&sandbox_id, &exec_id).await; }
                    McpCancelTarget::Session { sandbox_id, session_id } => { let _ = ctrl.session_interrupt(&sandbox_id, &session_id).await; }
                }
            });
        }
        true
    }

    pub(crate) fn try_acquire_sse_permit(&self) -> Result<OwnedSemaphorePermit> {
        Arc::clone(&self.mcp_sse_semaphore)
            .try_acquire_owned()
            .map_err(|_| OrchError::too_many_requests("maximum concurrent MCP SSE stream limit reached; retry later"))
    }

    pub fn notify_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        for entries in lock_sync(&self.mcp_in_flight).values() {
            for e in entries { let _ = e.cancel_tx.send(true); }
        }
    }

    pub async fn get_sandbox_type_binding(&self, id_or_name: &str) -> Result<(String, Option<String>)> {
        let sbx = self.get_sandbox(id_or_name).await?;
        Ok((sbx.id, sbx.sandbox_type))
    }

    // ---------------- Image Management ----------------

    pub async fn list_images(&self) -> Result<Vec<ImageManifest>> {
        const TTL: Duration = Duration::from_secs(5);
        const MAX_LISTED: usize = 1024;
        if let Some((ref cached, ts)) = *self.image_list_cache.lock().await && ts.elapsed() < TTL {
            return Ok(cached.clone());
        }
        let (store, local_home) = (self.store_backend.clone(), self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone()));
        let manifests = tokio::task::spawn_blocking(move || -> Result<Vec<ImageManifest>> {
            let mut by_name: BTreeMap<String, ImageManifest> = BTreeMap::new();
            if let Some(ref st) = store {
                let names: Vec<String> = st.list_prefixes("images/", "/")?.into_iter()
                    .filter_map(|p| {
                        let name = p.strip_prefix("images/")?.trim_end_matches('/');
                        rsandbox::image::validate_identifier(name, "image").ok().map(|()| name.to_string())
                    })
                    .take(MAX_LISTED)
                    .collect();
                let fetched = std::sync::Mutex::new(Vec::with_capacity(names.len()));
                rsandbox::storage::object_store::sync::run_parallel_items_bounded(&names, 4, |name| -> Result<()> {
                    if let Some(raw) = st.get(&format!("images/{name}/manifest.json"))?
                        && let Ok(m) = serde_json::from_slice::<ImageManifest>(&raw)
                        && m.name == *name
                    {
                        lock_sync(&fetched).push((name.clone(), m));
                    }
                    Ok(())
                })?;
                by_name.extend(fetched.into_inner().unwrap_or_else(|e| e.into_inner()));
            }
            if let Some(home_dir) = local_home {
                for m in rsandbox::image::ImageManager::list(&offline_app_ctx(home_dir))? {
                    if by_name.len() >= MAX_LISTED && !by_name.contains_key(&m.name) { break; }
                    by_name.entry(m.name.clone()).or_insert(m);
                }
            }
            Ok(by_name.into_values().collect())
        })
        .await
        .map_err(|e| OrchError::internal(format!("image list task failed: {e}")))??;

        *self.image_list_cache.lock().await = Some((manifests.clone(), Instant::now()));
        Ok(manifests)
    }

    async fn image_pull_lock_for(&self, image_name: &str) -> Arc<AsyncMutex<()>> {
        let mut locks = self.image_pull_locks.lock().await;
        locks.retain(|_, w| w.strong_count() > 0);
        if let Some(existing) = locks.get(image_name).and_then(std::sync::Weak::upgrade) { return existing; }
        let fresh = Arc::new(AsyncMutex::new(()));
        locks.insert(image_name.to_string(), Arc::downgrade(&fresh));
        fresh
    }

    async fn resolve_oci_secret_field(&self, raw: Option<String>, field_name: &str) -> Result<Option<Zeroizing<String>>> {
        let Some(val) = raw else { return Ok(None); };
        if rsandbox::secret::is_file_ref_str(&val) {
            return Err(OrchError::forbidden(format!(
                "file:// secret references are forbidden in PullImageRequest.{field_name}"
            )));
        }
        if rsandbox::secret::is_vault_ref_str(&val) {
            let resolver = self.secret_resolver.as_ref().cloned().ok_or_else(|| {
                OrchError::forbidden(format!(
                    "Vault reference in PullImageRequest.{field_name} denied: Vault resolver is not configured on controller"
                ))
            })?;
            let allowed = self.oci_allowed_prefixes.clone();
            let resolved = tokio::task::spawn_blocking(move || {
                resolver
                    .resolve_vault_ref_checked(&val, &allowed, "OCI image pull credentials")
                    .map_err(OrchError::from)
            })
            .await
            .map_err(|e| OrchError::internal(format!("OCI Vault secret task failed: {e}")))??;
            return Ok(Some(resolved));
        }
        Ok(Some(Zeroizing::new(val)))
    }

    async fn prepare_image_pull(&self, req: PullImageRequest) -> Result<(Option<PathBuf>, String, OciPullOptions)> {
        let local_home = self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone());
        ensure_bad!(
            local_home.is_some() || self.store_backend.is_some(),
            "multi-node controller image pull requires --store-url so workers can hydrate the published image"
        );
        let max_unpacked_bytes = match req.max_unpacked_mb {
            Some(0) => return Err(OrchError::bad_request("max_unpacked_mb must be greater than 0")),
            Some(mb) => mb.checked_mul(1024 * 1024).ok_or_else(|| OrchError::bad_request("max_unpacked_mb overflow"))?,
            None => rsandbox::image::import::DEFAULT_OCI_MAX_UNPACKED_BYTES,
        };
        let parsed_ref = OciReference::parse(&req.reference)?;
        let target_name = req.name.clone().unwrap_or_else(|| rsandbox::image::oci::derive_local_image_name(&parsed_ref));
        rsandbox::image::validate_identifier(&target_name, "image name")?;
        if let Some(ref plat) = req.platform { let _ = OciPlatform::parse(plat)?; }
        let username = self.resolve_oci_secret_field(req.username, "username").await?.map(|z| z.to_string());
        let password = self.resolve_oci_secret_field(req.password, "password").await?;
        let registry_token = self.resolve_oci_secret_field(req.registry_token, "registry_token").await?;
        let opts = OciPullOptions {
            reference: req.reference, name: req.name, platform: req.platform, username,
            password, registry_token,
            auth_file: None, use_docker_config: false, insecure_http: req.insecure_http, max_unpacked_bytes,
            use_blob_cache: req.use_blob_cache, force: req.force,
            shared_blob_cache_dir: local_home.is_none().then(|| self.cfg.state_dir.join("oci-blobs").join("sha256")),
            pull_timeout: None,
        };
        Ok((local_home, target_name, opts))
    }

    fn run_blocking_oci_pull(
        local_worker_home: Option<PathBuf>, staging_parent: PathBuf, opts: OciPullOptions,
        store: Option<Arc<dyn ObjectStore>>, progress_tx: Option<mpsc::Sender<ImagePullStreamEvent>>,
        _hold_image_lock: OwnedMutexGuard<()>, _hold_permit: OwnedSemaphorePermit,
    ) -> Result<ImageManifest> {
        let _ephemeral;
        let home_dir = match local_worker_home {
            Some(h) => { _ephemeral = None; h }
            None => {
                std::fs::create_dir_all(&staging_parent)?;
                let tmp = tempfile::Builder::new().prefix(".pull_").tempdir_in(&staging_parent)?;
                let p = tmp.path().to_path_buf();
                _ephemeral = Some(tmp);
                p
            }
        };
        let ctx = offline_app_ctx(home_dir);
        match progress_tx {
            None => rsandbox::image::oci::pull_oci_image(&ctx, &opts, store.as_deref()).map_err(OrchError::from),
            Some(tx) => {
                let cb = |p: OciPullProgress| {
                    let ev = match p {
                        OciPullProgress::Resolving { reference, local_name, platform } => ImagePullStreamEvent::Resolving { reference, local_name, platform },
                        OciPullProgress::ManifestResolved { digest, layer_count, cached_layers, to_download_layers } => ImagePullStreamEvent::ManifestResolved { digest, layer_count, cached_layers, to_download_layers },
                        OciPullProgress::Layer { index, total, digest, status } => ImagePullStreamEvent::Layer { index, total, digest, status },
                        OciPullProgress::Publishing { local_name, file_count, total_bytes } => ImagePullStreamEvent::Publishing { local_name, file_count, total_bytes },
                    };
                    let _ = tx.blocking_send(ev);
                };
                rsandbox::image::oci::pull_oci_image_with_progress(&ctx, &opts, store.as_deref(), Some(&cb)).map_err(OrchError::from)
            }
        }
    }

    async fn refresh_image_caches(&self, image_name: &str) {
        self.invalidate_image_digest_cache(image_name);
        *self.image_list_cache.lock().await = None;
        if let Some(ref lw) = self.local_worker {
            let hb = lw.snapshot_heartbeat_request().await;
            let _ = self.heartbeat_node(hb).await;
        }
    }

    async fn finish_image_pull(&self, manifest: &ImageManifest) {
        self.refresh_image_caches(&manifest.name).await;
        self.audit("image.pull", None, None, format!("image={} source={} digest={}", manifest.name, manifest.source, manifest.digest.as_deref().unwrap_or("none")));
    }

    pub async fn pull_image(&self, req: PullImageRequest) -> Result<ImageManifest> {
        let (local_home, target_name, opts) = self.prepare_image_pull(req).await?;
        let guard = self.image_pull_lock_for(&target_name).await.lock_owned().await;
        let permit = self.image_pull_semaphore.clone().acquire_owned().await
            .map_err(|_| OrchError::internal("image pull semaphore closed"))?;
        let (staging, store) = (self.cfg.state_dir.join("oci-staging"), self.store_backend.clone());
        let manifest = tokio::task::spawn_blocking(move || Self::run_blocking_oci_pull(local_home, staging, opts, store, None, guard, permit))
            .await
            .map_err(|e| OrchError::internal(format!("image pull task failed: {e}")))??;
        self.finish_image_pull(&manifest).await;
        Ok(manifest)
    }

    pub async fn pull_image_stream(self: &Arc<Self>, req: PullImageRequest) -> Result<mpsc::Receiver<ImagePullStreamEvent>> {
        let (local_home, target_name, opts) = self.prepare_image_pull(req).await?;
        let (tx, rx) = mpsc::channel::<ImagePullStreamEvent>(64);
        let ctrl = Arc::clone(self);
        crate::telemetry::spawn_traced(async move {
            let mut shutdown_rx = ctrl.subscribe_shutdown();
            let res: Result<ImageManifest> = async {
                let lock = ctrl.image_pull_lock_for(&target_name).await;
                let guard = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return Err(OrchError::conflict("daemon is shutting down")),
                    g = lock.lock_owned() => g,
                };
                let permit = tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => return Err(OrchError::conflict("daemon is shutting down")),
                    p = ctrl.image_pull_semaphore.clone().acquire_owned() => p.map_err(|_| OrchError::internal("image pull semaphore closed"))?,
                };
                let (staging, store, tx_bg) = (ctrl.cfg.state_dir.join("oci-staging"), ctrl.store_backend.clone(), tx.clone());
                tokio::task::spawn_blocking(move || Self::run_blocking_oci_pull(local_home, staging, opts, store, Some(tx_bg), guard, permit))
                    .await
                    .map_err(|e| OrchError::internal(format!("image pull task failed: {e}")))?
            }.await;
            match res {
                Ok(manifest) => {
                    ctrl.finish_image_pull(&manifest).await;
                    let _ = tx.send(ImagePullStreamEvent::Completed { manifest }).await;
                }
                Err(err) => {
                    let _ = tx.send(ImagePullStreamEvent::Error { code: err.code.as_str().to_string(), message: err.message }).await;
                }
            }
        });
        Ok(rx)
    }

    pub async fn delete_image(&self, name: &str, force: bool) -> Result<()> {
        rsandbox::image::validate_identifier(name, "image name")?;
        let guard = self.image_pull_lock_for(name).await.lock_owned().await;
        if !force {
            let refs: Vec<String> = self.try_list_profiles().await?.into_iter().filter(|p| p.image == name).map(|p| p.name).collect();
            if !refs.is_empty() {
                return Err(OrchError::conflict(format!("image '{name}' is referenced by profile(s): {}; pass force=true to delete", refs.join(", "))));
            }
        }
        let (local_home, store, img) = (self.local_worker.as_ref().map(|lw| lw.cfg.home_dir.clone()), self.store_backend.clone(), name.to_string());
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _hold = guard;
            let mut removed = false;
            if let Some(h) = local_home {
                match rsandbox::image::ImageManager::remove(&offline_app_ctx(h), &img) {
                    Ok(()) => removed = true,
                    Err(e) if e.code == rsandbox::error::ErrorCode::ImageNotFound => {}
                    Err(e) => return Err(OrchError::from(e)),
                }
            }
            if let Some(st) = store && rsandbox::image::ImageManager::remove_from_store(&img, st.as_ref())? { removed = true; }
            if !removed { return Err(OrchError::not_found(format!("image '{img}' not found"))); }
            Ok(())
        })
        .await
        .map_err(|e| OrchError::internal(format!("image delete task failed: {e}")))??;

        self.refresh_image_caches(name).await;
        self.audit("image.delete", None, None, format!("image={name}, force={force}"));
        Ok(())
    }

    // ---------------- Profile Management ----------------

    pub async fn upsert_profile(&self, mut profile: SandboxProfile) -> Result<SandboxProfile> {
        const MAX_WARM_POOL: usize = 1024;
        validate_name(&profile.name, "profile name")?;
        validate_idle_ttl_value(profile.idle_ttl_secs)?;
        validate_env_map(&profile.env)?;
        ensure_bad!(profile.min_warm_pool <= MAX_WARM_POOL, "min_warm_pool ({}) exceeds maximum allowed ({MAX_WARM_POOL})", profile.min_warm_pool);
        validate_mount_security(&profile.default_mounts, profile.encrypted)?;
        ensure_bad!(
            !(profile.min_warm_pool > 0 && profile.default_mounts.iter().any(|m| m.kind == VolumeKind::ObjectStoreRw)),
            "profiles with min_warm_pool > 0 cannot declare exclusive object_store_rw default_mounts"
        );
        profile.limits.validate()?;
        ensure_bad!(!profile.allow_cmds.as_ref().is_some_and(Vec::is_empty), "allow_cmds must contain at least one command");
        for spec in &profile.bind_cli_net { let _ = rsandbox::config::parse_inline_cli_net_spec(spec)?; }
        if let Some(ref kref) = profile.key_ref {
            self.kms.validate_key_ref(kref)?;
        }
        profile.updated_at = Utc::now();
        if let Some(ref pg) = self.pg {
            pg.upsert_profile(&profile).await?;
        } else {
            {
                let mut st = self.state.write().await;
                if let Some(existing) = st.profiles.get(&profile.name)
                    && (existing.encrypted != profile.encrypted
                        || existing.key_ref != profile.key_ref
                        || existing.image != profile.image)
                {
                    let active = st.sandboxes.values()
                        .filter(|s| s.state != SandboxState::Terminated && s.profile == profile.name)
                        .count();
                    if active > 0 {
                        return Err(OrchError::conflict(format!(
                            "cannot modify encrypted, key_ref, or image on profile '{}' while {active} non-terminated sandbox(es) reference it",
                            profile.name
                        )));
                    }
                }
                st.profiles.insert(profile.name.clone(), profile.clone());
            }
            self.persist_snapshot().await?;
        }
        self.invalidate_image_digest_cache(&profile.image);
        self.audit("profile.upsert", None, None, format!("profile={}", profile.name));
        Ok(profile)
    }

    pub async fn try_list_profiles(&self) -> Result<Vec<SandboxProfile>> {
        if let Some(ref pg) = self.pg { return pg.list_profiles().await; }
        Ok(self.state.read().await.profiles.values().cloned().collect())
    }

    pub async fn get_profile(&self, name: &str) -> Result<SandboxProfile> {
        if let Some(ref pg) = self.pg { return pg.get_profile(name).await; }
        self.state.read().await.profiles.get(name).cloned()
            .ok_or_else(|| OrchError::not_found(format!("profile '{name}' not found")))
    }

    pub async fn delete_profile(self: &Arc<Self>, name: &str) -> Result<()> {
        let _ = self.get_profile(name).await?;
        check_profile_refs(name, &self.try_list_types().await?, &self.try_list_sandboxes().await?)?;

        let warm_ids: Vec<String> = self.backend_list_warm_pooled().await?.into_iter()
            .filter(|s| s.profile == name).map(|s| s.id).collect();
        if !warm_ids.is_empty() {
            let ctrl_ref = Arc::clone(self);
            stream::iter(warm_ids).for_each_concurrent(4, move |id| {
                let ctrl = Arc::clone(&ctrl_ref);
                async move {
                    let req = ShutdownSandboxRequest { mode: ShutdownMode::Destroy, grace_ms: 2_000, keep_remote: false };
                    let _ = ctrl.shutdown_if_state(&id, req, Some(SandboxState::WarmPooled), false, false, false).await;
                }
            }).await;
        }

        if let Some(ref pg) = self.pg {
            pg.delete_profile(name, false).await?;
        } else {
            {
                let mut st = self.state.write().await;
                if !st.profiles.contains_key(name) {
                    return Err(OrchError::not_found(format!("profile '{name}' not found")));
                }
                check_profile_refs(name, st.types.values(), st.sandboxes.values())?;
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
            pg.upsert_type(&stype).await?;
        } else {
            {
                let mut st = self.state.write().await;
                let prof = st.profiles.get(&stype.profile)
                    .ok_or_else(|| OrchError::not_found(format!("profile '{}' not found", stype.profile)))?;
                validate_mount_security(&stype.default_mounts, prof.encrypted)?;
                st.types.insert(stype.name.clone(), stype.clone());
            }
            self.persist_snapshot().await?;
        }
        self.audit("type.upsert", None, None, format!("type={}, profile={}, tools={}", stype.name, stype.profile, stype.tools.len()));
        let _ = self.mcp_notify_tx.send(stype.name.clone());
        Ok(stype)
    }

    pub async fn try_list_types(&self) -> Result<Vec<SandboxType>> {
        if let Some(ref pg) = self.pg { return pg.list_types().await; }
        Ok(self.state.read().await.types.values().cloned().collect())
    }

    pub async fn get_type(&self, name: &str) -> Result<SandboxType> {
        if let Some(ref pg) = self.pg { return pg.get_type(name).await; }
        self.state.read().await.types.get(name).cloned()
            .ok_or_else(|| OrchError::not_found(format!("sandbox type '{name}' not found")))
    }

    pub async fn delete_type(&self, name: &str, force: bool) -> Result<()> {
        if let Some(ref pg) = self.pg {
            pg.delete_type(name, force).await?;
        } else {
            {
                let mut st = self.state.write().await;
                if !st.types.contains_key(name) {
                    return Err(OrchError::not_found(format!("sandbox type '{name}' not found")));
                }
                if !force {
                    let refs = st.sandboxes.values()
                        .filter(|s| s.state != SandboxState::Terminated && s.sandbox_type.as_deref() == Some(name))
                        .count();
                    if refs > 0 {
                        return Err(OrchError::conflict(format!("sandbox type '{name}' is still referenced by {refs} active sandbox(es); pass force=true to delete")));
                    }
                }
                st.types.remove(name);
            }
            self.persist_snapshot().await?;
        }
        self.audit("type.delete", None, None, format!("type={name}, force={force}"));
        let _ = self.mcp_notify_tx.send(name.to_string());
        Ok(())
    }

    pub(super) async fn purge_terminated_sandbox(&self, sandbox_id: &str) {
        if let Some(ref pg) = self.pg { pg.purge_terminated_sandbox(sandbox_id).await; return; }
        let mut st = self.state.write().await;
        if let Some(s) = st.sandboxes.get(sandbox_id) && s.state == SandboxState::Terminated {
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
        if let Some(ref direct) = req.direct_url { validate_worker_endpoint_url(direct, "direct_url", false)?; }
        let node_id = req.node_id.clone();
        crate::telemetry::record_span_context(None, Some(&node_id), None);
        let rec = if let Some(ref pg) = self.pg {
            pg.register_node(req).await?
        } else {
            let rec = {
                let mut st = self.state.write().await;
                let prev = st.nodes.get(&req.node_id).cloned();
                if prev.as_ref().is_some_and(|n| n.capabilities.worker_protocol != req.capabilities.worker_protocol)
                    && st.sandboxes.values().any(|s| {
                        s.assigned_node.as_ref() == Some(&req.node_id)
                            && !matches!(s.state, SandboxState::Terminated | SandboxState::Hibernated)
                    })
                {
                    return Err(OrchError::conflict("drain the existing worker before changing its protocol"));
                }
                let rec = build_node_record(req, prev.as_ref(), Utc::now());
                st.nodes.insert(rec.node_id.clone(), rec.clone());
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
        if let Some(ref pg) = self.pg { return pg.heartbeat_node(req, self.store_backend.is_some()).await; }
        let now = Utc::now();
        let mut st = self.state.write().await;
        if !st.nodes.contains_key(&req.node_id) {
            return Err(OrchError::not_found(format!("node '{}' not registered", req.node_id)));
        }

        let has_store = self.store_backend.is_some();
        let busy_set: HashSet<&str> = req.busy_sandboxes.iter().map(String::as_str).collect();
        let (mut in_flight_provisioning, mut valid_leases, mut terminated_indices) = (0usize, BTreeMap::new(), Vec::new());
        for sbx in st.sandboxes.values_mut() {
            if sbx.assigned_node.as_deref() != Some(req.node_id.as_str()) { continue; }
            if sbx.state == SandboxState::Provisioning { in_flight_provisioning += 1; }
            if !transitions::heartbeat_lease_valid_state(sbx) { continue; }
            if transitions::maybe_reap_missing_heartbeat_lease(sbx, &req, has_store, now) {
                if sbx.state == SandboxState::Terminated { terminated_indices.push((sbx.id.clone(), sbx.name.clone())); }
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
            if busy_set.contains(sbx.id.as_str()) && now > sbx.last_active_at { sbx.last_active_at = now; }
        }
        for (id, name) in terminated_indices { st.index_sandbox(&id, name.as_deref(), SandboxState::Terminated); }

        let node = st.nodes.get_mut(&req.node_id).unwrap();
        if node.state == NodeState::Draining {
            node.cordoned = true;
        } else if node.state == NodeState::Offline {
            node.state = if node.cordoned { NodeState::Draining } else { NodeState::Ready };
        }
        node.active_sandboxes = req.active_sandboxes.saturating_add(in_flight_provisioning);
        node.cache_used_bytes = req.cache_used_bytes;
        node.images = req.images;
        node.image_digests = req.image_digests;
        node.cached_sandboxes = req.cached_sandboxes;
        node.cached_datasets = req.cached_datasets;
        node.last_heartbeat_at = now;
        Ok(WorkerHeartbeatResponse { server_time: now, valid_leases, node_state: node.state })
    }

    pub async fn try_list_nodes(&self) -> Result<Vec<NodeRecord>> {
        if let Some(ref pg) = self.pg { return pg.list_nodes().await; }
        Ok(self.state.read().await.nodes.values().cloned().collect())
    }

    pub async fn list_nodes(&self) -> Vec<NodeRecord> { self.try_list_nodes().await.unwrap_or_default() }

    pub async fn drain_node(self: &Arc<Self>, node_id: &str) -> Result<NodeRecord> {
        let has_store = self.store_backend.is_some();
        let to_evict = self.backend_set_node_draining_and_list_evictable(node_id, has_store).await?;
        self.audit("node.drain", None, Some(node_id), format!("draining {} sandboxes", to_evict.len()));

        let ctrl_ref = Arc::clone(self);
        stream::iter(to_evict).for_each_concurrent(4, move |target| {
            let ctrl = Arc::clone(&ctrl_ref);
            async move {
                if let Some(pending) = target.pending_shutdown {
                    let _ = ctrl.shutdown_sandbox(&target.sandbox_id, pending).await;
                    return;
                }
                if target.is_warm {
                    let req = ShutdownSandboxRequest { mode: ShutdownMode::Destroy, grace_ms: 2_000, keep_remote: false };
                    if ctrl.shutdown_if_state(&target.sandbox_id, req, Some(SandboxState::WarmPooled), false, false, false).await.is_ok() {
                        return;
                    }
                }
                let mode = if ctrl.store_backend.is_some() { ShutdownMode::Hibernate } else { ShutdownMode::Stop };
                let _ = ctrl.shutdown_sandbox(&target.sandbox_id, ShutdownSandboxRequest { mode, grace_ms: 5_000, keep_remote: false }).await;
            }
        }).await;

        self.backend_verify_drain_complete(node_id, has_store).await
    }

    pub async fn uncordon_node(&self, node_id: &str) -> Result<NodeRecord> {
        let rec = if let Some(ref pg) = self.pg {
            pg.uncordon_node(node_id).await?
        } else {
            let rec = {
                let mut st = self.state.write().await;
                let node = st.nodes.get_mut(node_id).ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
                if node.state == NodeState::Offline {
                    return Err(OrchError::conflict(format!("cannot uncordon offline node '{node_id}'; wait for worker heartbeat recovery")));
                }
                node.state = NodeState::Ready;
                node.cordoned = false;
                node.clone()
            };
            self.persist_snapshot().await?;
            rec
        };
        self.audit("node.uncordon", None, Some(node_id), "ready".to_string());
        Ok(rec)
    }

    // ---------------- Sandbox Lifecycle ----------------

    async fn resolve_type_and_profile(
        &self,
        tname: &str,
        requested_profile: Option<&str>,
        inherited: bool,
    ) -> Result<(String, Vec<VolumeMountRequest>)> {
        let stype = self.get_type(tname).await?;
        let label = if inherited { "inherited sandbox type" } else { "sandbox type" };
        if let Some(pname) = requested_profile.filter(|p| !p.trim().is_empty()) {
            ensure_bad!(pname == stype.profile, "{label} '{}' requires profile '{}', got '{pname}'", stype.name, stype.profile);
        }
        Ok((stype.profile, stype.default_mounts))
    }

    pub async fn create_sandbox(self: &Arc<Self>, req: CreateSandboxRequest, idempotency_key: Option<&str>) -> Result<SandboxInstance> {
        if let Some(ref name) = req.name { validate_name(name, "sandbox name")?; }
        validate_env_map(&req.env)?;
        let request_hash = idempotency_hash(idempotency_key, &req)?;

        let (profile_name, type_default_mounts) = match req.sandbox_type.as_deref() {
            Some(tname) => self.resolve_type_and_profile(tname, Some(&req.profile), false).await?,
            None => {
                ensure_bad!(!req.profile.trim().is_empty(), "either 'profile' or 'sandbox_type' must be provided");
                (req.profile, Vec::new())
            }
        };

        let profile = self.get_profile(&profile_name).await?;
        let mut merged_mounts = profile.default_mounts.clone();
        merged_mounts.extend(type_default_mounts.iter().cloned());
        merged_mounts.extend(req.mounts.iter().cloned());
        validate_mount_security(&merged_mounts, profile.encrypted)?;

        let mut merged_env = profile.env.clone();
        merged_env.extend(req.env.clone());
        let mut merged_selector = profile.node_selector.clone();
        merged_selector.extend(req.node_selector.clone());
        let idle_ttl = req.idle_ttl_secs.unwrap_or(profile.idle_ttl_secs);
        validate_idle_ttl_value(idle_ttl)?;

        let can_claim_warm = profile.min_warm_pool > 0
            && req.auto_start && req.env.is_empty() && req.mounts.is_empty()
            && req.node_selector.is_empty() && type_default_mounts.is_empty();
        let should_fetch_digest = can_claim_warm
            && (self.pg.is_some()
                || self.state.read().await.sandboxes.values().any(|s| s.state == SandboxState::WarmPooled && s.profile == profile.name));
        let published_digest = if should_fetch_digest { self.published_image_digest(&profile.image).await? } else { None };

        let candidate = Self::new_sandbox_instance(
            self.next_sandbox_id(), req.name, &profile, req.sandbox_type, idle_ttl,
            merged_mounts, merged_env, merged_selector,
        );
        let outcome = self.backend_create_or_claim_sandbox(
            candidate, req.auto_start, can_claim_warm, req.require_linux_exec,
            published_digest, &profile, idempotency_key, &request_hash,
        ).await.inspect_err(|e| {
            if e.code == OrchErrorCode::TooManyRequests { self.metric_rate_limited.fetch_add(1, Ordering::Relaxed); }
        })?;

        let start_req = StartSandboxRequest { mounts: None, target_node: None, require_linux_exec: req.require_linux_exec };
        match outcome {
            PgCreateOutcome::Existing(existing) => {
                crate::telemetry::record_span_context(Some(&existing.id), existing.assigned_node.as_deref(), Some(existing.lease_epoch));
                if req.auto_start
                    && (matches!(existing.state, SandboxState::Created | SandboxState::Provisioning)
                        || (existing.state == SandboxState::Failed && existing.pending_shutdown.is_none()))
                {
                    return self.start_sandbox(&existing.id, start_req).await;
                }
                Ok(existing)
            }
            PgCreateOutcome::ClaimedWarm(claimed) => {
                crate::telemetry::record_span_context(Some(&claimed.id), claimed.assigned_node.as_deref(), Some(claimed.lease_epoch));
                self.metric_warm_pool_claims.fetch_add(1, Ordering::Relaxed);
                crate::telemetry::record_wake("warm_claim", 0.0);
                tracing::info!(
                    sandbox_id = %claimed.id, node_id = claimed.assigned_node.as_deref().unwrap_or(""),
                    lease_epoch = claimed.lease_epoch, profile = %claimed.profile,
                    "claimed pre-warmed sandbox from warm pool"
                );
                self.audit("sandbox.warm_claim", Some(&claimed.id), claimed.assigned_node.as_deref(), format!("profile={}, type={:?}", profile.name, claimed.sandbox_type));
                Ok(claimed)
            }
            PgCreateOutcome::Inserted(inserted) => {
                let ins_id = inserted.id.clone();
                crate::telemetry::record_span_context(Some(&ins_id), None, Some(inserted.lease_epoch));
                self.audit("sandbox.create", Some(&ins_id), None, format!("profile={}", profile.name));
                if req.auto_start {
                    let ctrl_bg = Arc::clone(self);
                    let idem_bg = idempotency_key.map(str::to_string);
                    let handle = crate::telemetry::spawn_traced(async move {
                        match ctrl_bg.start_sandbox(&ins_id, start_req).await {
                            Ok(sbx) => Ok(sbx),
                            Err(e) => {
                                let _ = ctrl_bg.backend_rollback_created_sandbox(&ins_id, idem_bg.as_deref()).await;
                                Err(e)
                            }
                        }
                    });
                    return handle.await.map_err(|e| OrchError::internal(format!("create auto_start join error: {e}")))?;
                }
                Ok(inserted)
            }
        }
    }

    pub async fn fork_sandbox(
        self: &Arc<Self>, source_id_or_name: &str, req: ForkSandboxRequest, idempotency_key: Option<&str>,
    ) -> Result<SandboxInstance> {
        if let Some(ref name) = req.name { validate_name(name, "sandbox name")?; }
        if let Some(ref snap) = req.from_snapshot { rsandbox::image::validate_identifier(snap, "snapshot name")?; }
        validate_env_map(&req.env)?;

        let mut source = self.get_sandbox(source_id_or_name).await?;
        if matches!(source.state, SandboxState::Terminated | SandboxState::Terminating | SandboxState::WarmPooled) {
            return Err(OrchError::conflict(format!("sandbox '{}' in state {:?} cannot be forked", source.id, source.state)));
        }
        if source.rsandbox_id.is_none() {
            if req.from_snapshot.is_some() {
                return Err(OrchError::conflict(format!("sandbox '{}' has never been started and has no snapshots to fork from", source.id)));
            }
            source = self.start_sandbox(&source.id, StartSandboxRequest::default()).await?;
        }
        let source_rsbx_id = source.rsandbox_id.clone().ok_or_else(|| OrchError::internal("source sandbox missing rsandbox_id"))?;

        let (profile_name, resolved_type) = match (req.sandbox_type.as_deref(), req.profile.as_deref()) {
            (Some(tname), pname) => (self.resolve_type_and_profile(tname, pname, false).await?.0, Some(tname.to_string())),
            (None, Some(pname)) => {
                if let Some(ref tname) = source.sandbox_type {
                    let _ = self.resolve_type_and_profile(tname, Some(pname), true).await?;
                }
                (pname.to_string(), source.sandbox_type.clone())
            }
            (None, None) => (source.profile.clone(), source.sandbox_type.clone()),
        };

        let profile = self.get_profile(&profile_name).await?;
        ensure_bad!(
            profile.encrypted == source.encrypted,
            "fork target profile '{}' (encrypted={}) must match source sandbox '{}' (encrypted={})",
            profile.name, profile.encrypted, source.id, source.encrypted
        );
        if let Ok(sp) = self.get_profile(&source.profile).await {
            ensure_bad!(
                sp.image == profile.image,
                "fork target profile '{}' (image='{}') must match source profile '{}' (image='{}')",
                profile.name, profile.image, sp.name, sp.image
            );
            ensure_bad!(
                !(profile.encrypted || req.copy_keychain) || sp.key_ref == profile.key_ref,
                "fork target profile '{}' (key_ref={:?}) must match source profile '{}' (key_ref={:?}) when encrypted or copy_keychain=true",
                profile.name, profile.key_ref, sp.name, sp.key_ref
            );
        }

        let merged_mounts = req.mounts.clone().unwrap_or_else(|| source.mounts.clone());
        validate_mount_security(&merged_mounts, profile.encrypted)?;
        let mut merged_env = source.env.clone();
        merged_env.extend(req.env.clone());
        let mut merged_selector = source.node_selector.clone();
        merged_selector.extend(req.node_selector.clone());
        let idle_ttl = req.idle_ttl_secs.unwrap_or(source.idle_ttl_secs);
        validate_idle_ttl_value(idle_ttl)?;

        let request_hash = idempotency_hash(idempotency_key, &serde_json::json!({ "op": "fork", "source_id": source.id, "req": req }))?;

        let mut parent_requires_versioned = source.requires_versioned_blobs;
        if !parent_requires_versioned
            && let Some(node_id) = source.assigned_node.as_ref().or(source.last_node.as_ref())
            && self.list_nodes().await.iter().any(|n| n.node_id == *node_id && n.capabilities.versioned_object_blobs)
        {
            parent_requires_versioned = true;
        }
        if !parent_requires_versioned
            && let Some(store) = &self.store_backend
        {
            let (st_c, src_id_c) = (Arc::clone(store), source_rsbx_id.clone());
            if let Ok(Ok(Some(rm))) = tokio::task::spawn_blocking(move || {
                rsandbox::storage::object_store::sync::SyncEngine::fetch_remote_manifest(&src_id_c, st_c.as_ref())
            })
            .await
                && !rm.blob_gens.is_empty()
            {
                parent_requires_versioned = true;
            }
        }

        let mut candidate = Self::new_sandbox_instance(
            self.next_sandbox_id(), req.name.clone(), &profile, resolved_type, idle_ttl,
            merged_mounts, merged_env.clone(), merged_selector,
        );
        candidate.image_digest = source.image_digest.clone();
        candidate.forked_from = Some(source.id.clone());
        candidate.forked_from_snapshot = req.from_snapshot.clone();
        candidate.fork_pending_hibernate = !req.start;
        candidate.requires_versioned_blobs = parent_requires_versioned;

        let outcome = self.backend_create_or_claim_sandbox(
            candidate, false, false, req.require_linux_exec, None, &profile, idempotency_key, &request_hash,
        ).await?;
        let ins_id = match outcome {
            PgCreateOutcome::Existing(existing) => {
                if existing.rsandbox_id.is_some() {
                    if req.start
                        && (matches!(existing.state, SandboxState::Created | SandboxState::Provisioning)
                            || (existing.state == SandboxState::Failed && existing.pending_shutdown.is_none()))
                    {
                        return self.start_sandbox(&existing.id, StartSandboxRequest { mounts: None, target_node: None, require_linux_exec: req.require_linux_exec }).await;
                    }
                    if !req.start && existing.fork_pending_hibernate {
                        if existing.state == SandboxState::Provisioning {
                            existing.id
                        } else {
                            return Self::finalize_fork_inactive(self, existing).await;
                        }
                    } else {
                        return Ok(existing);
                    }
                } else if matches!(existing.state, SandboxState::Created | SandboxState::Provisioning | SandboxState::Failed) {
                    existing.id
                } else {
                    return Ok(existing);
                }
            }
            PgCreateOutcome::ClaimedWarm(claimed) => return Ok(claimed),
            PgCreateOutcome::Inserted(ins) => ins.id,
        };

        // Register child in `in_flight_wakes` (or coalesce with an existing in-flight fork on this controller).
        let existing_rx = {
            let mut wakes = lock_sync(&self.in_flight_wakes);
            if let Some(rx) = wakes.get(&ins_id).cloned() { Err(rx) }
            else { let (tx, rx) = watch::channel::<Option<WakeOutcome>>(None); wakes.insert(ins_id.clone(), rx); Ok(tx) }
        };
        let leader_tx = match existing_rx {
            Ok(tx) => tx,
            Err(mut rx) => {
                self.metric_singleflight_coalesced.fetch_add(1, Ordering::Relaxed);
                loop {
                    if let Some(outcome) = rx.borrow().clone() {
                        match outcome {
                            Ok(_) => break,
                            Err((code, msg)) => return Err(OrchError::new(code, msg)),
                        }
                    }
                    if rx.changed().await.is_err() { break; }
                }
                let sbx = self.get_sandbox(&ins_id).await?;
                if sbx.rsandbox_id.is_some() {
                    if !req.start && sbx.fork_pending_hibernate {
                        return Self::finalize_fork_inactive(self, sbx).await;
                    }
                    if sbx.state == SandboxState::Running
                        || (!req.start && matches!(sbx.state, SandboxState::Hibernated | SandboxState::Stopped))
                    {
                        return Ok(sbx);
                    }
                }
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' finished fork in non-running state {:?}", sbx.id, sbx.state
                )));
            }
        };

        let (ctrl_bg, ins_id_bg, idem_bg) = (Arc::clone(self), ins_id, idempotency_key.map(str::to_string));
        let handle = crate::telemetry::spawn_traced(async move {
            let wake_guard = InFlightWakeGuard::new(Arc::clone(&ctrl_bg), ins_id_bg.clone(), leader_tx, "fork leader task aborted unexpectedly");
            let mk_start = |target| StartSandboxRequest { mounts: None, target_node: target, require_linux_exec: req.require_linux_exec };

            for remote_attempt in 0..2 {
                let cur_source = if remote_attempt == 0 {
                    source.clone()
                } else {
                    match ctrl_bg.get_sandbox(&source.id).await {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = ctrl_bg.backend_rollback_created_sandbox(&ins_id_bg, idem_bg.as_deref()).await;
                            wake_guard.finish(Err((e.code, e.message.clone())));
                            return Err(e);
                        }
                    }
                };
                let cur_source_rsbx_id = if remote_attempt == 0 {
                    source_rsbx_id.clone()
                } else {
                    match cur_source.rsandbox_id.clone() {
                        Some(id) => id,
                        None => {
                            let err = OrchError::internal("source sandbox missing rsandbox_id");
                            let _ = ctrl_bg.backend_rollback_created_sandbox(&ins_id_bg, idem_bg.as_deref()).await;
                            wake_guard.finish(Err((err.code, err.message.clone())));
                            return Err(err);
                        }
                    }
                };
                let prefer_node = if matches!(cur_source.state, SandboxState::Running | SandboxState::Stopped) {
                    cur_source.assigned_node.clone().or_else(|| cur_source.last_node.clone())
                } else {
                    cur_source.last_node.clone()
                };
                let begin_res = match prefer_node {
                    Some(ref preferred) => match ctrl_bg.backend_begin_wake(&ins_id_bg, &mk_start(Some(preferred.clone())), None, true, false).await {
                        Err(e) if matches!(e.code, OrchErrorCode::NoCapacity | OrchErrorCode::WorkerUnavailable) => {
                            ctrl_bg.backend_begin_wake(&ins_id_bg, &mk_start(None), None, true, false).await
                        }
                        other => other,
                    },
                    None => ctrl_bg.backend_begin_wake(&ins_id_bg, &mk_start(None), None, true, false).await,
                };

                let plan = match begin_res {
                    Ok(PgWakeDecision::Leader(plan)) => *plan,
                    Ok(PgWakeDecision::AlreadyRunning(sbx)) => {
                        let out = if !req.start && sbx.fork_pending_hibernate {
                            Self::finalize_fork_inactive(&ctrl_bg, *sbx).await
                        } else {
                            Ok(*sbx)
                        };
                        match out {
                            Ok(final_sbx) => { wake_guard.finish(Ok(None)); return Ok(final_sbx); }
                            Err(e) => { wake_guard.finish(Err((e.code, e.message.clone()))); return Err(e); }
                        }
                    }
                    Ok(PgWakeDecision::JoinRemoteWake) => {
                        let Some(ref pg) = ctrl_bg.pg else { unreachable!("JoinRemoteWake only in PG HA mode") };
                        ctrl_bg.metric_singleflight_coalesced.fetch_add(1, Ordering::Relaxed);
                        match pg.await_remote_wake(&ins_id_bg, std::time::Duration::from_secs(180)).await {
                            Ok(sbx) => {
                                let out = if !req.start && sbx.fork_pending_hibernate {
                                    Self::finalize_fork_inactive(&ctrl_bg, sbx).await
                                } else {
                                    Ok(sbx)
                                };
                                match out {
                                    Ok(final_sbx) => { wake_guard.finish(Ok(None)); return Ok(final_sbx); }
                                    Err(e) => { wake_guard.finish(Err((e.code, e.message.clone()))); return Err(e); }
                                }
                            }
                            Err(e) if remote_attempt == 0 && (e.message.contains("remote controller crashed mid-wake") || e.message.contains("owning controller crashed before Provisioning") || e.message.contains("restarted before Provisioning")) => {
                                continue;
                            }
                            Err(e) => {
                                // For `start=false`, the leader controller may have already moved
                                // Running -> Hibernating/Hibernated before our remote wake poll ticked.
                                if !req.start
                                    && let Ok(cur) = ctrl_bg.get_sandbox(&ins_id_bg).await
                                    && cur.rsandbox_id.is_some()
                                    && matches!(
                                        cur.state,
                                        SandboxState::Running
                                            | SandboxState::Hibernating
                                            | SandboxState::Stopping
                                            | SandboxState::Hibernated
                                            | SandboxState::Stopped
                                    )
                                {
                                    match Self::finalize_fork_inactive(&ctrl_bg, cur).await {
                                        Ok(final_sbx) => { wake_guard.finish(Ok(None)); return Ok(final_sbx); }
                                        Err(fe) => { wake_guard.finish(Err((fe.code, fe.message.clone()))); return Err(fe); }
                                    }
                                }
                                wake_guard.finish(Err((e.code, e.message.clone())));
                                return Err(e);
                            }
                        }
                    }
                    Err(e) => {
                        if e.code == OrchErrorCode::TooManyRequests { ctrl_bg.metric_rate_limited.fetch_add(1, Ordering::Relaxed); }
                        let _ = ctrl_bg.backend_rollback_created_sandbox(&ins_id_bg, idem_bg.as_deref()).await;
                        wake_guard.finish(Err((e.code, e.message.clone())));
                        return Err(e);
                    }
                };

                let rpc_res: Result<(String, Option<u64>, Option<String>, bool)> = if let Some(existing_rsbx) = plan.sbx.rsandbox_id.clone() {
                    async {
                        let kek_b64 = ctrl_bg.resolve_kek_from_profile(&plan.profile).await?;
                        if let Some(ref store) = ctrl_bg.store_backend {
                            let (st_c, rid, nid, ep) = (Arc::clone(store), existing_rsbx.clone(), plan.chosen_node.node_id.clone(), plan.new_epoch);
                            tokio::task::spawn_blocking(move || rsandbox::storage::object_store::sync::SyncEngine::write_fence(&rid, &nid, ep, st_c.as_ref()))
                                .await.map_err(|e| OrchError::internal(format!("fence write join error: {e}")))??;
                            ctrl_bg.write_rw_volume_fences(&plan.mounts, &existing_rsbx, plan.new_epoch).await?;
                        }
                        let resp = ctrl_bg.transport_for_node(&plan.chosen_node).wake(WorkerWakeRequest {
                            sandbox_id: ins_id_bg.clone(), rsandbox_id: Some(existing_rsbx), profile: plan.profile.clone(),
                            lease_epoch: plan.new_epoch, mounts: plan.mounts.clone(), env: plan.sbx.env.clone(), kek_b64,
                        }).await?;
                        Ok((resp.rsandbox_id, resp.sync_revision, resp.image_digest, resp.has_vault_keychain))
                    }.await
                } else {
                    async {
                        let same_node = cur_source.assigned_node.as_deref() == Some(plan.chosen_node.node_id.as_str());
                        if cur_source.state == SandboxState::Running && !same_node {
                            if ctrl_bg.store_backend.is_none() {
                                return Err(OrchError::conflict("cross-node fork of a running sandbox requires object storage configured"));
                            }
                            let _ = ctrl_bg.checkpoint_sandbox(&cur_source.id).await?;
                        } else if cur_source.state == SandboxState::Stopped && !same_node {
                            if ctrl_bg.store_backend.is_none() {
                                return Err(OrchError::conflict("cross-node fork of a stopped sandbox requires object storage configured and sandbox hibernated"));
                            }
                            if cur_source.sync_strategy == crate::model::SyncStrategy::WriteBack {
                                return Err(OrchError::conflict(format!(
                                    "cannot cross-node fork Stopped WriteBack sandbox '{}' (unsynced local changes on node {:?}); hibernate or start it first",
                                    cur_source.id, cur_source.assigned_node
                                )));
                            }
                        }
                        let kek_b64 = ctrl_bg.resolve_kek_from_profile(&plan.profile).await?;
                        ctrl_bg.write_rw_volume_fences(&plan.mounts, &ins_id_bg, plan.new_epoch).await?;
                        let resp = ctrl_bg.transport_for_node(&plan.chosen_node).fork(WorkerForkRpcRequest {
                            sandbox_id: ins_id_bg.clone(), lease_epoch: plan.new_epoch, source_sandbox_id: cur_source.id.clone(),
                            source_rsandbox_id: cur_source_rsbx_id, source_lease_epoch: same_node.then_some(cur_source.lease_epoch),
                            from_snapshot: req.from_snapshot.clone(), copy_keychain: req.copy_keychain,
                            profile: plan.profile.clone(), mounts: plan.mounts.clone(), env: merged_env.clone(), kek_b64,
                        }).await?;
                        ctrl_bg.write_rw_volume_fences(&plan.mounts, &resp.rsandbox_id, plan.new_epoch).await?;
                        Ok((resp.rsandbox_id, resp.sync_revision, resp.image_digest, resp.has_vault_keychain))
                    }.await
                };

                let running_child = match ctrl_bg.backend_complete_wake(
                    &ins_id_bg, plan.new_epoch, &plan.chosen_node.node_id, plan.profile.updated_at, rpc_res, false,
                ).await {
                    Ok(child) => child,
                    Err(e) => {
                        let _ = ctrl_bg.backend_rollback_created_sandbox(&ins_id_bg, idem_bg.as_deref()).await;
                        wake_guard.finish(Err((e.code, e.message.clone())));
                        return Err(e);
                    }
                };

                ctrl_bg.audit("sandbox.fork", Some(&running_child.id), running_child.assigned_node.as_deref(),
                    format!("from={}, snapshot={:?}, copy_keychain={}", cur_source.id, req.from_snapshot, req.copy_keychain));
                if !req.start {
                    match Self::finalize_fork_inactive(&ctrl_bg, running_child).await {
                        Ok(inactive) => {
                            wake_guard.finish(Ok(Some(plan.chosen_node.clone())));
                            return Ok(inactive);
                        }
                        Err(e) => {
                            wake_guard.finish(Err((e.code, e.message.clone())));
                            return Err(e);
                        }
                    }
                }
                wake_guard.finish(Ok(Some(plan.chosen_node.clone())));
                return Ok(running_child);
            }
            let err = OrchError::worker_unavailable("exhausted cross-replica fork takeover attempts");
            wake_guard.finish(Err((err.code, err.message.clone())));
            Err(err)
        });
        handle.await.map_err(|e| OrchError::internal(format!("fork task join error: {e}")))?
    }

    async fn finalize_fork_inactive(ctrl: &Arc<Self>, mut sbx: SandboxInstance) -> Result<SandboxInstance> {
        let mode = if ctrl.store_backend.is_some() { ShutdownMode::Hibernate } else { ShutdownMode::Stop };
        let is_done = |s: &SandboxInstance| {
            !s.fork_pending_hibernate
                || matches!(s.state, SandboxState::Hibernated | SandboxState::Stopped | SandboxState::Terminated)
        };
        if is_done(&sbx) {
            return Ok(sbx);
        }
        let req = ShutdownSandboxRequest { mode, grace_ms: 2_000, keep_remote: true };
        for attempt in 0..60usize {
            if is_done(&sbx) {
                return Ok(sbx);
            }
            match ctrl.shutdown_sandbox(&sbx.id, req.clone()).await {
                Ok(done) => return Ok(done),
                Err(e) if e.code == OrchErrorCode::Conflict && attempt + 1 < 60 => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    sbx = ctrl.get_sandbox(&sbx.id).await?;
                }
                Err(e) => return Err(e),
            }
        }
        if is_done(&sbx) {
            Ok(sbx)
        } else {
            Err(OrchError::conflict(format!(
                "timed out finalizing inactive fork '{}' (still in state {:?})",
                sbx.id, sbx.state
            )))
        }
    }

    pub async fn try_list_sandboxes(&self) -> Result<Vec<SandboxInstance>> {
        if let Some(ref pg) = self.pg { return pg.list_sandboxes().await; }
        Ok(self.state.read().await.sandboxes.values()
            .filter(|s| s.state != SandboxState::WarmPooled && !s.is_warm_provisioning)
            .cloned().collect())
    }

    pub async fn list_sandboxes(&self) -> Vec<SandboxInstance> { self.try_list_sandboxes().await.unwrap_or_default() }

    pub async fn get_sandbox(&self, id_or_name: &str) -> Result<SandboxInstance> {
        if let Some(ref pg) = self.pg { return pg.get_sandbox(id_or_name).await; }
        let st = self.state.read().await;
        let id = st.resolve_sandbox_id(id_or_name).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        st.sandboxes.get(&id).cloned().ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))
    }

    pub async fn update_sandbox(&self, id_or_name: &str, req: UpdateSandboxRequest) -> Result<SandboxInstance> {
        let Some(new_idle_ttl) = req.idle_ttl_secs else { return self.get_sandbox(id_or_name).await };
        validate_idle_ttl_value(new_idle_ttl)?;
        let updated = if let Some(ref pg) = self.pg {
            pg.update_sandbox_idle_ttl(id_or_name, new_idle_ttl).await?
        } else {
            let updated = {
                let mut st = self.state.write().await;
                let id = st.resolve_sandbox_id(id_or_name).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
                let sbx = st.sandboxes.get_mut(&id).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
                if sbx.state == SandboxState::Terminated {
                    return Err(OrchError::conflict(format!("sandbox '{}' is Terminated and cannot be updated", sbx.id)));
                }
                sbx.idle_ttl_secs = new_idle_ttl;
                sbx.updated_at = Utc::now();
                sbx.clone()
            };
            self.persist_snapshot().await?;
            updated
        };
        self.audit("sandbox.update", Some(&updated.id), updated.assigned_node.as_deref(), format!("idle_ttl_secs={new_idle_ttl}"));
        Ok(updated)
    }

    pub async fn prewarm_if_hibernated(self: &Arc<Self>, id_or_name: &str) {
        let Ok(sbx) = self.get_sandbox(id_or_name).await else { return };
        if sbx.pending_shutdown.is_some() { return; }
        if sbx.state == SandboxState::Running { self.touch_sandbox(&sbx.id, None).await; return; }
        if matches!(sbx.state, SandboxState::Hibernated | SandboxState::Stopped | SandboxState::Created | SandboxState::Hibernating | SandboxState::Stopping) {
            let require_linux_exec = match sbx.sandbox_type.as_deref() {
                Some(tname) => self.get_type(tname).await.is_ok_and(|st| st.tools.iter().any(|t| matches!(
                    t.binding,
                    crate::model::ToolBinding::ExecArgv { .. }
                        | crate::model::ToolBinding::SessionExec { .. }
                        | crate::model::ToolBinding::ServiceControl { .. }
                ))),
                None => false,
            };
            let (ctrl, id) = (Arc::clone(self), sbx.id);
            crate::telemetry::spawn_traced(async move {
                let _ = ctrl.start_sandbox(&id, StartSandboxRequest { mounts: None, target_node: None, require_linux_exec }).await;
            });
        }
    }

    pub async fn touch_if_running(&self, id_or_name: &str) {
        if let Ok(sbx) = self.get_sandbox(id_or_name).await && sbx.state == SandboxState::Running {
            self.touch_sandbox(&sbx.id, None).await;
        }
    }

    // ---------------- Data-Plane RPCs with Recovery ----------------

    pub(super) async fn run_sandbox_rpc_with_recovery<T, F, Fut>(
        self: &Arc<Self>, id_or_name: &str, mut preloaded: Option<PreloadedTarget>,
        auto_wake: bool, require_linux_exec: bool, is_read_only: bool, mut invoke: F,
    ) -> Result<(SandboxInstance, NodeRecord, T)>
    where
        F: FnMut(SandboxInstance, NodeRecord, WorkerTransport, String, Option<String>) -> Fut,
        Fut: std::future::Future<Output = Result<(T, Option<u64>)>>,
    {
        let mut exclude_node: Option<String> = None;
        for attempt in 0..2 {
            let (sbx, node, transport, kek_b64) = self
                .resolve_running_target(id_or_name, preloaded.take(), auto_wake, require_linux_exec, exclude_node.as_deref(), true)
                .await?;
            let rsbx_id = sbx.rsandbox_id.clone().ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
            self.touch_sandbox(&sbx.id, None).await;

            match invoke(sbx.clone(), node.clone(), transport, rsbx_id, kek_b64).await {
                Ok((val, sync_rev)) => { self.touch_sandbox(&sbx.id, sync_rev).await; return Ok((sbx, node, val)); }
                Err(e) if !is_read_only && matches!(e.code, OrchErrorCode::WorkerUnavailable | OrchErrorCode::LeaseFenced) => {
                    return Err(OrchError::new(
                        OrchErrorCode::OutcomeUnknown,
                        format!("operation outcome unknown; check sandbox state before retrying: {}", e.message),
                    ));
                }
                Err(e)
                    if attempt == 0
                        && auto_wake
                        && is_recoverable_worker_slot_error(&e)
                        && crate::telemetry::current_role() != Some(crate::model::ConsoleRole::Viewer) =>
                {
                    if e.code == OrchErrorCode::WorkerUnavailable {
                        let node_offline = self
                            .backend_get_node(&node.node_id)
                            .await
                            .ok()
                            .flatten()
                            .is_none_or(|n| n.state == NodeState::Offline);
                        if !node_offline {
                            return Err(e);
                        }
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

    fn spawn_stream_tap<E: Send + 'static>(
        self: &Arc<Self>, sbx_id: String, first_event: Option<E>, mut upstream_rx: mpsc::Receiver<E>,
        on_exit: impl Fn(&E) -> Option<Option<u64>> + Send + 'static,
    ) -> mpsc::Receiver<E> {
        let (tx, rx) = mpsc::channel::<E>(64);
        let ctrl = Arc::clone(self);
        crate::telemetry::spawn_traced(async move {
            let mut next = first_event;
            loop {
                let ev = match next.take() {
                    Some(e) => e,
                    None => match tokio::select! {
                        biased;
                        _ = tx.closed() => None,
                        ev = upstream_rx.recv() => ev,
                    } {
                        Some(e) => e,
                        None => break,
                    },
                };
                if let Some(sync_rev) = on_exit(&ev) { ctrl.touch_sandbox(&sbx_id, sync_rev).await; }
                if !matches!(tokio::time::timeout(Duration::from_secs(30), tx.send(ev)).await, Ok(Ok(()))) {
                    break;
                }
            }
        });
        rx
    }

    pub async fn exec_sandbox(self: &Arc<Self>, id_or_name: &str, req: ExecRequest) -> Result<ExecResponse> {
        self.exec_sandbox_with_preloaded(id_or_name, None, req, None).await
    }

    pub(super) async fn exec_sandbox_with_preloaded(
        self: &Arc<Self>, id_or_name: &str, preloaded: Option<PreloadedTarget>,
        req: ExecRequest, display_command: Option<Vec<String>>,
    ) -> Result<ExecResponse> {
        validate_env_map(&req.env)?;
        ensure_bad!(
            !req.extra_mounts.iter().any(|m| m.kind == VolumeKind::ObjectStoreRw),
            "object_store_rw volumes are not supported in exec extra_mounts; declare them on sandbox create/start so exclusive cluster leases are enforced"
        );
        let ctrl_kc = Arc::clone(self);
        Ok(self.run_sandbox_rpc_with_recovery(id_or_name, preloaded, req.auto_wake, true, false, move |sbx, node, tr, rsbx, kek| {
            let (req, display_command, ctrl_kc) = (req.clone(), display_command.clone(), Arc::clone(&ctrl_kc));
            async move {
                if req.keychain_keys.is_some() && !node.capabilities.supports_current_protocol() {
                    return Err(OrchError::conflict("scoped exec requires an upgraded worker"));
                }
                let resolved_keychain_values = ctrl_kc
                    .resolve_exec_vault_keychain_overrides(&sbx, &tr, &rsbx, kek.clone(), req.keychain_keys.as_deref())
                    .await?;
                let resp = tr.exec(WorkerExecRpcRequest {
                    sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch, exec: req,
                    kek_b64: kek, display_command, resolved_keychain_values,
                }).await?;
                let rev = resp.sync_revision;
                Ok((resp, rev))
            }
        }).await?.2)
    }

    pub async fn exec_sandbox_stream(self: &Arc<Self>, id_or_name: &str, req: ExecRequest) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        self.exec_sandbox_stream_with_preloaded(id_or_name, None, req, None).await
    }

    pub(super) async fn exec_sandbox_stream_with_preloaded(
        self: &Arc<Self>, id_or_name: &str, mut preloaded: Option<PreloadedTarget>,
        req: ExecRequest, display_command: Option<Vec<String>>,
    ) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        validate_env_map(&req.env)?;
        ensure_bad!(
            !req.extra_mounts.iter().any(|m| m.kind == VolumeKind::ObjectStoreRw),
            "object_store_rw volumes are not supported in exec extra_mounts; declare them on sandbox create/start so exclusive cluster leases are enforced"
        );
        let auto_wake = req.auto_wake;
        let (mut sbx_id, mut upstream_rx, mut first_event) = (String::new(), None, None);

        for attempt in 0..2 {
            let (sbx, node, tr, kek_b64) = self
                .resolve_running_target(id_or_name, preloaded.take(), auto_wake, true, None, true).await?;
            if req.keychain_keys.is_some() && !node.capabilities.supports_current_protocol() {
                return Err(OrchError::conflict("scoped exec requires an upgraded worker"));
            }
            let rsbx_id = sbx.rsandbox_id.clone().ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
            self.touch_sandbox(&sbx.id, None).await;
            let resolved_keychain_values = self
                .resolve_exec_vault_keychain_overrides(&sbx, &tr, &rsbx_id, kek_b64.clone(), req.keychain_keys.as_deref())
                .await?;

            match tr.exec_stream(WorkerExecRpcRequest {
                sandbox_id: sbx.id.clone(), rsandbox_id: rsbx_id, lease_epoch: sbx.lease_epoch,
                exec: req.clone(), kek_b64, display_command: display_command.clone(), resolved_keychain_values,
            }).await {
                Ok(mut rx) => {
                    if attempt == 0 && auto_wake {
                        let first = rx.recv().await;
                        if let Some(ExecStreamEvent::Error { ref code, ref message }) = first
                            && code == OrchErrorCode::NotFound.as_str() && message.contains("is not loaded on worker")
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
                Err(e) if attempt == 0 && auto_wake && e.code == OrchErrorCode::NotFound && e.message.contains("is not loaded on worker") => {
                    self.mark_stale_for_rewake(&sbx.id, sbx.lease_epoch).await;
                    continue;
                }
                Err(e) if matches!(e.code, OrchErrorCode::WorkerUnavailable | OrchErrorCode::LeaseFenced) => {
                    return Err(OrchError::new(
                        OrchErrorCode::OutcomeUnknown,
                        format!("operation outcome unknown; check sandbox state before retrying: {}", e.message),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
        let upstream_rx = upstream_rx.ok_or_else(|| OrchError::internal("exec stream failed after retry"))?;
        Ok(self.spawn_stream_tap(sbx_id, first_event, upstream_rx, |ev| match ev {
            ExecStreamEvent::Exit { sync_revision, .. } => Some(*sync_revision),
            _ => None,
        }))
    }

    pub async fn list_execs(&self, id_or_name: &str) -> Result<Vec<ActiveExecInfo>> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running { return Ok(Vec::new()); }
        let (_, tr, _) = self.build_active_target(&sbx, node_opt, None, false).await?;
        tr.list_execs(&sbx.id, Some(sbx.lease_epoch)).await
    }

    pub async fn kill_exec(&self, id_or_name: &str, exec_id: &str) -> Result<bool> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running { return Ok(false); }
        let (_, tr, _) = self.build_active_target(&sbx, node_opt, None, false).await?;
        tr.kill_exec(WorkerKillExecRpcRequest { sandbox_id: sbx.id.clone(), exec_id: exec_id.to_string(), lease_epoch: sbx.lease_epoch }).await
    }

    async fn fs_val(self: &Arc<Self>, id_or_name: &str, auto_wake: bool, rpc: WorkerFsRpcRequest) -> Result<Value> {
        Ok(self.run_fs_rpc_with_recovery(id_or_name, None, auto_wake, rpc).await?.0)
    }

    pub async fn fs_read(self: &Arc<Self>, id: &str, req: FsReadRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_worker_rpc()?).await
    }
    pub async fn fs_download(self: &Arc<Self>, id: &str, req: FsDownloadRequest) -> Result<crate::worker::WorkerFsDownloadStream> {
        let path = crate::model::validate_fs_path(&req.path)?;
        let (_, _, stream) = sandbox_rpc!(self, id, req.auto_wake, false, true, [path], |sbx, tr, rsbx, kek| {
            tr.fs_download(WorkerFsDownloadRpcRequest {
                sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch, path, kek_b64: kek,
            })
        })?;
        Ok(stream)
    }
    pub async fn fs_write(self: &Arc<Self>, id: &str, req: FsWriteRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_worker_rpc()?).await
    }
    pub async fn fs_patch(self: &Arc<Self>, id: &str, req: FsPatchRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_worker_rpc()?).await
    }
    pub async fn fs_glob(self: &Arc<Self>, id: &str, req: FsGlobRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_worker_rpc()?).await
    }
    pub async fn fs_grep(self: &Arc<Self>, id: &str, req: FsGrepRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_worker_rpc()?).await
    }
    pub async fn fs_list(self: &Arc<Self>, id: &str, req: FsPathRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_list_worker_rpc()?).await
    }
    pub async fn fs_delete(self: &Arc<Self>, id: &str, req: FsPathRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_delete_worker_rpc()?).await
    }
    pub async fn fs_mkdir(self: &Arc<Self>, id: &str, req: FsMkdirRequest) -> Result<Value> {
        let auto_wake = req.auto_wake;
        self.fs_val(id, auto_wake, req.into_worker_rpc()?).await
    }

    async fn run_snapshot_with_recovery(self: &Arc<Self>, id: &str, auto_wake: bool, op: &str, name: Option<String>) -> Result<(SandboxInstance, NodeRecord, Value)> {
        let op_s = op.to_string();
        sandbox_rpc!(self, id, auto_wake, false, op == "list", [op_s, name], |sbx, tr, rsbx, kek| {
            tr.snapshot_op(WorkerSnapshotRpcRequest { sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch, op: op_s, name, kek_b64: kek })
        })
    }

    async fn snapshot_mut(self: &Arc<Self>, id: &str, op: &str, audit_kind: &str, name: &str, auto_wake: bool) -> Result<Value> {
        rsandbox::image::validate_identifier(name, "snapshot name")?;
        let (sbx, node, mut out) = self.run_snapshot_with_recovery(id, auto_wake, op, Some(name.to_string())).await?;
        if op == "restore" {
            self.sync_has_vault_flag_from_worker(&sbx, &mut out).await?;
            self.redactor_cache.invalidate_sandbox(&sbx.id);
        }
        self.audit(audit_kind, Some(&sbx.id), Some(&node.node_id), format!("snapshot={name}"));
        Ok(out)
    }

    pub async fn snapshot_list(self: &Arc<Self>, id: &str, auto_wake: bool) -> Result<Value> { Ok(self.run_snapshot_with_recovery(id, auto_wake, "list", None).await?.2) }
    pub async fn snapshot_create(self: &Arc<Self>, id: &str, req: SnapshotCreateRequest) -> Result<Value> { self.snapshot_mut(id, "create", "snapshot.create", &req.name, req.auto_wake).await }
    pub async fn snapshot_restore(self: &Arc<Self>, id: &str, snap: &str, auto_wake: bool) -> Result<Value> { self.snapshot_mut(id, "restore", "snapshot.restore", snap, auto_wake).await }
    pub async fn snapshot_delete(self: &Arc<Self>, id: &str, snap: &str, auto_wake: bool) -> Result<Value> { self.snapshot_mut(id, "delete", "snapshot.delete", snap, auto_wake).await }

    pub async fn net_events_list(self: &Arc<Self>, id: &str, query: NetEventsQuery) -> Result<Value> {
        let (limit, action) = (query.limit.unwrap_or(100).clamp(1, 1000), query.action);
        Ok(sandbox_rpc!(self, id, query.auto_wake, false, true, [action], |sbx, tr, rsbx, kek| {
            tr.net_events_list(WorkerNetEventsRpcRequest { sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch, limit, action, kek_b64: kek })
        })?.2)
    }

    pub async fn issue_pty_ticket(self: &Arc<Self>, id_or_name: &str, req: PtyTicketRequest) -> Result<PtyTicketResponse> {
        self.issue_pty_ticket_with_origin(id_or_name, req, None).await
    }

    pub async fn issue_pty_ticket_with_origin(
        self: &Arc<Self>, id_or_name: &str, req: PtyTicketRequest, allowed_origin: Option<String>,
    ) -> Result<PtyTicketResponse> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        let (sbx, node) = if sbx.state == SandboxState::Running {
            let (node, _, _) = self.build_active_target(&sbx, node_opt, None, false).await?;
            (sbx, node)
        } else if req.auto_wake {
            let woke = self.start_sandbox(&sbx.id, StartSandboxRequest { require_linux_exec: true, ..Default::default() }).await?;
            let (fresh_sbx, fresh_node_opt, _) = self.load_sandbox_target(&woke.id).await?;
            let (node, _, _) = self.build_active_target(&fresh_sbx, fresh_node_opt, None, false).await?;
            (fresh_sbx, node)
        } else {
            return Err(OrchError::conflict(format!("sandbox '{}' is {:?} (pass auto_wake=true or start it first)", sbx.id, sbx.state)));
        };
        ensure_bad!(node.capabilities.linux_namespaces, "interactive PTY terminal requires a Linux execution worker node");
        let rsbx_id = sbx.rsandbox_id.clone().ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        let ttl = req.ttl_secs.unwrap_or(30).clamp(10, 120);
        let (ticket, expires_at) = self.ticket_signer.sign_pty_with_origin(&sbx.id, &rsbx_id, &node.node_id, sbx.lease_epoch, ttl, allowed_origin)?;
        let ws_path = format!("/v1/sandboxes/{}/pty", sbx.id);
        let direct_ws_url = self.local_worker.is_none().then(|| {
            node.direct_url.as_deref().filter(|u| !u.is_empty()).map(|u| {
                let base = u.trim_end_matches('/');
                let ws_base = base.strip_prefix("https://").map(|r| format!("wss://{r}"))
                    .or_else(|| base.strip_prefix("http://").map(|r| format!("ws://{r}")))
                    .unwrap_or_else(|| base.to_string());
                format!("{ws_base}/worker/v1/sandboxes/{}/pty", sbx.id)
            })
        }).flatten();
        self.audit("sandbox.pty_ticket", Some(&sbx.id), Some(&node.node_id), format!("lease_epoch={} ttl={ttl}s", sbx.lease_epoch));
        Ok(PtyTicketResponse { ticket, sandbox_id: sbx.id, node_id: node.node_id, lease_epoch: sbx.lease_epoch, expires_at, ws_path, direct_ws_url })
    }

    // ---------------- Persistent Sessions & Managed Background Services ----------------

    pub async fn session_create(self: &Arc<Self>, id: &str, req: CreateSessionRequest) -> Result<SessionInfo> {
        validate_env_map(&req.env)?;
        let (sbx, node, info) = sandbox_rpc!(self, id, req.auto_wake, true, false, [req], |sbx, tr, rsbx, kek| {
            let ctrl = Arc::clone(self);
            async move {
                let resolved_keychain_values = ctrl
                    .resolve_exec_vault_keychain_overrides(&sbx, &tr, &rsbx, kek.clone(), req.keychain_keys.as_deref())
                    .await?;
                tr.session_create(WorkerSessionCreateRpcRequest {
                    sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch,
                    req, kek_b64: kek, resolved_keychain_values,
                }).await
            }
        })?;
        self.audit("session.create", Some(&sbx.id), Some(&node.node_id), format!("session_id={}, kind={}", info.session_id, info.kind.as_str()));
        Ok(info)
    }

    pub async fn session_list(self: &Arc<Self>, id: &str) -> Result<Vec<SessionInfo>> {
        let sbx = self.get_sandbox(id).await?;
        if sbx.state != SandboxState::Running { return Ok(Vec::new()); }
        Ok(sandbox_rpc!(self, &sbx.id, false, false, true, [], |s, tr, _r, _k| {
            tr.session_list(WorkerSessionListRpcRequest { sandbox_id: s.id, lease_epoch: s.lease_epoch })
        })?.2)
    }

    pub async fn session_exec(self: &Arc<Self>, id: &str, session_id: &str, req: SessionExecRequest) -> Result<SessionExecResponse> {
        self.session_exec_with_isolation(id, session_id, req, false).await
    }

    pub(super) async fn session_exec_with_isolation(
        self: &Arc<Self>, id: &str, session_id: &str, req: SessionExecRequest, require_keychain_isolated: bool,
    ) -> Result<SessionExecResponse> {
        let sid = session_id.to_string();
        Ok(sandbox_rpc!(self, id, req.auto_wake, true, false, [req, sid], |sbx, tr, rsbx, kek| {
            tr.session_exec(WorkerSessionExecRpcRequest {
                sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch,
                session_id: sid, req, kek_b64: kek, require_keychain_isolated,
            })
        })?.2)
    }

    pub async fn session_exec_stream(self: &Arc<Self>, id: &str, session_id: &str, req: SessionExecRequest) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        self.session_exec_stream_with_isolation(id, session_id, req, false).await
    }

    pub(super) async fn session_exec_stream_with_isolation(
        self: &Arc<Self>, id: &str, session_id: &str, req: SessionExecRequest, require_keychain_isolated: bool,
    ) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        let (sbx, _, tr, kek_b64) = self.resolve_running_target(id, None, req.auto_wake, true, None, true).await?;
        let rsbx_id = sbx.rsandbox_id.clone().ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        self.touch_sandbox(&sbx.id, None).await;
        let inner_rx = tr.session_exec_stream(WorkerSessionExecRpcRequest {
            sandbox_id: sbx.id.clone(), rsandbox_id: rsbx_id, lease_epoch: sbx.lease_epoch,
            session_id: session_id.to_string(), req, kek_b64, require_keychain_isolated,
        }).await?;
        Ok(self.spawn_stream_tap(sbx.id, None, inner_rx, |ev| matches!(ev, SessionStreamEvent::Exit { .. }).then_some(None)))
    }

    pub async fn session_interrupt(self: &Arc<Self>, id: &str, session_id: &str) -> Result<bool> {
        self.session_interrupt_with_isolation(id, session_id, false).await
    }

    pub(super) async fn session_interrupt_with_isolation(
        self: &Arc<Self>, id: &str, session_id: &str, require_keychain_isolated: bool,
    ) -> Result<bool> {
        let sid = session_id.to_string();
        Ok(sandbox_rpc!(self, id, false, false, true, [sid], |sbx, tr, _r, _k| {
            tr.session_interrupt(WorkerSessionControlRpcRequest {
                sandbox_id: sbx.id, lease_epoch: sbx.lease_epoch, session_id: sid, require_keychain_isolated,
            })
        })?.2)
    }

    pub async fn session_close(self: &Arc<Self>, id: &str, session_id: &str) -> Result<bool> {
        self.session_close_with_isolation(id, session_id, false).await
    }

    pub(super) async fn session_close_with_isolation(
        self: &Arc<Self>, id: &str, session_id: &str, require_keychain_isolated: bool,
    ) -> Result<bool> {
        let sid = session_id.to_string();
        let (sbx, node, closed) = sandbox_rpc!(self, id, false, false, false, [sid], |sbx, tr, _r, _k| {
            tr.session_close(WorkerSessionControlRpcRequest {
                sandbox_id: sbx.id, lease_epoch: sbx.lease_epoch, session_id: sid, require_keychain_isolated,
            })
        })?;
        self.audit("session.close", Some(&sbx.id), Some(&node.node_id), format!("session_id={session_id}, closed={closed}"));
        Ok(closed)
    }

    pub async fn service_start(self: &Arc<Self>, id: &str, req: StartServiceRequest) -> Result<ServiceInfo> {
        rsandbox::image::validate_identifier(&req.name, "service name")?;
        validate_env_map(&req.env)?;
        ensure_bad!(!req.command.is_empty(), "service start requires a non-empty command");
        let (sbx, node, info) = sandbox_rpc!(self, id, req.auto_wake, true, false, [req], |sbx, tr, rsbx, kek| {
            let ctrl = Arc::clone(self);
            async move {
                let resolved_keychain_values = ctrl
                    .resolve_exec_vault_keychain_overrides(&sbx, &tr, &rsbx, kek.clone(), req.keychain_keys.as_deref())
                    .await?;
                tr.service_start(WorkerServiceStartRpcRequest {
                    sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch,
                    req, kek_b64: kek, resolved_keychain_values,
                }).await
            }
        })?;
        self.audit("service.start", Some(&sbx.id), Some(&node.node_id), format!("service={}", info.name));
        Ok(info)
    }

    pub async fn service_list(self: &Arc<Self>, id: &str) -> Result<Vec<ServiceInfo>> {
        let sbx = self.get_sandbox(id).await?;
        if sbx.state != SandboxState::Running { return Ok(Vec::new()); }
        Ok(sandbox_rpc!(self, &sbx.id, false, false, true, [], |s, tr, _r, _k| {
            tr.service_list(WorkerServiceListRpcRequest { sandbox_id: s.id, lease_epoch: s.lease_epoch })
        })?.2)
    }

    pub async fn service_logs(self: &Arc<Self>, id: &str, service_name: &str, query: ServiceLogsQuery) -> Result<ServiceLogsResponse> {
        self.service_logs_with_isolation(id, service_name, query, false).await
    }

    pub(super) async fn service_logs_with_isolation(
        self: &Arc<Self>, id: &str, service_name: &str, query: ServiceLogsQuery, require_keychain_isolated: bool,
    ) -> Result<ServiceLogsResponse> {
        rsandbox::image::validate_identifier(service_name, "service name")?;
        let name = service_name.to_string();
        let (tail, since_seq) = (query.tail, query.since_seq);
        Ok(sandbox_rpc!(self, id, query.auto_wake, false, true, [name], |sbx, tr, _r, _k| {
            tr.service_logs(WorkerServiceLogsRpcRequest {
                sandbox_id: sbx.id, lease_epoch: sbx.lease_epoch, name, tail, since_seq, require_keychain_isolated,
            })
        })?.2)
    }

    pub async fn service_stop(self: &Arc<Self>, id: &str, service_name: &str) -> Result<bool> {
        self.service_stop_with_isolation(id, service_name, false).await
    }

    pub(super) async fn service_stop_with_isolation(
        self: &Arc<Self>, id: &str, service_name: &str, require_keychain_isolated: bool,
    ) -> Result<bool> {
        rsandbox::image::validate_identifier(service_name, "service name")?;
        let name = service_name.to_string();
        let (sbx, node, stopped) = sandbox_rpc!(self, id, false, false, false, [name], |sbx, tr, _r, _k| {
            tr.service_stop(WorkerServiceStopRpcRequest {
                sandbox_id: sbx.id, lease_epoch: sbx.lease_epoch, name, require_keychain_isolated,
            })
        })?;
        self.audit("service.stop", Some(&sbx.id), Some(&node.node_id), format!("service={service_name}, stopped={stopped}"));
        Ok(stopped)
    }

    pub(super) async fn run_fs_rpc_with_recovery(
        self: &Arc<Self>, id: &str, preloaded: Option<PreloadedTarget>, auto_wake: bool, mut rpc: WorkerFsRpcRequest,
    ) -> Result<(Value, String)> {
        let is_ro = matches!(rpc.op.as_str(), "read" | "list" | "stat" | "glob" | "grep") || (rpc.op == "patch" && rpc.dry_run);
        let (mut content_slot, mut attempt) = (rpc.content.take(), 0usize);
        let (_, node, val) = self.run_sandbox_rpc_with_recovery(id, preloaded, auto_wake, false, is_ro, move |sbx, node, tr, rsbx, kek| {
            let mut req = rpc.clone();
            (req.sandbox_id, req.rsandbox_id, req.lease_epoch, req.kek_b64) = (sbx.id, rsbx, sbx.lease_epoch, kek);
            req.content = take_or_clone(&mut content_slot, !auto_wake || attempt > 0);
            attempt += 1;
            let supports_create_new = node.capabilities.fs_create_new;
            let node_id = node.node_id;
            async move {
                if (req.create_new || req.op == "create_new") && !supports_create_new {
                    return Err(OrchError::conflict(format!(
                        "worker node '{node_id}' does not support atomic create_new writes; upgrade worker before retrying"
                    )));
                }
                Ok((tr.fs_op(req).await?, None))
            }
        }).await?;
        Ok((val, node.node_id))
    }

    pub async fn db_query(self: &Arc<Self>, id: &str, req: DbQueryRequest) -> Result<Value> {
        Ok(self.run_db_with_recovery(id, None, req.auto_wake, "query", req.into_sqlite_payload()).await?.0)
    }
    pub async fn db_exec(self: &Arc<Self>, id: &str, req: DbExecRequest) -> Result<Value> {
        Ok(self.run_db_with_recovery(id, None, req.auto_wake, "exec", req.into_sqlite_payload()).await?.0)
    }
    pub async fn db_schema(self: &Arc<Self>, id: &str, req: DbSchemaRequest) -> Result<Value> {
        Ok(self.run_db_with_recovery(id, None, req.auto_wake, "schema", req.into_sqlite_payload()).await?.0)
    }

    async fn resolve_vault_keychain_uri(&self, uri: &str) -> Result<Zeroizing<String>> {
        let resolver = self.secret_resolver.as_ref().cloned().ok_or_else(|| {
            OrchError::forbidden(format!("keychain entry references Vault ('{uri}'), but Vault resolver is not configured on controller"))
        })?;
        let uri_owned = uri.to_string();
        tokio::task::spawn_blocking(move || resolver.resolve_keychain_vault_ref(&uri_owned).map_err(OrchError::from))
            .await
            .map_err(|e| OrchError::internal(format!("Vault keychain resolution task failed: {e}")))?
    }

    /// V-BUG-7 fix: resolves all Vault keychain URIs for a sandbox in ONE single `spawn_blocking` batch.
    async fn resolve_vault_keychain_batch(&self, pairs: Vec<(String, String)>) -> Result<BTreeMap<String, String>> {
        if pairs.is_empty() { return Ok(BTreeMap::new()); }
        let resolver = self.secret_resolver.as_ref().cloned().ok_or_else(|| {
            OrchError::forbidden("keychain entries reference Vault, but Vault resolver is not configured on controller")
        })?;
        tokio::task::spawn_blocking(move || -> Result<BTreeMap<String, String>> {
            let mut out = BTreeMap::new();
            for (k, uri) in pairs {
                let secret = resolver.resolve_keychain_vault_ref(&uri).map_err(OrchError::from)?;
                out.insert(k, secret.to_string());
            }
            Ok(out)
        })
        .await
        .map_err(|e| OrchError::internal(format!("Vault keychain batch task failed: {e}")))?
    }

    async fn resolve_exec_vault_keychain_overrides(
        &self, sbx: &SandboxInstance, tr: &WorkerTransport, rsbx_id: &str,
        kek_b64: Option<String>, requested_keys: Option<&[String]>,
    ) -> Result<Option<BTreeMap<String, String>>> {
        if !sbx.has_vault_keychain || requested_keys.is_some_and(|ks| ks.is_empty()) {
            return Ok(None);
        }
        let out = tr.keychain_op(WorkerKeychainRpcRequest {
            sandbox_id: sbx.id.clone(), rsandbox_id: rsbx_id.to_string(), lease_epoch: sbx.lease_epoch,
            op: "list_vault_refs".to_string(), db_path: DEFAULT_SQLITE_DB_PATH.to_string(),
            key: None, keys: requested_keys.map(|ks| ks.to_vec()).unwrap_or_default(),
            value: None, vault_ref: None, raw_ref: true, kek_b64,
        }).await?;
        let pairs: Vec<(String, String)> = out.get("entries").and_then(Value::as_object)
            .into_iter().flat_map(|m| m.iter())
            .filter_map(|(k, v)| v.get("vault_ref").and_then(Value::as_str).map(|u| (k.clone(), u.to_string())))
            .collect();
        if pairs.is_empty() {
            // Return Some(empty) so the worker knows the Controller already resolved/verified
            // this request (e.g. mixed Vault+literal sandbox selecting only literal keys).
            return Ok(Some(BTreeMap::new()));
        }
        let resolved = self.resolve_vault_keychain_batch(pairs).await?;
        Ok(Some(resolved))
    }

    #[allow(clippy::too_many_arguments)]
    async fn keychain_key_op(
        self: &Arc<Self>, id: &str, key: &str, db_path: Option<String>, auto_wake: bool,
        op: &str, audit_kind: &str, value: Option<String>, vault_ref: Option<String>, raw_ref: bool,
    ) -> Result<(SandboxInstance, Value)> {
        rsandbox::config::validate_keychain_key(key).map_err(|e| OrchError::bad_request(e.message))?;
        let db = db_path.unwrap_or_else(|| DEFAULT_SQLITE_DB_PATH.to_string());
        let (sbx, node, out) = self.run_keychain_with_recovery(
            id, None, auto_wake, op, db, Some(key.into()), Vec::new(), value, vault_ref, raw_ref,
        ).await?;
        self.audit(audit_kind, Some(&sbx.id), Some(&node.node_id), format!("key={key}"));
        Ok((sbx, out))
    }

    async fn sync_has_vault_flag_from_worker(&self, sbx: &SandboxInstance, out: &mut Value) -> Result<()> {
        if let Some(has_v) = out.as_object_mut().and_then(|o| o.remove("_has_vault_refs")).and_then(|v| v.as_bool())
            && has_v != sbx.has_vault_keychain
        {
            self.backend_set_has_vault_keychain(&sbx.id, has_v).await?;
        }
        Ok(())
    }

    pub async fn keychain_set(self: &Arc<Self>, id: &str, key: &str, req: KeychainSetRequest) -> Result<Value> {
        if req.value.is_some() == req.vault_ref.is_some() {
            return Err(OrchError::bad_request("keychain set requires exactly one of 'value' or 'vault_ref'"));
        }
        let validated_vault_ref = if let Some(ref vref) = req.vault_ref {
            let resolver = self.secret_resolver.as_ref().ok_or_else(|| {
                OrchError::forbidden("cannot store Vault keychain reference: Vault resolver / allowed prefixes are not configured on controller")
            })?;
            Some(resolver.validate_keychain_vault_ref(vref).map_err(OrchError::from)?.canonical_uri())
        } else {
            None
        };
        let (sbx, mut out) = self.keychain_key_op(
            id, key, Some(req.db_path), req.auto_wake, "set", "keychain.set", req.value, validated_vault_ref, false,
        ).await?;
        self.sync_has_vault_flag_from_worker(&sbx, &mut out).await?;
        self.redactor_cache.invalidate_sandbox(&sbx.id);
        Ok(out)
    }

    pub async fn keychain_get(self: &Arc<Self>, id: &str, key: &str, db_path: Option<String>, auto_wake: bool) -> Result<Value> {
        self.keychain_get_with_options(id, key, db_path, auto_wake, false).await
    }

    pub async fn keychain_get_with_options(
        self: &Arc<Self>, id: &str, key: &str, db_path: Option<String>, auto_wake: bool, raw_ref: bool,
    ) -> Result<Value> {
        let (_, mut out) = self.keychain_key_op(id, key, db_path, auto_wake, "get", "keychain.get", None, None, raw_ref).await?;
        if !raw_ref
            && out.get("source").and_then(Value::as_str) == Some("vault")
            && let Some(uri) = out.get("vault_ref").and_then(Value::as_str).map(str::to_string)
        {
            let resolved = self.resolve_vault_keychain_uri(&uri).await?;
            if let Some(obj) = out.as_object_mut() { obj.insert("value".to_string(), Value::String(resolved.to_string())); }
        }
        Ok(out)
    }

    pub async fn keychain_delete(self: &Arc<Self>, id: &str, key: &str, db_path: Option<String>, auto_wake: bool) -> Result<Value> {
        let (sbx, mut out) = self.keychain_key_op(id, key, db_path, auto_wake, "delete", "keychain.delete", None, None, false).await?;
        self.sync_has_vault_flag_from_worker(&sbx, &mut out).await?;
        self.redactor_cache.invalidate_sandbox(&sbx.id);
        Ok(out)
    }

    pub async fn keychain_list(self: &Arc<Self>, id: &str, db_path: Option<String>, auto_wake: bool) -> Result<Value> {
        let db = db_path.unwrap_or_else(|| DEFAULT_SQLITE_DB_PATH.to_string());
        Ok(self.run_keychain_with_recovery(id, None, auto_wake, "list", db, None, Vec::new(), None, None, false).await?.2)
    }

    pub async fn keychain_get_many(self: &Arc<Self>, id: &str, keys: Vec<String>, db_path: Option<String>, auto_wake: bool) -> Result<BTreeMap<String, String>> {
        self.keychain_get_many_with_preloaded(id, None, keys, db_path, auto_wake).await.map(|(m, _)| m)
    }

    pub(super) async fn keychain_get_many_with_preloaded(
        self: &Arc<Self>, id: &str, preloaded: Option<PreloadedTarget>,
        keys: Vec<String>, db_path: Option<String>, auto_wake: bool,
    ) -> Result<(BTreeMap<String, String>, Option<(SandboxInstance, NodeRecord)>)> {
        if keys.is_empty() { return Ok((BTreeMap::new(), None)); }
        for k in &keys { rsandbox::config::validate_keychain_key(k).map_err(|e| OrchError::bad_request(e.message))?; }
        let db = db_path.unwrap_or_else(|| DEFAULT_SQLITE_DB_PATH.to_string());
        let (sbx, node, out) = self.run_keychain_with_recovery(
            id, preloaded, auto_wake, "get_many", db, None, keys.clone(), None, None, false,
        ).await?;
        self.audit("keychain.get_many", Some(&sbx.id), Some(&node.node_id), format!("keys={}", keys.join(",")));
        let (mut map, mut vault_pairs) = (BTreeMap::new(), Vec::new());
        if let Some(entries) = out.get("entries").and_then(Value::as_object) {
            for (k, e) in entries {
                if e.get("source").and_then(Value::as_str) == Some("vault") {
                    if let Some(uri) = e.get("vault_ref").and_then(Value::as_str) { vault_pairs.push((k.clone(), uri.to_string())); }
                } else if let Some(s) = e.get("value").and_then(Value::as_str) {
                    map.insert(k.clone(), s.to_string());
                }
            }
        }
        map.extend(self.resolve_vault_keychain_batch(vault_pairs).await?);
        Ok((map, Some((sbx, node))))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_keychain_with_recovery(
        self: &Arc<Self>, id: &str, preloaded: Option<PreloadedTarget>, auto_wake: bool,
        op: &str, db_path: String, key: Option<String>, keys: Vec<String>,
        value: Option<String>, vault_ref: Option<String>, raw_ref: bool,
    ) -> Result<(SandboxInstance, NodeRecord, Value)> {
        let (is_ro, op_s, mut val_slot, mut attempt) = (matches!(op, "get" | "get_many" | "list" | "list_vault_refs"), op.to_string(), value.map(Zeroizing::new), 0usize);
        self.run_sandbox_rpc_with_recovery(id, preloaded, auto_wake, false, is_ro, move |sbx, _, tr, rsbx, kek| {
            let (op_s, db_s, key_s, keys_s, vref_s) = (op_s.clone(), db_path.clone(), key.clone(), keys.clone(), vault_ref.clone());
            let val_s = take_or_clone(&mut val_slot, !auto_wake || attempt > 0).map(|z| z.to_string());
            attempt += 1;
            async move {
                Ok((tr.keychain_op(WorkerKeychainRpcRequest {
                    sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch,
                    op: op_s, db_path: db_s, key: key_s, keys: keys_s, value: val_s, vault_ref: vref_s, raw_ref, kek_b64: kek,
                }).await?, None))
            }
        }).await
    }

    pub(super) async fn run_db_with_recovery(
        self: &Arc<Self>, id: &str, preloaded: Option<PreloadedTarget>, auto_wake: bool,
        op: &str, payload: rsandbox::storage::sqlite::SqlitePayload,
    ) -> Result<(Value, String)> {
        let (is_ro, op_s, mut pl_slot, mut attempt) = (matches!(op, "query" | "schema"), op.to_string(), Some(payload), 0usize);
        let (_, node, val) = self.run_sandbox_rpc_with_recovery(id, preloaded, auto_wake, false, is_ro, move |sbx, _, tr, rsbx, kek| {
            let op_s = op_s.clone();
            let pl = take_or_clone(&mut pl_slot, !auto_wake || attempt > 0).expect("db payload present");
            attempt += 1;
            async move {
                Ok((tr.db_op(WorkerDbRpcRequest {
                    sandbox_id: sbx.id, rsandbox_id: rsbx, lease_epoch: sbx.lease_epoch, op: op_s, payload: pl, kek_b64: kek,
                }).await?, None))
            }
        }).await?;
        Ok((val, node.node_id))
    }

    async fn mark_stale_for_rewake(&self, sandbox_id: &str, failed_epoch: u64) {
        if let Some(ref pg) = self.pg { pg.mark_stale_for_rewake(sandbox_id, failed_epoch, self.store_backend.is_some()).await; return; }
        let mut st = self.state.write().await;
        if st.sandboxes.get(sandbox_id)
            .and_then(|s| s.assigned_node.as_ref())
            .and_then(|id| st.nodes.get(id))
            .is_some_and(|n| !n.capabilities.supports_current_protocol())
        {
            return;
        }
        if let Some(s) = st.sandboxes.get_mut(sandbox_id) && s.lease_epoch == failed_epoch && s.state == SandboxState::Running {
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
            return Err(OrchError::conflict(format!("sandbox '{}' is in state {:?}, cannot checkpoint", sbx.id, sbx.state)));
        }
        let (_, tr, kek_b64) = self.build_active_target(&sbx, node_opt, prof_opt, true).await?;
        let rsbx_id = sbx.rsandbox_id.clone().ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        let resp = tr.checkpoint(WorkerCheckpointRpcRequest {
            sandbox_id: sbx.id.clone(), rsandbox_id: rsbx_id, lease_epoch: sbx.lease_epoch, kek_b64,
        }).await?;
        self.touch_sandbox(&sbx.id, resp.sync_revision).await;
        if let Some(ref pg) = self.pg { let _ = pg.flush_touches().await; }
        self.get_sandbox(&sbx.id).await
    }

    pub async fn issue_lease_ticket(&self, id_or_name: &str, req: LeaseTicketRequest) -> Result<LeaseTicketResponse> {
        let (sbx, node_opt, _) = self.load_sandbox_target(id_or_name).await?;
        if sbx.state != SandboxState::Running {
            return Err(OrchError::conflict(format!("sandbox '{}' must be running to issue a direct worker lease ticket", sbx.id)));
        }
        let (node, _, _) = self.build_active_target(&sbx, node_opt, None, false).await?;
        if !node.capabilities.supports_current_protocol() {
            return Err(OrchError::conflict("direct tickets require an upgraded worker"));
        }
        let direct_url = node.direct_url.clone().filter(|s| !s.is_empty())
            .or_else(|| node.rpc_url.starts_with("http").then(|| node.rpc_url.clone()))
            .ok_or_else(|| OrchError::bad_request(format!("node '{}' does not advertise a direct HTTP endpoint", node.node_id)))?;
        let rsbx_id = sbx.rsandbox_id.clone().ok_or_else(|| OrchError::internal("running sandbox missing rsandbox_id"))?;
        let (ticket, expires_at) = self.ticket_signer.sign(&sbx.id, &rsbx_id, &node.node_id, sbx.lease_epoch, req.ttl_secs)?;
        Ok(LeaseTicketResponse {
            sandbox_id: sbx.id, node_id: node.node_id, lease_epoch: sbx.lease_epoch,
            worker_direct_url: direct_url, ticket, expires_at,
            has_vault_keychain: sbx.has_vault_keychain,
        })
    }

    fn build_metrics_snapshot(&self, c: PgMetricsCounts) -> MetricsSnapshot {
        MetricsSnapshot {
            nodes_total: c.nodes_total, nodes_ready: c.nodes_ready, sandboxes_total: c.sandboxes_total,
            sandboxes_running: c.sandboxes_running, sandboxes_hibernated: c.sandboxes_hibernated,
            sandboxes_warm_pooled: c.sandboxes_warm_pooled, sandbox_types_total: c.sandbox_types_total,
            singleflight_coalesced_total: self.metric_singleflight_coalesced.load(Ordering::Relaxed),
            warm_pool_claims_total: self.metric_warm_pool_claims.load(Ordering::Relaxed),
            auto_hibernations_total: self.metric_auto_hibernations.load(Ordering::Relaxed),
            mcp_tool_calls_total: self.metric_mcp_tool_calls.load(Ordering::Relaxed),
            mcp_tool_errors_total: self.metric_mcp_tool_errors.load(Ordering::Relaxed),
            max_running_sandboxes: self.cfg.max_running_sandboxes,
            rate_limited_rejections_total: self.metric_rate_limited.load(Ordering::Relaxed),
            controller_id: Some(self.controller_id.clone()), ha_mode: self.ha_mode_str().to_string(),
            is_reconcile_leader: self.pg.as_ref().is_none_or(|p| p.is_reconcile_leader()),
            active_controllers: c.active_controllers,
        }
    }

    pub async fn try_metrics(&self) -> Result<MetricsSnapshot> {
        Ok(self.build_metrics_snapshot(self.backend_metrics_counts().await?))
    }

    pub async fn metrics(&self) -> MetricsSnapshot {
        self.try_metrics().await.unwrap_or_else(|_| self.build_metrics_snapshot(PgMetricsCounts {
            nodes_total: 0, nodes_ready: 0, sandboxes_total: 0, sandboxes_running: 0,
            sandboxes_hibernated: 0, sandboxes_warm_pooled: 0, sandbox_types_total: 0, active_controllers: 1,
        }))
    }

    // ---------------- Internal Helpers ----------------

    pub(super) async fn load_sandbox_target(&self, id_or_name: &str) -> Result<PreloadedTarget> {
        if let Some(ref pg) = self.pg { return pg.get_active_target(id_or_name).await; }
        let st = self.state.read().await;
        let id = st.resolve_sandbox_id(id_or_name).ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let sbx = st.sandboxes.get(&id).cloned().ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let node = sbx.assigned_node.as_deref().and_then(|nid| st.nodes.get(nid).cloned());
        let profile = st.profiles.get(&sbx.profile).cloned();
        Ok((sbx, node, profile))
    }

    async fn resolve_running_target(
        self: &Arc<Self>, id_or_name: &str, preloaded: Option<PreloadedTarget>, auto_wake: bool,
        require_linux_exec: bool, exclude_node: Option<&str>, need_kek: bool,
    ) -> Result<(SandboxInstance, NodeRecord, WorkerTransport, Option<String>)> {
        let (sbx, node_opt, prof_opt) = match preloaded {
            Some(t) => t,
            None => self.load_sandbox_target(id_or_name).await?,
        };
        if sbx.state == SandboxState::Running {
            let (node, transport, kek) = self.build_active_target(&sbx, node_opt, prof_opt, need_kek).await?;
            if let Some(ex) = exclude_node && node.node_id == ex {
                return Err(OrchError::conflict(format!("sandbox '{}' is Running on excluded node '{ex}'", sbx.id)));
            }
            if require_linux_exec && !node.capabilities.linux_namespaces {
                return Err(OrchError::no_capacity(format!(
                    "sandbox '{}' is Running on non-Linux node '{}' which cannot execute Linux commands", sbx.id, node.node_id
                )));
            }
            return Ok((sbx, node, transport, kek));
        }
        if !auto_wake {
            return Err(OrchError::conflict(format!("sandbox '{}' is {:?} and auto_wake=false", sbx.id, sbx.state)));
        }
        if crate::telemetry::current_role() == Some(crate::model::ConsoleRole::Viewer) {
            return Err(OrchError::forbidden(format!(
                "read-only viewer role cannot auto-wake {:?} sandbox '{}'",
                sbx.state, sbx.id
            )));
        }
        let (woken, woken_node) = self.start_sandbox_with_target(
            &sbx.id, StartSandboxRequest { mounts: None, target_node: None, require_linux_exec }, exclude_node, false,
        ).await?;
        let (node, transport, kek) = self.build_active_target(&woken, woken_node, prof_opt, need_kek).await?;
        Ok((woken, node, transport, kek))
    }

    async fn build_active_target(
        &self, sbx: &SandboxInstance, preloaded_node: Option<NodeRecord>,
        preloaded_profile: Option<SandboxProfile>, need_kek: bool,
    ) -> Result<(NodeRecord, WorkerTransport, Option<String>)> {
        let nid = sbx.assigned_node.as_deref()
            .ok_or_else(|| OrchError::conflict(format!("sandbox '{}' has no assigned worker node", sbx.id)))?;
        let node = match preloaded_node {
            Some(n) if n.node_id == nid => n,
            _ => self.backend_get_node(nid).await?.ok_or_else(|| OrchError::worker_unavailable(format!("worker '{nid}' not found")))?,
        };
        let transport = self.transport_for_node(&node);
        let kek = if need_kek {
            let prof = match preloaded_profile {
                Some(p) if p.name == sbx.profile => p,
                _ => self.get_profile(&sbx.profile).await?,
            };
            self.resolve_kek_from_profile(&prof).await?
        } else {
            None
        };
        crate::telemetry::record_span_context(Some(&sbx.id), Some(&node.node_id), Some(sbx.lease_epoch));
        Ok((node, transport, kek))
    }

    pub(super) async fn resolve_kek_from_profile(&self, prof: &SandboxProfile) -> Result<Option<String>> {
        let resolved: Option<String> = match self.kms.try_resolve_cached_b64(prof.key_ref.as_deref()) {
            Some(Ok(opt)) => opt.map(|arc| (**arc).to_string()),
            Some(Err(e)) => return Err(e),
            None => {
                let kms = Arc::clone(&self.kms);
                let key_ref = prof.key_ref.clone();
                tokio::task::spawn_blocking(move || kms.resolve_key_b64(key_ref.as_deref()))
                    .await
                    .map_err(|e| OrchError::internal(format!("KMS resolve task failed: {e}")))??
                    .map(|k| k.to_string())
            }
        };
        if !prof.encrypted {
            return Ok(Some(resolved.unwrap_or_else(|| self.default_keychain_kek_b64.to_string())));
        }
        let k = resolved.ok_or_else(|| OrchError::forbidden(
            "encrypted profile requires controller master KEK (--key-file, RSANDBOX_MASTER_KEY, or Vault KMS)",
        ))?;
        Ok(Some(k))
    }

    pub(super) async fn write_rw_volume_fences(&self, mounts: &[VolumeMountRequest], owner_sandbox_id: &str, lease_epoch: u64) -> Result<()> {
        let Some(ref store) = self.store_backend else { return Ok(()) };
        let rw_prefixes: Vec<String> = mounts
            .iter()
            .filter(|m| m.kind == VolumeKind::ObjectStoreRw)
            .map(|m| m.source.clone())
            .collect();
        if rw_prefixes.is_empty() { return Ok(()); }
        let (store_c, owner_owned) = (Arc::clone(store), owner_sandbox_id.to_string());
        tokio::task::spawn_blocking(move || -> Result<()> {
            for prefix in &rw_prefixes {
                rsandbox::storage::object_store::volume_write::write_volume_fence(
                    store_c.as_ref(), prefix, &owner_owned, lease_epoch,
                )?;
            }
            Ok(())
        })
        .await
        .map_err(|e| OrchError::internal(format!("volume fence write join error: {e}")))?
    }

    pub(super) async fn write_remote_fences_best_effort(&self, entries: Vec<(String, u64)>, holder: &'static str) {
        if entries.is_empty() { return; }
        let Some(ref store) = self.store_backend else { return };
        let store_c = Arc::clone(store);
        let _ = tokio::task::spawn_blocking(move || {
            for (rsbx_id, epoch) in entries {
                if let Err(e) = rsandbox::storage::object_store::sync::SyncEngine::write_fence(&rsbx_id, holder, epoch, store_c.as_ref()) {
                    tracing::warn!(rsandbox_id = %rsbx_id, lease_epoch = epoch, error = %e, "best-effort remote fence write failed during housekeeping");
                }
            }
        })
        .await;
    }

    pub(crate) async fn revoke_oidc_session(&self, sid: &str, exp_unix: i64) {
        if let Some(ref oidc) = self.oidc {
            oidc.revoke_session(sid, exp_unix);
        }
        if let Some(ref pg) = self.pg
            && let Err(e) = pg.revoke_oidc_session(sid, exp_unix).await
        {
            tracing::warn!(error = %e, "failed persisting OIDC session revocation to PostgreSQL");
        }
    }

    /// Checks whether an OIDC session has been revoked, failing closed if the authoritative
    /// PostgreSQL store is configured and unreachable. Any DB hit is backfilled locally.
    pub(crate) async fn is_oidc_session_revoked(&self, sid: &str, exp_unix: i64) -> Result<bool> {
        check_oidc_revocation_with(
            self.oidc.as_deref(),
            sid,
            exp_unix,
            self.pg.as_ref().map(|pg| {
                let sid_owned = sid.to_string();
                let pg = Arc::clone(pg);
                move || async move { pg.is_oidc_session_revoked(&sid_owned).await }
            }),
        )
        .await
    }

    pub(super) async fn resolve_kek_for_profile(&self, profile_name: &str) -> Result<Option<String>> {
        self.resolve_kek_from_profile(&self.get_profile(profile_name).await?).await
    }

    pub(super) fn transport_for_node(&self, node: &NodeRecord) -> WorkerTransport {
        if let Some(ref lw) = self.local_worker && lw.cfg.node_id == node.node_id {
            return WorkerTransport::InProcess(Arc::clone(lw));
        }
        WorkerTransport::Http { rpc_url: node.rpc_url.clone(), cluster_token: self.cfg.cluster_token.clone() }
    }

    pub async fn flush_state(&self) -> Result<()> {
        self.notify_shutdown();
        if let Some(ref pg) = self.pg { pg.shutdown().await; return Ok(()); }
        let need_persist = self.state_dirty.load(Ordering::Acquire)
            || self.persisted_epoch.load(Ordering::Acquire) < self.persist_epoch.load(Ordering::Acquire);
        if need_persist {
            self.persist_snapshot().await?;
        } else {
            let _guard = self.persist_lock.lock().await;
            let retry = self.state_dirty.load(Ordering::Acquire)
                || self.persisted_epoch.load(Ordering::Acquire) < self.persist_epoch.load(Ordering::Acquire);
            drop(_guard);
            if retry {
                self.persist_snapshot().await?;
            }
        }
        *lock_sync(&self.local_audit_tx) = None;
        if let Some(handle) = self.local_audit_task.lock().await.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
        Ok(())
    }

    async fn touch_sandbox(&self, sandbox_id: &str, sync_rev: Option<u64>) {
        if let Some(ref pg) = self.pg { pg.queue_touch(sandbox_id, sync_rev).await; return; }
        let now = Utc::now();
        if sync_rev.is_none()
            && self.state.read().await.sandboxes.get(sandbox_id).is_some_and(|s| now - s.last_active_at < ChronoDuration::seconds(1))
        {
            return;
        }
        if let Some(s) = self.state.write().await.sandboxes.get_mut(sandbox_id) {
            s.last_active_at = now;
            if let Some(r) = sync_rev { s.sync_revision = Some(r); s.updated_at = now; }
            self.state_dirty.store(true, Ordering::Release);
        }
    }

    pub(super) fn audit(&self, kind: &str, sandbox_id: Option<&str>, node_id: Option<&str>, detail: String) {
        self.audit_result(kind, AuditOutcome::Success, sandbox_id, node_id, detail);
    }

    pub(crate) fn audit_result(&self, kind: &str, outcome: AuditOutcome, sandbox_id: Option<&str>, node_id: Option<&str>, detail: String) {
        self.audit_result_with_actor(kind, outcome, crate::telemetry::current_actor(), sandbox_id, node_id, detail);
    }

    pub(crate) fn audit_result_with_actor(
        &self, kind: &str, outcome: AuditOutcome, actor: Option<String>,
        sandbox_id: Option<&str>, node_id: Option<&str>, detail: String,
    ) {
        let ev = AuditEvent {
            timestamp: Utc::now(), kind: kind.to_string(), actor, outcome,
            sandbox_id: sandbox_id.map(str::to_string), node_id: node_id.map(str::to_string), detail,
        };
        if let Some(ref pg) = self.pg { pg.append_audit_async(ev); return; }
        if let Ok(guard) = self.local_audit_tx.lock() && let Some(ref tx) = *guard {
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
        let mut h = Sha256::new();
        h.update(Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        h.update(self.controller_id.as_bytes());
        h.update(seq.to_le_bytes());
        format!("orch_{}", &hex::encode(h.finalize())[..12])
    }
}

async fn check_oidc_revocation_with<F, Fut>(
    oidc: Option<&crate::oidc::OidcManager>,
    sid: &str,
    exp_unix: i64,
    pg_check: Option<F>,
) -> Result<bool>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    if let Some(o) = oidc && o.is_session_revoked(sid) {
        return Ok(true);
    }
    if let Some(check) = pg_check {
        match check().await {
            Ok(true) => {
                if let Some(o) = oidc {
                    o.revoke_session(sid, exp_unix);
                }
                return Ok(true);
            }
            Ok(false) => return Ok(false),
            Err(e) => {
                tracing::error!(error = %e, "failed checking OIDC session revocation in PostgreSQL; failing closed");
                return Err(OrchError::worker_unavailable(
                    "session revocation store unavailable; retry shortly",
                ));
            }
        }
    }
    Ok(false)
}

fn is_recoverable_worker_slot_error(e: &OrchError) -> bool {
    match e.code {
        OrchErrorCode::WorkerUnavailable => true,
        OrchErrorCode::LeaseFenced => !e.message.contains("is self-fenced"),
        OrchErrorCode::NotFound => e.message.contains("is not loaded on worker"),
        _ => false,
    }
}

fn validate_idle_ttl_value(secs: u64) -> Result<()> {
    ensure_bad!(secs <= MAX_IDLE_TTL_SECS, "idle_ttl_secs ({secs}) exceeds maximum allowed value ({MAX_IDLE_TTL_SECS})");
    Ok(())
}

fn validate_name(name: &str, label: &str) -> Result<()> {
    ensure_bad!(
        !name.is_empty() && name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid {label} '{name}': must be 1..64 ASCII alphanumeric, '-' or '_'"
    );
    Ok(())
}

pub(crate) fn validate_env_map(env: &BTreeMap<String, String>) -> Result<()> {
    ensure_bad!(env.len() <= 512, "environment map exceeds maximum allowed entries (512)");
    for (k, v) in env {
        ensure_bad!(
            !k.is_empty() && k.len() <= 256 && !k.contains('=') && !k.contains('\0') && !k.chars().any(char::is_control),
            "invalid environment variable key '{k}'"
        );
        ensure_bad!(v.len() <= 64 * 1024 && !v.contains('\0'), "invalid environment variable value for key '{k}'");
    }
    Ok(())
}

fn validate_worker_endpoint_url(url: &str, field: &str, allow_inprocess: bool) -> Result<()> {
    let trimmed = url.trim();
    if allow_inprocess && trimmed == "inprocess://local" { return Ok(()); }
    crate::endpoint_pool::validate_http_endpoint_with_label(trimmed, field)
}

pub(crate) fn validate_mount_security(mounts: &[VolumeMountRequest], sandbox_encrypted: bool) -> Result<()> {
    let (mut seen_names, mut seen_targets, mut seen_rw_sources) = (BTreeSet::new(), BTreeSet::new(), Vec::<String>::new());
    for m in mounts {
        validate_name(&m.name, "volume name")?;
        ensure_bad!(seen_names.insert(m.name.clone()), "duplicate volume name '{}'", m.name);
        if matches!(m.kind, VolumeKind::ObjectStoreRo | VolumeKind::ObjectStoreRw) {
            let norm = m.source.trim().trim_matches('/');
            rsandbox::storage::object_store::volume_write::validate_prefix(norm)?;
            if m.kind == VolumeKind::ObjectStoreRw {
                for existing in &seen_rw_sources {
                    ensure_bad!(existing != norm && !is_nested_mount_target(existing, norm), "overlapping object_store_rw volume sources '{existing}' and '{norm}'");
                }
                seen_rw_sources.push(norm.to_string());
            }
        }
        let target = rsandbox::config::validate_data_mount_target(&m.resolved_target())?;
        ensure_bad!(seen_targets.insert(target.clone()), "duplicate volume mount target '{target}'");
        for existing in &seen_targets {
            ensure_bad!(existing == &target || !is_nested_mount_target(existing, &target), "overlapping volume mount targets '{existing}' and '{target}'");
        }
        ensure_bad!(
            !(sandbox_encrypted && m.kind == VolumeKind::HostPath && m.resolved_mode() == MountAccessMode::Rw && !m.plaintext),
            "mounting RW host_path '{}' in an --encrypted sandbox requires explicit plaintext=true", m.name
        );
    }
    Ok(())
}

/// Returns `true` if two `ObjectStoreRw` prefixes are equal or one is a directory ancestor of the other.
/// An empty prefix represents the bucket root and overlaps every prefix.
pub fn rw_volume_prefixes_overlap(a: &str, b: &str) -> bool {
    let (na, nb) = (a.trim().trim_matches('/'), b.trim().trim_matches('/'));
    if na.is_empty() || nb.is_empty() {
        return true;
    }
    na == nb || is_nested_mount_target(na, nb)
}

/// Enforces cross-sandbox exclusive ownership of `ObjectStoreRw` prefixes across all active sandboxes.
pub fn check_rw_volume_conflicts<'a>(
    mounts: &[VolumeMountRequest],
    sandboxes: impl IntoIterator<Item = &'a SandboxInstance>,
    exclude_sandbox_id: Option<&str>,
) -> Result<()> {
    let req_rw: Vec<&str> = mounts.iter().filter(|m| m.kind == VolumeKind::ObjectStoreRw).map(|m| m.source.as_str()).collect();
    if req_rw.is_empty() { return Ok(()); }
    for sbx in sandboxes {
        if exclude_sandbox_id == Some(sbx.id.as_str())
            || !(matches!(
                sbx.state,
                SandboxState::Running | SandboxState::Provisioning | SandboxState::Migrating
                    | SandboxState::Hibernating | SandboxState::Stopping | SandboxState::Terminating
                    | SandboxState::WarmPooled
            ) || (sbx.state == SandboxState::Failed && (sbx.pending_shutdown.is_some() || sbx.assigned_node.is_some())))
        {
            continue;
        }
        for existing_m in sbx.mounts.iter().filter(|m| m.kind == VolumeKind::ObjectStoreRw) {
            for &prefix in &req_rw {
                if rw_volume_prefixes_overlap(prefix, &existing_m.source) {
                    return Err(OrchError::conflict(format!(
                        "ObjectStoreRw volume prefix '{}' overlaps active sandbox '{}' prefix '{}'",
                        prefix, sbx.id, existing_m.source
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod oidc_revocation_tests {
    use super::*;
    use crate::oidc::{OidcConfig, OidcCookieSecure, OidcDefaultRole, OidcManager, OidcRbacConfig, OidcUserInfoMode};

    fn test_oidc_mgr() -> OidcManager {
        OidcManager::new(
            OidcConfig {
                issuer_url: "http://127.0.0.1:9999".into(),
                client_id: "client-1".into(),
                client_secret: None,
                redirect_url: None,
                scopes: vec!["openid".into()],
                display_name: "Test SSO".into(),
                disable_token_login: false,
                session_ttl_secs: 3600,
                cookie_secure: OidcCookieSecure::Never,
                ca_cert: None,
                allow_insecure_http: true,
                fetch_userinfo: OidcUserInfoMode::Auto,
                end_session_logout: false,
                rbac: OidcRbacConfig {
                    default_role: OidcDefaultRole::Viewer,
                    ..Default::default()
                },
            },
            b"super-secret-cookie-key-for-test",
            true,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn oidc_revocation_fails_closed_on_pg_error_and_backfills_local_cache() {
        let mgr = test_oidc_mgr();
        let future_exp = Utc::now().timestamp() + 3600;

        // 1. Transient PG error MUST fail closed (WorkerUnavailable), never returning Ok(false).
        let err = check_oidc_revocation_with(
            Some(&mgr),
            "sid-err",
            future_exp,
            Some(|| async { Err(OrchError::internal("pg pool exhausted")) }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, OrchErrorCode::WorkerUnavailable);

        // 2. PG hit returns Ok(true) AND backfills local cache so subsequent checks avoid PG.
        let hit = check_oidc_revocation_with(
            Some(&mgr),
            "sid-revoked",
            future_exp,
            Some(|| async { Ok(true) }),
        )
        .await
        .unwrap();
        assert!(hit);
        assert!(mgr.is_session_revoked("sid-revoked"));

        // Cached hit skips PG closure altogether (even if PG would error now).
        let cached = check_oidc_revocation_with(
            Some(&mgr),
            "sid-revoked",
            future_exp,
            Some(|| async { Err(OrchError::internal("must not be called")) }),
        )
        .await
        .unwrap();
        assert!(cached);

        // 3. PG Ok(false) allows active session.
        let active = check_oidc_revocation_with(
            Some(&mgr),
            "sid-active",
            future_exp,
            Some(|| async { Ok(false) }),
        )
        .await
        .unwrap();
        assert!(!active);
    }
}
