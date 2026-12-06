use crate::error::{OrchError, OrchErrorCode, Result};
use crate::model::{
    AuditEventView, AuditListQuery, AuditListResponse, NodeRecord, NodeState, SandboxInstance,
    SandboxProfile, SandboxState, SandboxType, ShutdownMode, ShutdownSandboxRequest,
    StartSandboxRequest, VolumeMountRequest, WorkerHeartbeatRequest, WorkerHeartbeatResponse,
    WorkerRegisterRequest,
};
use crate::scheduler::{PlacementRequest, Scheduler};
use crate::state::{AuditEvent, ClusterState};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};
use tokio_postgres::config::SslMode;
use tokio_postgres::types::Json;
use tokio_postgres::{AsyncMessage, Client, Config as PgConfig, NoTls, Statement};
use tokio_postgres_rustls::MakeRustlsConnect;

const MIGRATION_ADVISORY_LOCK: i64 = 72_819_000;
const SCHEDULER_ADVISORY_LOCK: i64 = 72_819_001;
const SECRETS_ADVISORY_LOCK: i64 = 72_819_002;
const PG_EVENT_CHANNEL: &str = "rsandbox_events";
const PG_POOL_MAX_IDLE_AGE: Duration = Duration::from_secs(60);
const PG_AUDIT_QUEUE_CAP: usize = 1024;
const PG_NOTIFY_MAX_ERR_BYTES: usize = 512;
pub const MAX_IDLE_TTL_SECS: u64 = 365 * 86_400 * 10;

fn to_pg_i32(v: usize) -> i32 {
    i32::try_from(v).unwrap_or(i32::MAX)
}

fn to_pg_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn validate_idle_ttl(v: u64) -> Result<i64> {
    if v > MAX_IDLE_TTL_SECS {
        return Err(OrchError::bad_request(format!(
            "idle_ttl_secs ({v}) exceeds maximum allowed value ({MAX_IDLE_TTL_SECS})"
        )));
    }
    Ok(v as i64)
}

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS orch_schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orch_cluster_kv (
    k           TEXT PRIMARY KEY,
    v           TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orch_controllers (
    controller_id    TEXT PRIMARY KEY,
    advertise_url    TEXT,
    started_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_heartbeat   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS orch_leader_leases (
    lease_name   TEXT PRIMARY KEY,
    holder_id    TEXT NOT NULL,
    term_epoch   BIGINT NOT NULL DEFAULT 1,
    acquired_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS orch_profiles (
    name         TEXT PRIMARY KEY,
    spec         JSONB NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orch_types (
    name         TEXT PRIMARY KEY,
    profile      TEXT NOT NULL,
    spec         JSONB NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS orch_nodes (
    node_id            TEXT PRIMARY KEY,
    state              TEXT NOT NULL,
    active_sandboxes   INTEGER NOT NULL DEFAULT 0,
    max_sandboxes      INTEGER NOT NULL DEFAULT 1,
    last_heartbeat_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    spec               JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orch_nodes_state_hb ON orch_nodes (state, last_heartbeat_at);

CREATE TABLE IF NOT EXISTS orch_sandboxes (
    id                    TEXT PRIMARY KEY,
    name                  TEXT,
    profile               TEXT NOT NULL,
    sandbox_type          TEXT,
    state                 TEXT NOT NULL,
    assigned_node         TEXT,
    lease_epoch           BIGINT NOT NULL DEFAULT 0,
    is_warm_provisioning  BOOLEAN NOT NULL DEFAULT FALSE,
    transition_owner      TEXT,
    transition_started_at TIMESTAMPTZ,
    idle_ttl_secs         BIGINT NOT NULL DEFAULT 0,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_active_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    spec                  JSONB NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orch_sandboxes_active_name
    ON orch_sandboxes (name) WHERE name IS NOT NULL AND state <> 'terminated';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_state_profile
    ON orch_sandboxes (state, profile);
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_assigned_node
    ON orch_sandboxes (assigned_node) WHERE assigned_node IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_idle_scan
    ON orch_sandboxes (state, last_active_at) WHERE state = 'running' AND idle_ttl_secs > 0;
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_pending_shutdown
    ON orch_sandboxes (id)
    WHERE state = 'failed'
      AND spec->'pending_shutdown' IS NOT NULL
      AND spec->>'pending_shutdown' <> 'null';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_warm_prov
    ON orch_sandboxes (profile) WHERE is_warm_provisioning;
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_type_active
    ON orch_sandboxes (sandbox_type) WHERE sandbox_type IS NOT NULL AND state <> 'terminated';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_profile_active
    ON orch_sandboxes (profile) WHERE state <> 'terminated';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_transitions
    ON orch_sandboxes (id) WHERE transition_owner IS NOT NULL OR transition_started_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS orch_idempotency (
    idem_key      TEXT PRIMARY KEY,
    request_hash  TEXT,
    sandbox_id    TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_orch_idempotency_created ON orch_idempotency (created_at);

CREATE TABLE IF NOT EXISTS orch_audit_events (
    id          BIGSERIAL PRIMARY KEY,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    controller  TEXT NOT NULL,
    kind        TEXT NOT NULL,
    sandbox_id  TEXT,
    node_id     TEXT,
    detail      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_orch_audit_events_ts ON orch_audit_events (ts DESC);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PgBusEvent {
    McpTypeChanged {
        type_name: String,
        #[serde(default)]
        origin_controller_id: String,
    },
    WakeFinished {
        sandbox_id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        err_code: Option<OrchErrorCode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        err_msg: Option<String>,
        #[serde(default)]
        origin_controller_id: String,
    },
}

impl PgBusEvent {
    fn origin_controller_id(&self) -> &str {
        match self {
            PgBusEvent::McpTypeChanged {
                origin_controller_id,
                ..
            }
            | PgBusEvent::WakeFinished {
                origin_controller_id,
                ..
            } => origin_controller_id.as_str(),
        }
    }
}

pub enum PgCreateOutcome {
    Existing(SandboxInstance),
    ClaimedWarm(SandboxInstance),
    Inserted(SandboxInstance),
}

pub struct PgWakeLeaderPlan {
    pub sbx: SandboxInstance,
    pub profile: SandboxProfile,
    pub chosen_node: NodeRecord,
    pub new_epoch: u64,
    pub mounts: Vec<VolumeMountRequest>,
}

pub enum PgWakeDecision {
    AlreadyRunning(Box<SandboxInstance>),
    JoinRemoteWake,
    Leader(Box<PgWakeLeaderPlan>),
}

pub enum PgShutdownDecision {
    AlreadyDone(SandboxInstance),
    Proceed(SandboxInstance),
}

#[derive(Debug, Clone)]
pub struct DrainTarget {
    pub sandbox_id: String,
    pub is_warm: bool,
    pub pending_shutdown: Option<ShutdownSandboxRequest>,
}

#[derive(Debug, Clone)]
pub struct PgMetricsCounts {
    pub nodes_total: usize,
    pub nodes_ready: usize,
    pub sandboxes_total: usize,
    pub sandboxes_running: usize,
    pub sandboxes_hibernated: usize,
    pub sandboxes_warm_pooled: usize,
    pub sandbox_types_total: usize,
    pub active_controllers: usize,
}

fn state_to_db_str(st: SandboxState) -> &'static str {
    match st {
        SandboxState::Created => "created",
        SandboxState::WarmPooled => "warm_pooled",
        SandboxState::Provisioning => "provisioning",
        SandboxState::Running => "running",
        SandboxState::Hibernating => "hibernating",
        SandboxState::Hibernated => "hibernated",
        SandboxState::Stopping => "stopping",
        SandboxState::Stopped => "stopped",
        SandboxState::Migrating => "migrating",
        SandboxState::Terminating => "terminating",
        SandboxState::Terminated => "terminated",
        SandboxState::Failed => "failed",
    }
}

fn node_state_to_db_str(st: NodeState) -> &'static str {
    match st {
        NodeState::Ready => "ready",
        NodeState::Draining => "draining",
        NodeState::Offline => "offline",
    }
}

fn map_pg_err(e: tokio_postgres::Error) -> OrchError {
    if let Some(db_err) = e.as_db_error()
        && db_err.code() == &tokio_postgres::error::SqlState::UNIQUE_VIOLATION
    {
        return OrchError::conflict(format!("database uniqueness conflict: {}", db_err.message()));
    }
    OrchError::internal(format!("postgres error: {e}"))
}

static CACHED_RUSTLS_CFG: OnceLock<std::result::Result<rustls::ClientConfig, String>> =
    OnceLock::new();

fn build_rustls_connector() -> Result<MakeRustlsConnect> {
    let cfg = CACHED_RUSTLS_CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        let cert_res = rustls_native_certs::load_native_certs();
        for cert in cert_res.certs {
            let _ = roots.add(cert);
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol config error: {e}"))
            .map(|b| b.with_root_certificates(roots).with_no_client_auth())
    });
    match cfg {
        Ok(tls_cfg) => Ok(MakeRustlsConnect::new(tls_cfg.clone())),
        Err(msg) => Err(OrchError::internal(msg.clone())),
    }
}

fn parse_pg_config(database_url: &str) -> Result<PgConfig> {
    let mut cfg: PgConfig = database_url
        .parse()
        .map_err(|e| OrchError::bad_request(format!("invalid PostgreSQL URL: {e}")))?;
    cfg.connect_timeout(Duration::from_secs(10));
    cfg.keepalives(true);
    cfg.keepalives_idle(Duration::from_secs(30));
    cfg.keepalives_interval(Duration::from_secs(5));
    cfg.keepalives_retries(3);
    if cfg.get_options().is_none() {
        // Bound lock waits, runaway statements, and abandoned transactions at the PG session layer
        // with zero extra round-trips on connect.
        cfg.options(
            "-c lock_timeout=10000 -c statement_timeout=30000 -c idle_in_transaction_session_timeout=30000",
        );
    }
    Ok(cfg)
}

enum PgConnection {
    Tls(
        Box<
            tokio_postgres::Connection<
                tokio_postgres::Socket,
                <MakeRustlsConnect as tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket>>::Stream,
            >,
        >,
    ),
    Plain(Box<tokio_postgres::Connection<tokio_postgres::Socket, tokio_postgres::tls::NoTlsStream>>),
}

async fn connect_pg_parts(database_url: &str) -> Result<(Client, PgConnection)> {
    let cfg = parse_pg_config(database_url)?;

    match cfg.get_ssl_mode() {
        SslMode::Disable => {
            let (client, conn) = cfg
                .connect(NoTls)
                .await
                .map_err(|e| OrchError::internal(format!("failed connecting to PostgreSQL: {e}")))?;
            Ok((client, PgConnection::Plain(Box::new(conn))))
        }
        // `tokio-postgres` already handles `SslMode::Prefer` server-side `'N'` fallback to
        // plaintext natively inside `cfg.connect(connector)` without silently downgrading real
        // TLS handshake/certificate errors or doubling connect timeouts.
        SslMode::Prefer | SslMode::Require | _ => {
            let connector = build_rustls_connector()?;
            let (client, conn) = cfg.connect(connector).await.map_err(|e| {
                OrchError::internal(format!("failed connecting to PostgreSQL (TLS): {e}"))
            })?;
            Ok((client, PgConnection::Tls(Box::new(conn))))
        }
    }
}

async fn connect_raw_pg(database_url: &str) -> Result<Client> {
    let (client, conn) = connect_pg_parts(database_url).await?;
    match conn {
        PgConnection::Tls(c) => {
            tokio::spawn(async move {
                let _ = c.await;
            });
        }
        PgConnection::Plain(c) => {
            tokio::spawn(async move {
                let _ = c.await;
            });
        }
    }
    Ok(client)
}

struct PooledEntry {
    client: Client,
    stmts: HashMap<&'static str, Statement>,
    returned_at: Instant,
}

/// Bounded asynchronous PostgreSQL connection pool with per-connection prepared statement caching,
/// synchronous return (no Drop race), taint-on-error/cancel safety, and dead/stale connection sweep.
pub struct PgPool {
    database_url: String,
    max_connections: usize,
    acquire_timeout: Duration,
    sem: Arc<Semaphore>,
    idle: Arc<std::sync::Mutex<Vec<PooledEntry>>>,
}

pub struct PooledPgClient {
    client: Option<Client>,
    stmts: HashMap<&'static str, Statement>,
    idle: Arc<std::sync::Mutex<Vec<PooledEntry>>>,
    permit: Option<OwnedSemaphorePermit>,
    tainted: bool,
}

/// Transaction guard for `PooledPgClient`.
///
/// Marks the underlying pooled connection as tainted when opened and only clears the taint
/// after an explicit `commit()` or `rollback_clean()` succeeds. Any unexpected error,
/// panic, or task cancellation drops the connection instead of returning an unresolved
/// transaction state to the idle pool.
pub struct PgTx<'a> {
    tx: tokio_postgres::Transaction<'a>,
    stmts: &'a mut HashMap<&'static str, Statement>,
    tainted: &'a mut bool,
}

impl<'a> std::ops::Deref for PgTx<'a> {
    type Target = tokio_postgres::Transaction<'a>;
    fn deref(&self) -> &Self::Target {
        &self.tx
    }
}

impl PgTx<'_> {
    pub async fn prepare_cached(&mut self, sql: &'static str) -> Result<Statement> {
        if let Some(stmt) = self.stmts.get(sql) {
            return Ok(stmt.clone());
        }
        let stmt = self.tx.prepare(sql).await.map_err(map_pg_err)?;
        if self.stmts.len() < 128 {
            self.stmts.insert(sql, stmt.clone());
        }
        Ok(stmt)
    }

    pub async fn commit(self) -> std::result::Result<(), tokio_postgres::Error> {
        self.tx.commit().await?;
        *self.tainted = false;
        Ok(())
    }

    /// Best-effort clean rollback for logical early returns (`NotFound`, `Conflict`, `AlreadyDone`,
    /// `TooManyRequests`, etc.) so the healthy pooled connection and its prepared statement cache
    /// are returned to `PgPool` instead of being discarded.
    pub async fn rollback_clean(self) {
        if self.tx.rollback().await.is_ok() {
            *self.tainted = false;
        }
    }
}

impl PooledPgClient {
    /// Starts a transaction guarded by `PgTx`, ensuring the pooled connection is discarded
    /// unless `commit()` or `rollback_clean()` completes cleanly.
    pub async fn transaction(&mut self) -> std::result::Result<PgTx<'_>, tokio_postgres::Error> {
        self.tainted = true;
        let client = self.client.as_mut().expect("pooled client active");
        let tx = client.transaction().await?;
        Ok(PgTx {
            tx,
            stmts: &mut self.stmts,
            tainted: &mut self.tainted,
        })
    }

    /// Prepares `sql` once per pooled connection and reuses the server-side `Statement` on
    /// subsequent queries (eliminates Parse/Describe round-trips on hot paths: 2 RTT -> 1 RTT).
    /// Marks the connection tainted across the `.await` so cancellation or error discards it.
    pub async fn prepare_cached(&mut self, sql: &'static str) -> Result<Statement> {
        if let Some(stmt) = self.stmts.get(sql) {
            return Ok(stmt.clone());
        }
        self.tainted = true;
        let client = self.client.as_ref().expect("pooled client active");
        let stmt = client.prepare(sql).await.map_err(map_pg_err)?;
        self.tainted = false;
        if self.stmts.len() < 128 {
            self.stmts.insert(sql, stmt.clone());
        }
        Ok(stmt)
    }

    /// Taint-guarded non-transactional `query`: marks the connection tainted before `.await` and
    /// clears taint only on `Ok`, so query errors or future cancellations never recycle a
    /// poisoned connection or statement cache to the LIFO idle pool.
    pub async fn query<T>(
        &mut self,
        statement: &T,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Vec<tokio_postgres::Row>, tokio_postgres::Error>
    where
        T: ?Sized + tokio_postgres::ToStatement,
    {
        self.tainted = true;
        let res = self
            .client
            .as_ref()
            .expect("pooled client active")
            .query(statement, params)
            .await;
        if res.is_ok() {
            self.tainted = false;
        }
        res
    }

    /// Taint-guarded non-transactional `query_one`.
    pub async fn query_one<T>(
        &mut self,
        statement: &T,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<tokio_postgres::Row, tokio_postgres::Error>
    where
        T: ?Sized + tokio_postgres::ToStatement,
    {
        self.tainted = true;
        let res = self
            .client
            .as_ref()
            .expect("pooled client active")
            .query_one(statement, params)
            .await;
        if res.is_ok() {
            self.tainted = false;
        }
        res
    }

    /// Taint-guarded non-transactional `query_opt`.
    pub async fn query_opt<T>(
        &mut self,
        statement: &T,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<Option<tokio_postgres::Row>, tokio_postgres::Error>
    where
        T: ?Sized + tokio_postgres::ToStatement,
    {
        self.tainted = true;
        let res = self
            .client
            .as_ref()
            .expect("pooled client active")
            .query_opt(statement, params)
            .await;
        if res.is_ok() {
            self.tainted = false;
        }
        res
    }

    /// Taint-guarded non-transactional `execute`.
    pub async fn execute<T>(
        &mut self,
        statement: &T,
        params: &[&(dyn tokio_postgres::types::ToSql + Sync)],
    ) -> std::result::Result<u64, tokio_postgres::Error>
    where
        T: ?Sized + tokio_postgres::ToStatement,
    {
        self.tainted = true;
        let res = self
            .client
            .as_ref()
            .expect("pooled client active")
            .execute(statement, params)
            .await;
        if res.is_ok() {
            self.tainted = false;
        }
        res
    }
}

impl Drop for PooledPgClient {
    fn drop(&mut self) {
        if !self.tainted
            && let Some(client) = self.client.take()
            && !client.is_closed()
        {
            let stmts = std::mem::take(&mut self.stmts);
            let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            guard.push(PooledEntry {
                client,
                stmts,
                returned_at: Instant::now(),
            });
        }
        // Release the semaphore permit AFTER pushing back to `self.idle` so any waking waiter
        // immediately reuses this pooled connection instead of opening a fresh TCP session.
        drop(self.permit.take());
    }
}

impl PgPool {
    pub fn new(database_url: impl Into<String>, max_connections: usize) -> Self {
        Self::new_with_timeout(database_url, max_connections, Duration::from_secs(10))
    }

    pub fn new_with_timeout(
        database_url: impl Into<String>,
        max_connections: usize,
        acquire_timeout: Duration,
    ) -> Self {
        let cap = max_connections.clamp(2, 256);
        Self {
            database_url: database_url.into(),
            max_connections: cap,
            acquire_timeout,
            sem: Arc::new(Semaphore::new(cap)),
            idle: Arc::new(std::sync::Mutex::new(Vec::with_capacity(cap))),
        }
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        let idle = {
            let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|e| !e.client.is_closed() && e.returned_at.elapsed() <= PG_POOL_MAX_IDLE_AGE);
            guard.len()
        };
        let in_use = self.max_connections.saturating_sub(self.sem.available_permits());
        (idle, in_use, self.max_connections)
    }

    pub async fn get(&self) -> Result<PooledPgClient> {
        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.sem).acquire_owned(),
        )
        .await
        .map_err(|_| OrchError::internal("timed out acquiring PostgreSQL connection from pool"))?
        .map_err(|_| OrchError::internal("PostgreSQL connection pool closed"))?;

        let reused = {
            let mut guard = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            // Sweep closed/expired idle connections so LIFO pop never leaks stale entries at the front.
            guard.retain(|e| !e.client.is_closed() && e.returned_at.elapsed() <= PG_POOL_MAX_IDLE_AGE);
            guard.pop()
        };

        if let Some(entry) = reused {
            return Ok(PooledPgClient {
                client: Some(entry.client),
                stmts: entry.stmts,
                idle: Arc::clone(&self.idle),
                permit: Some(permit),
                tainted: false,
            });
        }

        let fresh = connect_raw_pg(&self.database_url).await?;
        Ok(PooledPgClient {
            client: Some(fresh),
            stmts: HashMap::new(),
            idle: Arc::clone(&self.idle),
            permit: Some(permit),
            tainted: false,
        })
    }
}

async fn observe_pg_op<T, Fut>(op: &'static str, span: tracing::Span, fut: Fut) -> Result<T>
where
    Fut: std::future::Future<Output = Result<T>>,
{
    let started = Instant::now();
    let res = tracing::Instrument::instrument(fut, span).await;
    crate::telemetry::record_pg_tx(
        op,
        if res.is_ok() { "ok" } else { "error" },
        started.elapsed().as_secs_f64(),
    );
    res
}

type PendingTouchMap = HashMap<String, (Instant, Option<u64>)>;

/// Authoritative PostgreSQL Active-Active HA state backend & cross-replica coordinator.
pub struct PgStore {
    pub controller_id: String,
    pub advertise_url: Option<String>,
    pub lease_ttl_secs: i64,
    database_url: String,
    pool: PgPool,
    /// Dedicated small connection pool reserved exclusively for HA controller heartbeats and
    /// leader-lease renewals so burst user traffic can never starve controller liveness leases.
    ha_pool: PgPool,
    bus_tx: broadcast::Sender<PgBusEvent>,
    is_reconcile_leader: AtomicBool,
    leader_valid_until: std::sync::Mutex<Option<Instant>>,
    pending_touches: Mutex<PendingTouchMap>,
    /// Serializes `flush_touches()` drain + SQL execution so shutdown/reconcile callers always
    /// observe all previously queued touches committed to PostgreSQL before returning.
    flush_lock: Mutex<()>,
    audit_tx: mpsc::Sender<AuditEvent>,
    audit_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl PgStore {
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_init(
        database_url: &str,
        max_connections: usize,
        controller_id: String,
        advertise_url: Option<String>,
        lease_ttl_secs: u64,
        cluster_token: &str,
        explicit_kek_b64: Option<&str>,
        mcp_notify_tx: broadcast::Sender<String>,
    ) -> Result<(Arc<Self>, String)> {
        Self::connect_and_init_with_seed_kek(
            database_url,
            max_connections,
            controller_id,
            advertise_url,
            lease_ttl_secs,
            cluster_token,
            explicit_kek_b64,
            None,
            mcp_notify_tx,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_init_with_seed_kek(
        database_url: &str,
        max_connections: usize,
        controller_id: String,
        advertise_url: Option<String>,
        lease_ttl_secs: u64,
        cluster_token: &str,
        explicit_kek_b64: Option<&str>,
        seed_default_keychain_kek_b64: Option<&str>,
        mcp_notify_tx: broadcast::Sender<String>,
    ) -> Result<(Arc<Self>, String)> {
        let pool = PgPool::new(database_url, max_connections);
        let ha_pool = PgPool::new_with_timeout(database_url, 2, Duration::from_secs(2));
        let (bus_tx, _) = broadcast::channel(256);
        let (audit_tx, audit_rx) = mpsc::channel(PG_AUDIT_QUEUE_CAP);
        let (shutdown_tx, _) = watch::channel(false);
        let store = Arc::new(Self {
            controller_id,
            advertise_url,
            lease_ttl_secs: to_pg_i64(lease_ttl_secs.max(2)),
            database_url: database_url.to_string(),
            pool,
            ha_pool,
            bus_tx,
            is_reconcile_leader: AtomicBool::new(false),
            leader_valid_until: std::sync::Mutex::new(None),
            pending_touches: Mutex::new(HashMap::new()),
            flush_lock: Mutex::new(()),
            audit_tx,
            audit_task: Mutex::new(None),
            shutdown_tx,
        });

        store.run_migrations().await?;
        let shared_default_kek_b64 = store
            .init_or_verify_cluster_secrets(
                cluster_token,
                explicit_kek_b64,
                seed_default_keychain_kek_b64,
            )
            .await?;
        // Recover any transitional rows left behind by a previous process incarnation sharing this
        // static `--controller-id` (e.g. K8s StatefulSet pod restart) BEFORE refreshing our lease.
        store.recover_own_crashed_transitions().await?;
        store.heartbeat_controller().await?;

        // Attempt initial Reconciler Leader acquisition immediately on boot
        let _ = store
            .try_acquire_or_renew_leader("reconciler", store.lease_ttl_secs)
            .await;

        store.spawn_event_listener(mcp_notify_tx);
        store.spawn_touch_flusher();
        let audit_handle = store.spawn_audit_writer(audit_rx);
        *store.audit_task.lock().await = Some(audit_handle);

        Ok((store, shared_default_kek_b64))
    }

    pub fn is_reconcile_leader(&self) -> bool {
        if !self.is_reconcile_leader.load(Ordering::Acquire) {
            return false;
        }
        let guard = self
            .leader_valid_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.is_some_and(|until| Instant::now() < until)
    }

    fn set_reconcile_leader(&self, won: bool, valid_until: Option<Instant>) {
        {
            let mut guard = self
                .leader_valid_until
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *guard = if won { valid_until } else { None };
        }
        self.is_reconcile_leader.store(won, Ordering::Release);
    }

    pub fn subscribe_bus(&self) -> broadcast::Receiver<PgBusEvent> {
        self.bus_tx.subscribe()
    }

    async fn run_migrations(&self) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_ADVISORY_LOCK])
            .await
            .map_err(map_pg_err)?;
        tx.batch_execute(SCHEMA_V1_SQL).await.map_err(map_pg_err)?;
        tx.execute(
            "INSERT INTO orch_schema_migrations (version) VALUES (1) ON CONFLICT (version) DO NOTHING",
            &[],
        )
        .await
        .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    async fn init_or_verify_cluster_secrets(
        &self,
        cluster_token: &str,
        explicit_kek_b64: Option<&str>,
        seed_default_keychain_kek_b64: Option<&str>,
    ) -> Result<String> {
        let tok_fp = hex::encode(Sha256::digest(cluster_token.as_bytes()));
        let kek_fp = explicit_kek_b64.map(|k| hex::encode(Sha256::digest(k.as_bytes())));

        let initial_default_kek_b64 = if let Some(seed) = seed_default_keychain_kek_b64 {
            seed.to_string()
        } else {
            use base64::Engine;
            let rnd = rsandbox::crypto::random_token_hex(32)
                .map_err(|e| OrchError::internal(format!("CSPRNG failed: {e}")))?;
            base64::engine::general_purpose::STANDARD.encode(rnd.as_bytes())
        };

        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&SECRETS_ADVISORY_LOCK])
            .await
            .map_err(map_pg_err)?;

        // 1) Verify cluster_token consistency across all Active-Active Controller replicas
        tx.execute(
            "INSERT INTO orch_cluster_kv (k, v) VALUES ('cluster_token_sha256', $1) ON CONFLICT (k) DO NOTHING",
            &[&tok_fp],
        )
        .await
        .map_err(map_pg_err)?;
        let saved_tok_fp: String = tx
            .query_one(
                "SELECT v FROM orch_cluster_kv WHERE k = 'cluster_token_sha256'",
                &[],
            )
            .await
            .map_err(map_pg_err)?
            .get(0);
        if saved_tok_fp != tok_fp {
            tx.rollback_clean().await;
            return Err(OrchError::forbidden(
                "PostgreSQL cluster_token fingerprint mismatch: all Controller replicas MUST share the exact same --cluster-token",
            ));
        }

        // 2) Verify explicit master KEK consistency across all Controller replicas (symmetric)
        let recorded_kek_fp = kek_fp.as_deref().unwrap_or("none");
        tx.execute(
            "INSERT INTO orch_cluster_kv (k, v) VALUES ('master_kek_sha256', $1) ON CONFLICT (k) DO NOTHING",
            &[&recorded_kek_fp],
        )
        .await
        .map_err(map_pg_err)?;
        let saved_kek_fp: String = tx
            .query_one(
                "SELECT v FROM orch_cluster_kv WHERE k = 'master_kek_sha256'",
                &[],
            )
            .await
            .map_err(map_pg_err)?
            .get(0);
        if saved_kek_fp != recorded_kek_fp {
            tx.rollback_clean().await;
            return Err(OrchError::forbidden(
                "PostgreSQL master_kek fingerprint mismatch: all Controller replicas MUST share the exact same RSANDBOX_MASTER_KEY / --key-file configuration",
            ));
        }

        // 3) Initialize or load shared cluster-wide fallback Keychain KEK
        tx.execute(
            "INSERT INTO orch_cluster_kv (k, v) VALUES ('default_keychain_kek_b64', $1) ON CONFLICT (k) DO NOTHING",
            &[&initial_default_kek_b64],
        )
        .await
        .map_err(map_pg_err)?;
        let shared_kek: String = tx
            .query_one(
                "SELECT v FROM orch_cluster_kv WHERE k = 'default_keychain_kek_b64'",
                &[],
            )
            .await
            .map_err(map_pg_err)?
            .get(0);
        if let Some(seed) = seed_default_keychain_kek_b64
            && shared_kek != seed
        {
            tx.rollback_clean().await;
            return Err(OrchError::conflict(
                "PostgreSQL already has a different default_keychain_kek_b64; refusing to overwrite or orphan existing local keychain secrets",
            ));
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(shared_kek)
    }

    async fn recover_own_crashed_transitions(&self) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;
        let rows = tx
            .query(
                "SELECT spec, is_warm_provisioning FROM orch_sandboxes \
                 WHERE transition_owner = $1 \
                   AND state IN ('created', 'provisioning', 'hibernating', 'stopping', 'terminating', 'migrating') \
                 ORDER BY id ASC FOR UPDATE",
                &[&self.controller_id],
            )
            .await
            .map_err(map_pg_err)?;
        for r in rows {
            let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
            let is_warm: bool = r.get(1);
            if is_warm || sbx.is_warm_provisioning {
                tx.execute("DELETE FROM orch_sandboxes WHERE id = $1", &[&sbx.id])
                    .await
                    .map_err(map_pg_err)?;
                continue;
            }
            let prev_st = sbx.state;
            sbx.state = SandboxState::Failed;
            sbx.is_warm_provisioning = false;
            sbx.last_error = Some(format!(
                "owning controller '{}' restarted before {prev_st:?} completed",
                self.controller_id
            ));
            sbx.updated_at = now;
            upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    fn spawn_event_listener(self: &Arc<Self>, mcp_notify_tx: broadcast::Sender<String>) {
        let store = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut backoff_ms = 200u64;
            let mut is_reconnect = false;
            while !*shutdown_rx.borrow() {
                match connect_pg_parts(&store.database_url).await {
                    Ok((client, conn)) => {
                        // Start healthy-session timer ONLY after TCP/TLS connect succeeds so a 10s
                        // connect timeout never mistakenly resets exponential backoff to 200ms!
                        let session_started = Instant::now();
                        let (listen_ok, session_res) = match conn {
                            PgConnection::Tls(mut c) => {
                                run_listen_session(
                                    &store,
                                    client,
                                    &mut c,
                                    &mcp_notify_tx,
                                    is_reconnect,
                                    &mut shutdown_rx,
                                )
                                .await
                            }
                            PgConnection::Plain(mut c) => {
                                run_listen_session(
                                    &store,
                                    client,
                                    &mut c,
                                    &mcp_notify_tx,
                                    is_reconnect,
                                    &mut shutdown_rx,
                                )
                                .await
                            }
                        };
                        if let Err(e) = session_res {
                            tracing::warn!(
                                controller_id = %store.controller_id,
                                error = %e,
                                "PostgreSQL LISTEN session ended with error; reconnecting"
                            );
                        }
                        is_reconnect = true;
                        // Only reset exponential backoff if LISTEN actually established AND stayed healthy >= 10s.
                        if listen_ok && session_started.elapsed() >= Duration::from_secs(10) {
                            backoff_ms = 200;
                        }
                    }
                    Err(e) => {
                        // Mark reconnect even when the initial LISTEN connect failed so MCP
                        // subscribers receive a full tool-list refresh once PG recovers.
                        is_reconnect = true;
                        tracing::warn!(
                            controller_id = %store.controller_id,
                            error = %e,
                            "PostgreSQL LISTEN session connect failed; retrying"
                        );
                    }
                }

                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(5_000);
            }
        });
    }

    fn spawn_touch_flusher(self: &Arc<Self>) {
        let store = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(500));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            while !*shutdown_rx.borrow() {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let _ = store.flush_touches().await;
                    }
                }
            }
        });
    }

    fn spawn_audit_writer(
        self: &Arc<Self>,
        mut rx: mpsc::Receiver<AuditEvent>,
    ) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut batch: Vec<AuditEvent> = Vec::with_capacity(64);
            loop {
                if *shutdown_rx.borrow() {
                    loop {
                        batch.clear();
                        while batch.len() < 64 {
                            match rx.try_recv() {
                                Ok(ev) => batch.push(ev),
                                Err(_) => break,
                            }
                        }
                        if batch.is_empty() {
                            break;
                        }
                        store.flush_audit_batch(&batch).await;
                    }
                    break;
                }
                batch.clear();
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {}
                    maybe_ev = rx.recv() => {
                        let Some(first) = maybe_ev else { break; };
                        batch.push(first);
                        while batch.len() < 64 {
                            match rx.try_recv() {
                                Ok(ev) => batch.push(ev),
                                Err(_) => break,
                            }
                        }
                        store.flush_audit_batch(&batch).await;
                    }
                }
            }
        })
    }

    async fn flush_audit_batch(&self, batch: &[AuditEvent]) {
        if batch.is_empty() {
            return;
        }
        let Ok(mut client) = self.pool.get().await else {
            return;
        };
        let Ok(stmt) = client
            .prepare_cached(
                "INSERT INTO orch_audit_events (ts, controller, kind, sandbox_id, node_id, detail) \
                 SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[])",
            )
            .await
        else {
            return;
        };
        let ts: Vec<DateTime<Utc>> = batch.iter().map(|e| e.timestamp).collect();
        let ctrls: Vec<&str> = vec![self.controller_id.as_str(); batch.len()];
        let kinds: Vec<&str> = batch.iter().map(|e| e.kind.as_str()).collect();
        let sbxs: Vec<Option<&str>> = batch.iter().map(|e| e.sandbox_id.as_deref()).collect();
        let nodes: Vec<Option<&str>> = batch.iter().map(|e| e.node_id.as_deref()).collect();
        let details: Vec<&str> = batch.iter().map(|e| e.detail.as_str()).collect();
        let _ = client
            .execute(&stmt, &[&ts, &ctrls, &kinds, &sbxs, &nodes, &details])
            .await;
    }

    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.flush_touches().await;
        let audit_handle = self.audit_task.lock().await.take();
        if let Some(handle) = audit_handle {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
        if let Ok(mut client) = self.ha_pool.get().await {
            let _ = client
                .execute(
                    "DELETE FROM orch_leader_leases WHERE holder_id = $1",
                    &[&self.controller_id],
                )
                .await;
            let _ = client
                .execute(
                    "DELETE FROM orch_controllers WHERE controller_id = $1",
                    &[&self.controller_id],
                )
                .await;
        }
        self.set_reconcile_leader(false, None);
    }

    pub async fn heartbeat_controller(&self) -> Result<()> {
        let span = tracing::debug_span!("pg.tx", op = "heartbeat_controller");
        observe_pg_op("heartbeat_controller", span, async {
            let mut client = self.ha_pool.get().await?;
            let stmt = client
                .prepare_cached(
                    "INSERT INTO orch_controllers (controller_id, advertise_url, started_at, last_heartbeat, expires_at) \
                     VALUES ($1, $2, now(), now(), now() + make_interval(secs => $3)) \
                     ON CONFLICT (controller_id) DO UPDATE \
                       SET advertise_url = EXCLUDED.advertise_url, \
                           last_heartbeat = now(), \
                           expires_at = GREATEST(orch_controllers.expires_at, now() + make_interval(secs => $3))",
                )
                .await?;
            let ttl_secs = self.lease_ttl_secs as f64;
            client
                .execute(&stmt, &[&self.controller_id, &self.advertise_url, &ttl_secs])
                .await
                .map_err(map_pg_err)?;
            Ok(())
        })
        .await
    }

    pub async fn try_acquire_or_renew_leader(
        &self,
        lease_name: &str,
        ttl_secs: i64,
    ) -> Result<bool> {
        let clamped_ttl = ttl_secs.max(2);
        let ttl_f64 = clamped_ttl as f64;
        let started = Instant::now();
        let span = tracing::debug_span!("pg.tx", op = "leader_lease", lease_name = %lease_name);
        let res = observe_pg_op("leader_lease", span, async {
            let mut client = self.ha_pool.get().await?;
            let stmt = client
                .prepare_cached(
                    "INSERT INTO orch_leader_leases (lease_name, holder_id, term_epoch, acquired_at, expires_at) \
                     VALUES ($1, $2, 1, now(), now() + make_interval(secs => $3)) \
                     ON CONFLICT (lease_name) DO UPDATE \
                       SET holder_id = EXCLUDED.holder_id, \
                           term_epoch = CASE WHEN orch_leader_leases.holder_id = EXCLUDED.holder_id \
                                             THEN orch_leader_leases.term_epoch \
                                             ELSE orch_leader_leases.term_epoch + 1 END, \
                           acquired_at = CASE WHEN orch_leader_leases.holder_id = EXCLUDED.holder_id \
                                              THEN orch_leader_leases.acquired_at \
                                              ELSE now() END, \
                           expires_at = now() + make_interval(secs => $3) \
                     WHERE orch_leader_leases.holder_id = EXCLUDED.holder_id \
                        OR orch_leader_leases.expires_at < now() \
                     RETURNING term_epoch",
                )
                .await?;
            let rows = client
                .query(&stmt, &[&lease_name, &self.controller_id, &ttl_f64])
                .await
                .map_err(map_pg_err)?;
            Ok::<bool, OrchError>(!rows.is_empty())
        })
        .await;

        match res {
            Ok(won) => {
                if lease_name == "reconciler" {
                    let valid_until =
                        won.then(|| started + Duration::from_secs(clamped_ttl as u64));
                    self.set_reconcile_leader(won, valid_until);
                }
                Ok(won)
            }
            Err(err) => {
                if lease_name == "reconciler" {
                    self.set_reconcile_leader(false, None);
                }
                Err(err)
            }
        }
    }

    pub fn pool_stats(&self) -> (usize, usize, usize) {
        self.pool.stats()
    }

    pub async fn check_ready(&self) -> Result<(bool, usize)> {
        let fut = async {
            let mut client = self
                .pool
                .get()
                .await
                .map_err(|e| OrchError::worker_unavailable(format!("PostgreSQL pool unavailable: {e}")))?;
            let row = client
                .query_one(
                    "SELECT COUNT(*) FROM orch_controllers WHERE expires_at >= now()",
                    &[],
                )
                .await
                .map_err(|e| OrchError::worker_unavailable(format!("PostgreSQL readiness query failed: {e}")))?;
            let active_ctrls: i64 = row.get(0);
            Ok::<_, OrchError>((self.is_reconcile_leader(), active_ctrls.max(1) as usize))
        };
        tokio::time::timeout(Duration::from_secs(2), fut)
            .await
            .map_err(|_| OrchError::worker_unavailable("PostgreSQL readiness check timed out"))?
    }

    // ---------------- Profiles ----------------

    pub async fn upsert_profile(&self, profile: &SandboxProfile) -> Result<()> {
        profile.limits.validate()?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        upsert_profile_in_tx(&tx, profile).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    pub async fn list_profiles(&self) -> Result<Vec<SandboxProfile>> {
        let mut client = self.pool.get().await?;
        let rows = client
            .query("SELECT spec FROM orch_profiles ORDER BY name ASC", &[])
            .await
            .map_err(map_pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| r.get::<_, Json<SandboxProfile>>(0).0)
            .collect())
    }

    pub async fn get_profile(&self, name: &str) -> Result<SandboxProfile> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached("SELECT spec FROM orch_profiles WHERE name = $1")
            .await?;
        let row = client
            .query_opt(&stmt, &[&name])
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("profile '{name}' not found")))?;
        Ok(row.get::<_, Json<SandboxProfile>>(0).0)
    }

    pub async fn delete_profile(&self, name: &str, force: bool) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let locked = tx
            .query_opt(
                "SELECT 1 FROM orch_profiles WHERE name = $1 FOR UPDATE",
                &[&name],
            )
            .await
            .map_err(map_pg_err)?;
        if locked.is_none() {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!("profile '{name}' not found")));
        }
        if !force {
            let in_use_type: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM orch_types WHERE profile = $1",
                    &[&name],
                )
                .await
                .map_err(map_pg_err)?
                .get(0);
            if in_use_type > 0 {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(format!(
                    "profile '{name}' is referenced by registered sandbox types"
                )));
            }
            let in_use_sbx: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM orch_sandboxes WHERE profile = $1 AND state <> 'terminated'",
                    &[&name],
                )
                .await
                .map_err(map_pg_err)?
                .get(0);
            if in_use_sbx > 0 {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(format!(
                    "profile '{name}' is referenced by active/hibernated sandboxes"
                )));
            }
        }
        tx.execute("DELETE FROM orch_profiles WHERE name = $1", &[&name])
            .await
            .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    // ---------------- SandboxTypes ----------------

    pub async fn upsert_type(&self, stype: &SandboxType) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let Some(prof_row) = tx
            .query_opt(
                "SELECT spec FROM orch_profiles WHERE name = $1 FOR KEY SHARE",
                &[&stype.profile],
            )
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!(
                "sandbox type '{}' references non-existent profile '{}'",
                stype.name, stype.profile
            )));
        };
        let prof: SandboxProfile = prof_row.get::<_, Json<SandboxProfile>>(0).0;
        if let Err(e) = crate::controller::validate_mount_security(&stype.default_mounts, prof.encrypted) {
            tx.rollback_clean().await;
            return Err(e);
        }
        upsert_type_in_tx(&tx, stype).await?;
        let ev = PgBusEvent::McpTypeChanged {
            type_name: stype.name.clone(),
            origin_controller_id: self.controller_id.clone(),
        };
        emit_pg_notify_in_tx(&tx, &ev).await?;
        tx.commit().await.map_err(map_pg_err)?;
        let _ = self.bus_tx.send(ev);
        Ok(())
    }

    pub async fn list_types(&self) -> Result<Vec<SandboxType>> {
        let mut client = self.pool.get().await?;
        let rows = client
            .query("SELECT spec FROM orch_types ORDER BY name ASC", &[])
            .await
            .map_err(map_pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| r.get::<_, Json<SandboxType>>(0).0)
            .collect())
    }

    pub async fn get_type(&self, name: &str) -> Result<SandboxType> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached("SELECT spec FROM orch_types WHERE name = $1")
            .await?;
        let row = client
            .query_opt(&stmt, &[&name])
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("sandbox type '{name}' not found")))?;
        Ok(row.get::<_, Json<SandboxType>>(0).0)
    }

    pub async fn delete_type(&self, name: &str, force: bool) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let locked = tx
            .query_opt(
                "SELECT 1 FROM orch_types WHERE name = $1 FOR UPDATE",
                &[&name],
            )
            .await
            .map_err(map_pg_err)?;
        if locked.is_none() {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!(
                "sandbox type '{name}' not found"
            )));
        }
        if !force {
            let in_use: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM orch_sandboxes WHERE sandbox_type = $1 AND state <> 'terminated'",
                    &[&name],
                )
                .await
                .map_err(map_pg_err)?
                .get(0);
            if in_use > 0 {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(format!(
                    "sandbox type '{name}' is in use by active/hibernated sandboxes (pass force=true to override)"
                )));
            }
        }
        tx.execute("DELETE FROM orch_types WHERE name = $1", &[&name])
            .await
            .map_err(map_pg_err)?;
        let ev = PgBusEvent::McpTypeChanged {
            type_name: name.to_string(),
            origin_controller_id: self.controller_id.clone(),
        };
        emit_pg_notify_in_tx(&tx, &ev).await?;
        tx.commit().await.map_err(map_pg_err)?;
        let _ = self.bus_tx.send(ev);
        Ok(())
    }

    pub async fn get_sandbox_type_binding(&self, id_or_name: &str) -> Result<(String, Option<String>)> {
        let sbx = self.get_sandbox(id_or_name).await?;
        Ok((sbx.id, sbx.sandbox_type))
    }

    // ---------------- Nodes ----------------

    pub async fn register_node(&self, req: WorkerRegisterRequest) -> Result<NodeRecord> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;
        let prev_node = tx
            .query_opt(
                "SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE",
                &[&req.node_id],
            )
            .await
            .map_err(map_pg_err)?
            .map(|r| r.get::<_, Json<NodeRecord>>(0).0);

        if prev_node
            .as_ref()
            .is_some_and(|n| n.capabilities.worker_protocol != req.capabilities.worker_protocol)
        {
            let active_cnt: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM orch_sandboxes \
                     WHERE assigned_node = $1 AND state NOT IN ('terminated', 'hibernated')",
                    &[&req.node_id],
                )
                .await
                .map_err(map_pg_err)?
                .get(0);
            if active_cnt > 0 {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(
                    "drain the existing worker before changing its protocol",
                ));
            }
        }

        let new_state = if prev_node.as_ref().map(|n| n.state) == Some(NodeState::Draining) {
            NodeState::Draining
        } else {
            NodeState::Ready
        };
        let prev_active = prev_node.as_ref().map_or(0, |n| n.active_sandboxes);
        let prev_registered_at = prev_node.as_ref().map_or(now, |n| n.registered_at);
        let rec = NodeRecord {
            image_digests: req.image_digests,
            node_id: req.node_id.clone(),
            rpc_url: req.rpc_url,
            direct_url: req.direct_url,
            state: new_state,
            capabilities: req.capabilities,
            max_sandboxes: req.max_sandboxes.max(1),
            active_sandboxes: prev_active,
            cache_used_bytes: 0,
            cache_budget_bytes: req.cache_budget_bytes,
            labels: req.labels,
            images: req.images,
            cached_sandboxes: Vec::new(),
            cached_datasets: Vec::new(),
            registered_at: prev_registered_at,
            last_heartbeat_at: now,
        };
        let st_str = node_state_to_db_str(rec.state);
        let act_sbx = to_pg_i32(rec.active_sandboxes);
        let max_sbx = to_pg_i32(rec.max_sandboxes);
        tx.execute(
            "INSERT INTO orch_nodes (node_id, state, active_sandboxes, max_sandboxes, last_heartbeat_at, spec) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (node_id) DO UPDATE \
               SET state = EXCLUDED.state, \
                   active_sandboxes = EXCLUDED.active_sandboxes, \
                   max_sandboxes = EXCLUDED.max_sandboxes, \
                   last_heartbeat_at = EXCLUDED.last_heartbeat_at, \
                   spec = EXCLUDED.spec",
            &[&rec.node_id, &st_str, &act_sbx, &max_sbx, &now, &Json(&rec)],
        )
        .await
        .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(rec)
    }

    pub async fn heartbeat_node(
        &self,
        req: WorkerHeartbeatRequest,
        has_store: bool,
    ) -> Result<WorkerHeartbeatResponse> {
        let span = tracing::debug_span!("pg.tx", op = "heartbeat_node", node_id = %req.node_id);
        observe_pg_op(
            "heartbeat_node",
            span,
            self.heartbeat_node_inner(req, has_store),
        )
        .await
    }

    async fn heartbeat_node_inner(
        &self,
        req: WorkerHeartbeatRequest,
        has_store: bool,
    ) -> Result<WorkerHeartbeatResponse> {
        let mut client = self.pool.get().await?;
        let mut tx = client.transaction().await.map_err(map_pg_err)?;
        let now_stmt = tx.prepare_cached("SELECT now()").await?;
        let now: DateTime<Utc> = tx
            .query_one(&now_stmt, &[])
            .await
            .map_err(map_pg_err)?
            .get(0);

        let node_stmt = tx
            .prepare_cached("SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE")
            .await?;
        let Some(node_row) = tx
            .query_opt(&node_stmt, &[&req.node_id])
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!(
                "node '{}' not registered",
                req.node_id
            )));
        };
        let mut node: NodeRecord = node_row.get::<_, Json<NodeRecord>>(0).0;

        let sbx_stmt = tx
            .prepare_cached(
                "SELECT spec FROM orch_sandboxes WHERE assigned_node = $1 AND state <> 'terminated' ORDER BY id ASC FOR UPDATE",
            )
            .await?;
        let sbx_rows = tx
            .query(&sbx_stmt, &[&req.node_id])
            .await
            .map_err(map_pg_err)?;

        let mut in_flight_provisioning = 0usize;
        let mut valid_leases = BTreeMap::new();
        let mut state_mutated: Vec<SandboxInstance> = Vec::new();
        let mut activity_only: Vec<(String, DateTime<Utc>, String)> = Vec::new();

        let busy_set: std::collections::HashSet<&str> =
            req.busy_sandboxes.iter().map(String::as_str).collect();
        for r in sbx_rows {
            let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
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
                // Guard against forward worker clock skew (> 2s ahead of DB time): only reap a
                // missing lease when the worker snapshot is clearly not skewed into the future AND
                // was captured at least 2s after the sandbox's last state transition.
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
                    } else if has_store && sbx.rsandbox_id.is_some() {
                        sbx.state = SandboxState::Hibernated;
                        sbx.assigned_node = None;
                    } else {
                        sbx.state = SandboxState::Stopped;
                    }
                    sbx.updated_at = now;
                    state_mutated.push(sbx);
                    continue;
                }

                valid_leases.insert(sbx.id.clone(), sbx.lease_epoch);
                let mut new_active = sbx.last_active_at;
                if let Some(&reported_ts) = req.lease_activity.get(&sbx.id) {
                    let clamped = reported_ts.min(now);
                    if clamped > new_active {
                        new_active = clamped;
                    }
                }
                if busy_set.contains(sbx.id.as_str()) && now > new_active {
                    new_active = now;
                }
                if new_active > sbx.last_active_at {
                    let ts_str =
                        new_active.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
                    activity_only.push((sbx.id.clone(), new_active, ts_str));
                }
            }
        }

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

        let st_str = node_state_to_db_str(node.state);
        let act_i32 = to_pg_i32(node.active_sandboxes);
        let max_i32 = to_pg_i32(node.max_sandboxes);
        let upd_node_stmt = tx
            .prepare_cached(
                "UPDATE orch_nodes \
                   SET state = $2, active_sandboxes = $3, max_sandboxes = $4, last_heartbeat_at = $5, spec = $6 \
                 WHERE node_id = $1",
            )
            .await?;
        tx.execute(
            &upd_node_stmt,
            &[&node.node_id, &st_str, &act_i32, &max_i32, &now, &Json(&node)],
        )
        .await
        .map_err(map_pg_err)?;

        for sbx in &state_mutated {
            upsert_sandbox_in_tx(&tx, sbx, false, None, None).await?;
        }
        // Activity-only bumps update ONLY last_active_at + spec.last_active_at in 1 batched SQL statement,
        // preserving transition_owner and is_warm_provisioning untouched!
        if !activity_only.is_empty() {
            let ids: Vec<&str> = activity_only.iter().map(|(id, _, _)| id.as_str()).collect();
            let tss: Vec<DateTime<Utc>> = activity_only.iter().map(|(_, ts, _)| *ts).collect();
            let ts_strs: Vec<&str> = activity_only.iter().map(|(_, _, s)| s.as_str()).collect();
            let act_stmt = tx
                .prepare_cached(
                    "UPDATE orch_sandboxes s \
                        SET last_active_at = GREATEST(s.last_active_at, u.ts), \
                            spec = s.spec || CASE WHEN u.ts > s.last_active_at \
                                THEN jsonb_build_object('last_active_at', u.ts_str) \
                                ELSE '{}'::jsonb END \
                     FROM unnest($1::text[], $2::timestamptz[], $3::text[]) AS u(id, ts, ts_str) \
                     WHERE s.id = u.id",
                )
                .await?;
            tx.execute(&act_stmt, &[&ids, &tss, &ts_strs])
                .await
                .map_err(map_pg_err)?;
        }

        tx.commit().await.map_err(map_pg_err)?;
        Ok(WorkerHeartbeatResponse {
            server_time: now,
            valid_leases,
            node_state,
        })
    }

    pub async fn list_nodes(&self) -> Result<Vec<NodeRecord>> {
        let mut client = self.pool.get().await?;
        let rows = client
            .query("SELECT spec FROM orch_nodes ORDER BY node_id ASC", &[])
            .await
            .map_err(map_pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| r.get::<_, Json<NodeRecord>>(0).0)
            .collect())
    }

    pub async fn get_node(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached("SELECT spec FROM orch_nodes WHERE node_id = $1")
            .await?;
        let row = client
            .query_opt(&stmt, &[&node_id])
            .await
            .map_err(map_pg_err)?;
        Ok(row.map(|r| r.get::<_, Json<NodeRecord>>(0).0))
    }

    pub async fn set_node_draining_and_list_evictable(
        &self,
        node_id: &str,
        has_store: bool,
    ) -> Result<Vec<DrainTarget>> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let Some(row) = tx
            .query_opt(
                "SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE",
                &[&node_id],
            )
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!("node '{node_id}' not found")));
        };
        let mut node: NodeRecord = row.get::<_, Json<NodeRecord>>(0).0;
        node.state = NodeState::Draining;
        tx.execute(
            "UPDATE orch_nodes SET state = 'draining', spec = $2 WHERE node_id = $1",
            &[&node_id, &Json(&node)],
        )
        .await
        .map_err(map_pg_err)?;

        let sbx_rows = tx
            .query(
                "SELECT spec FROM orch_sandboxes WHERE assigned_node = $1 AND state <> 'terminated' ORDER BY id ASC FOR UPDATE",
                &[&node_id],
            )
            .await
            .map_err(map_pg_err)?;

        let mut out = Vec::new();
        let now = pg_now_in_tx(&tx).await?;
        for r in sbx_rows {
            let mut s: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
            if matches!(s.state, SandboxState::Running | SandboxState::WarmPooled)
                || (s.state == SandboxState::Failed && s.pending_shutdown.is_some())
                || (has_store && s.state == SandboxState::Stopped)
            {
                out.push(DrainTarget {
                    sandbox_id: s.id,
                    is_warm: s.state == SandboxState::WarmPooled,
                    pending_shutdown: s.pending_shutdown,
                });
            } else if s.state == SandboxState::Failed && s.pending_shutdown.is_none() {
                if has_store && s.rsandbox_id.is_some() {
                    out.push(DrainTarget {
                        sandbox_id: s.id,
                        is_warm: false,
                        pending_shutdown: None,
                    });
                } else {
                    // Detach unmaterialized failed wakes so they cannot permanently wedge node drains.
                    s.assigned_node = None;
                    s.updated_at = now;
                    upsert_sandbox_in_tx(&tx, &s, false, None, None).await?;
                }
            }
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(out)
    }

    pub async fn verify_drain_complete(&self, node_id: &str, has_store: bool) -> Result<NodeRecord> {
        let mut client = self.pool.get().await?;
        let remaining_sql = if has_store {
            "SELECT COUNT(*) FROM orch_sandboxes \
             WHERE assigned_node = $1 AND state NOT IN ('terminated', 'hibernated')"
        } else {
            "SELECT COUNT(*) FROM orch_sandboxes \
             WHERE assigned_node = $1 AND state NOT IN ('terminated', 'stopped')"
        };
        let remaining: i64 = client
            .query_one(remaining_sql, &[&node_id])
            .await
            .map_err(map_pg_err)?
            .get(0);
        if remaining > 0 {
            return Err(OrchError::conflict(
                "drain incomplete: assigned sandboxes still require shutdown acknowledgement",
            ));
        }
        // Reuse the already-held pool connection (avoids acquiring a second permit and self-deadlocking).
        let row = client
            .query_opt("SELECT spec FROM orch_nodes WHERE node_id = $1", &[&node_id])
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
        Ok(row.get::<_, Json<NodeRecord>>(0).0)
    }

    /// Returns all registered nodes with authoritative `active_sandboxes` computed via SQL
    /// `GROUP BY` (including transitional shutting-down slots), matching `begin_wake_tx`.
    pub async fn list_nodes_with_live_counts(&self) -> Result<Vec<NodeRecord>> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT n.spec, COALESCE(c.live_cnt, 0) \
                 FROM orch_nodes n \
                 LEFT JOIN ( \
                     SELECT assigned_node, COUNT(*) AS live_cnt \
                     FROM orch_sandboxes \
                     WHERE state IN ('running', 'provisioning', 'warm_pooled', 'migrating', 'hibernating', 'stopping', 'terminating') \
                     GROUP BY assigned_node \
                 ) c ON c.assigned_node = n.node_id \
                 ORDER BY n.node_id ASC",
            )
            .await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let mut n: NodeRecord = r.get::<_, Json<NodeRecord>>(0).0;
            let live_cnt: i64 = r.get(1);
            n.active_sandboxes = live_cnt.max(0) as usize;
            out.push(n);
        }
        Ok(out)
    }

    pub async fn uncordon_node(&self, node_id: &str) -> Result<NodeRecord> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let Some(row) = tx
            .query_opt(
                "SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE",
                &[&node_id],
            )
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!("node '{node_id}' not found")));
        };
        let mut node: NodeRecord = row.get::<_, Json<NodeRecord>>(0).0;
        node.state = NodeState::Ready;
        tx.execute(
            "UPDATE orch_nodes SET state = 'ready', spec = $2 WHERE node_id = $1",
            &[&node_id, &Json(&node)],
        )
        .await
        .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(node)
    }

    // ---------------- Sandboxes & Atomic Scheduling ----------------

    pub async fn get_sandbox(&self, id_or_name: &str) -> Result<SandboxInstance> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT spec FROM orch_sandboxes \
                 WHERE id = $1 OR (name = $1 AND state <> 'terminated') \
                 ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1",
            )
            .await?;
        let row = client
            .query_opt(&stmt, &[&id_or_name])
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        Ok(row.get::<_, Json<SandboxInstance>>(0).0)
    }

    /// Single-JOIN hot-path lookup collapsing `get_sandbox` + `get_node` + `get_profile` into 1 true RTT (cached statement).
    pub async fn get_active_target(
        &self,
        id_or_name: &str,
    ) -> Result<(SandboxInstance, Option<NodeRecord>, Option<SandboxProfile>)> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT s.spec, n.spec, p.spec \
                 FROM orch_sandboxes s \
                 LEFT JOIN orch_nodes n ON n.node_id = s.assigned_node \
                 LEFT JOIN orch_profiles p ON p.name = s.profile \
                 WHERE s.id = $1 OR (s.name = $1 AND s.state <> 'terminated') \
                 ORDER BY CASE WHEN s.id = $1 THEN 0 ELSE 1 END LIMIT 1",
            )
            .await?;
        let row = client
            .query_opt(&stmt, &[&id_or_name])
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let sbx = row.get::<_, Json<SandboxInstance>>(0).0;
        let node = row.get::<_, Option<Json<NodeRecord>>>(1).map(|j| j.0);
        let profile = row.get::<_, Option<Json<SandboxProfile>>>(2).map(|j| j.0);
        Ok((sbx, node, profile))
    }

    /// Single-JOIN hot-path lookup for pinned MCP `tools/call`, collapsing sandbox + type + node + profile
    /// into 1 true PostgreSQL round-trip (cached statement).
    pub async fn get_mcp_pinned_target(
        &self,
        id_or_name: &str,
    ) -> Result<(
        SandboxInstance,
        Option<SandboxType>,
        Option<NodeRecord>,
        Option<SandboxProfile>,
    )> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT s.spec, t.spec, n.spec, p.spec \
                 FROM orch_sandboxes s \
                 LEFT JOIN orch_types t ON t.name = s.sandbox_type \
                 LEFT JOIN orch_nodes n ON n.node_id = s.assigned_node \
                 LEFT JOIN orch_profiles p ON p.name = s.profile \
                 WHERE s.id = $1 OR (s.name = $1 AND s.state <> 'terminated') \
                 ORDER BY CASE WHEN s.id = $1 THEN 0 ELSE 1 END LIMIT 1",
            )
            .await?;
        let row = client
            .query_opt(&stmt, &[&id_or_name])
            .await
            .map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        let sbx = row.get::<_, Json<SandboxInstance>>(0).0;
        let stype = row.get::<_, Option<Json<SandboxType>>>(1).map(|j| j.0);
        let node = row.get::<_, Option<Json<NodeRecord>>>(2).map(|j| j.0);
        let profile = row.get::<_, Option<Json<SandboxProfile>>>(3).map(|j| j.0);
        Ok((sbx, stype, node, profile))
    }

    pub async fn list_sandboxes(&self) -> Result<Vec<SandboxInstance>> {
        let mut client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT spec FROM orch_sandboxes \
                 WHERE state <> 'warm_pooled' AND NOT is_warm_provisioning \
                 ORDER BY created_at ASC, id ASC",
                &[],
            )
            .await
            .map_err(map_pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| r.get::<_, Json<SandboxInstance>>(0).0)
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_claim_sandbox_tx(
        &self,
        candidate: SandboxInstance,
        auto_start: bool,
        can_claim_warm: bool,
        require_linux_exec: bool,
        published_image_digest: Option<String>,
        profile: &SandboxProfile,
        idempotency_key: Option<&str>,
        request_hash: &str,
        max_running_sandboxes: Option<usize>,
    ) -> Result<PgCreateOutcome> {
        let span = tracing::debug_span!(
            "pg.tx",
            op = "create_or_claim_sandbox",
            sandbox_id = %candidate.id
        );
        observe_pg_op(
            "create_or_claim_sandbox",
            span,
            self.create_or_claim_sandbox_tx_inner(
                candidate,
                auto_start,
                can_claim_warm,
                require_linux_exec,
                published_image_digest,
                profile,
                idempotency_key,
                request_hash,
                max_running_sandboxes,
            ),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_or_claim_sandbox_tx_inner(
        &self,
        mut candidate: SandboxInstance,
        auto_start: bool,
        can_claim_warm: bool,
        require_linux_exec: bool,
        published_image_digest: Option<String>,
        profile: &SandboxProfile,
        idempotency_key: Option<&str>,
        request_hash: &str,
        max_running_sandboxes: Option<usize>,
    ) -> Result<PgCreateOutcome> {
        let _ = validate_idle_ttl(candidate.idle_ttl_secs)?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        // Only serialize on the global scheduler lock when checking running limits or claiming warm slots.
        if auto_start || can_claim_warm {
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&SCHEDULER_ADVISORY_LOCK])
                .await
                .map_err(map_pg_err)?;
        }
        let now = pg_now_in_tx(&tx).await?;

        // 1) Idempotency check (cleans up dangling idempotency rows if the prior sandbox was purged)
        if let Some(ik) = idempotency_key {
            match lookup_idempotency_in_tx(&tx, ik, request_hash).await {
                Ok(Some(existing)) => {
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(PgCreateOutcome::Existing(existing));
                }
                Ok(None) => {}
                Err(e) => {
                    tx.rollback_clean().await;
                    return Err(e);
                }
            }
        }

        // 1b) Lock referenced profile (and sandbox_type if set) FOR KEY SHARE so concurrent
        // delete_profile / delete_type cannot orphan this sandbox, and read authoritative profile spec.
        let prof_row = tx
            .query_opt(
                "SELECT spec FROM orch_profiles WHERE name = $1 FOR KEY SHARE",
                &[&profile.name],
            )
            .await
            .map_err(map_pg_err)?;
        let Some(prof_row) = prof_row else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!(
                "profile '{}' not found",
                profile.name
            )));
        };
        let profile: SandboxProfile = prof_row.get::<_, Json<SandboxProfile>>(0).0;
        if let Err(e) =
            crate::controller::validate_mount_security(&candidate.mounts, profile.encrypted)
        {
            tx.rollback_clean().await;
            return Err(e);
        }

        if let Some(ref tname) = candidate.sandbox_type {
            let type_locked = tx
                .query_opt(
                    "SELECT 1 FROM orch_types WHERE name = $1 FOR KEY SHARE",
                    &[tname],
                )
                .await
                .map_err(map_pg_err)?;
            if type_locked.is_none() {
                tx.rollback_clean().await;
                return Err(OrchError::not_found(format!(
                    "sandbox type '{tname}' not found"
                )));
            }
        }

        // 2) Active name uniqueness check
        if let Some(ref alias) = candidate.name {
            let dup: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM orch_sandboxes WHERE name = $1 AND state <> 'terminated'",
                    &[alias],
                )
                .await
                .map_err(map_pg_err)?
                .get(0);
            if dup > 0 {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(format!(
                    "sandbox named '{alias}' already exists"
                )));
            }
        }

        // 3) Global running limit check (excludes Hibernated / Stopped / Created / WarmPooled)
        if auto_start
            && let Some(limit) = max_running_sandboxes
        {
            let active = count_running_in_tx(&tx, None).await?;
            if active >= limit {
                tx.rollback_clean().await;
                return Err(OrchError::too_many_requests(format!(
                    "controller max_running_sandboxes limit reached ({active}/{limit} active; hibernated sandboxes excluded)"
                )));
            }
        }

        // 4) Try claiming a pre-warmed `WarmPooled` sandbox (SKIP LOCKED prevents AB-BA deadlock with heartbeat_node)
        if can_claim_warm {
            let warm_rows = tx
                .query(
                    "SELECT s.spec, n.spec \
                     FROM orch_sandboxes s \
                     JOIN orch_nodes n ON n.node_id = s.assigned_node \
                     WHERE s.state = 'warm_pooled' AND s.profile = $1 AND n.state = 'ready' \
                     ORDER BY s.updated_at ASC FOR UPDATE OF s SKIP LOCKED",
                    &[&profile.name],
                )
                .await
                .map_err(map_pg_err)?;

            for r in warm_rows {
                let mut warm_sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                let node: NodeRecord = r.get::<_, Json<NodeRecord>>(1).0;
                let digest_ok = published_image_digest
                    .as_ref()
                    .or_else(|| node.image_digests.get(&profile.image))
                    .is_some_and(|d| warm_sbx.image_digest.as_ref() == Some(d));
                if warm_sbx.profile_updated_at == Some(profile.updated_at)
                    && node.capabilities.supports_current_protocol()
                    && digest_ok
                    && (!require_linux_exec || node.capabilities.linux_namespaces)
                {
                    warm_sbx.state = SandboxState::Running;
                    warm_sbx.is_warm_provisioning = false;
                    warm_sbx.name = candidate.name.clone();
                    warm_sbx.sandbox_type = candidate.sandbox_type.clone();
                    warm_sbx.idle_ttl_secs = candidate.idle_ttl_secs;
                    warm_sbx.updated_at = now;
                    warm_sbx.last_active_at = now;

                    if let Some(ik) = idempotency_key {
                        match claim_idempotency_in_tx(&tx, ik, request_hash, &warm_sbx.id, now)
                            .await
                        {
                            Ok(Some(existing)) => {
                                tx.commit().await.map_err(map_pg_err)?;
                                return Ok(PgCreateOutcome::Existing(existing));
                            }
                            Ok(None) => {}
                            Err(e) => {
                                tx.rollback_clean().await;
                                return Err(e);
                            }
                        }
                    }
                    upsert_sandbox_in_tx(&tx, &warm_sbx, false, None, None).await?;
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(PgCreateOutcome::ClaimedWarm(warm_sbx));
                }
            }
        }

        // 5) Insert newly created sandbox record (claim idempotency key first when unlocked so races resolve cleanly)
        candidate.created_at = now;
        candidate.updated_at = now;
        candidate.last_active_at = now;
        if let Some(ik) = idempotency_key {
            match claim_idempotency_in_tx(&tx, ik, request_hash, &candidate.id, now).await {
                Ok(Some(existing)) => {
                    tx.commit().await.map_err(map_pg_err)?;
                    return Ok(PgCreateOutcome::Existing(existing));
                }
                Ok(None) => {}
                Err(e) => {
                    tx.rollback_clean().await;
                    return Err(e);
                }
            }
        }
        upsert_sandbox_in_tx(&tx, &candidate, false, None, None).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(PgCreateOutcome::Inserted(candidate))
    }

    pub async fn rollback_created_sandbox(
        &self,
        sandbox_id: &str,
        idempotency_key: Option<&str>,
    ) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let deleted = tx
            .execute(
                "DELETE FROM orch_sandboxes \
                 WHERE id = $1 AND state IN ('created', 'failed') \
                   AND transition_owner IS NULL \
                   AND (spec->>'rsandbox_id') IS NULL",
                &[&sandbox_id],
            )
            .await
            .map_err(map_pg_err)?;
        if deleted > 0
            && let Some(ik) = idempotency_key
        {
            tx.execute(
                "DELETE FROM orch_idempotency WHERE idem_key = $1 AND sandbox_id = $2",
                &[&ik, &sandbox_id],
            )
            .await
            .map_err(map_pg_err)?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    pub async fn insert_warm_placeholder(&self, inst: &SandboxInstance) -> Result<()> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;
        refresh_controller_lease_in_tx(
            &tx,
            &self.controller_id,
            self.advertise_url.as_deref(),
            self.lease_ttl_secs,
        )
        .await?;
        upsert_sandbox_in_tx(&tx, inst, true, Some(&self.controller_id), Some(now)).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn begin_wake_tx(
        &self,
        sbx_id: &str,
        req: &StartSandboxRequest,
        exclude_node: Option<&str>,
        enforce_running_limit: bool,
        max_running_sandboxes: Option<usize>,
        allow_migrating: bool,
        has_store: bool,
        expected_image_digest: Option<&str>,
    ) -> Result<PgWakeDecision> {
        let span = tracing::debug_span!("pg.tx", op = "begin_wake", sandbox_id = %sbx_id);
        observe_pg_op(
            "begin_wake",
            span,
            self.begin_wake_tx_inner(
                sbx_id,
                req,
                exclude_node,
                enforce_running_limit,
                max_running_sandboxes,
                allow_migrating,
                has_store,
                expected_image_digest,
            ),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn begin_wake_tx_inner(
        &self,
        sbx_id: &str,
        req: &StartSandboxRequest,
        exclude_node: Option<&str>,
        enforce_running_limit: bool,
        max_running_sandboxes: Option<usize>,
        allow_migrating: bool,
        has_store: bool,
        expected_image_digest: Option<&str>,
    ) -> Result<PgWakeDecision> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&SCHEDULER_ADVISORY_LOCK])
            .await
            .map_err(map_pg_err)?;

        let now = pg_now_in_tx(&tx).await?;
        let Some(sbx_row) = tx
            .query_opt(
                "SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE",
                &[&sbx_id],
            )
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!("sandbox '{sbx_id}' not found")));
        };

        let mut sbx: SandboxInstance = sbx_row.get::<_, Json<SandboxInstance>>(0).0;
        let current_owner: Option<String> = sbx_row.get(1);

        let migrating_owned = allow_migrating
            && sbx.state == SandboxState::Migrating
            && current_owner.as_deref() == Some(self.controller_id.as_str());
        if !migrating_owned
            && matches!(
                sbx.state,
                SandboxState::Hibernating
                    | SandboxState::Stopping
                    | SandboxState::Migrating
                    | SandboxState::Terminating
                    | SandboxState::Terminated
                    | SandboxState::WarmPooled
            )
        {
            tx.rollback_clean().await;
            return Err(OrchError::conflict(format!(
                "sandbox '{sbx_id}' is {:?} and cannot be started",
                sbx.state
            )));
        }
        if sbx.pending_shutdown.is_some() {
            tx.rollback_clean().await;
            return Err(OrchError::conflict("shutdown pending"));
        }
        if sbx.state == SandboxState::Running {
            if req.mounts.is_some() {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(
                    "cannot modify mounts while sandbox is Running; stop or hibernate it first",
                ));
            }
            tx.rollback_clean().await;
            return Ok(PgWakeDecision::AlreadyRunning(Box::new(sbx)));
        }

        // Cross-replica Singleflight & in-progress provisioning handling
        if sbx.state == SandboxState::Provisioning {
            if req.mounts.is_some() {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(
                    "cannot modify mounts while sandbox is Provisioning",
                ));
            }
            match current_owner.as_deref() {
                Some(owner) if owner != self.controller_id => {
                    let owner_alive: i64 = tx
                        .query_one(
                            "SELECT COUNT(*) FROM orch_controllers WHERE controller_id = $1 AND expires_at >= now()",
                            &[&owner],
                        )
                        .await
                        .map_err(map_pg_err)?
                        .get(0);
                    if owner_alive > 0 {
                        tx.rollback_clean().await;
                        return Ok(PgWakeDecision::JoinRemoteWake);
                    }
                    // Previous wake leader crashed mid-flight: take over cleanly!
                    sbx.state = SandboxState::Failed;
                }
                Some(_) if enforce_running_limit => {
                    // Local per-sandbox Singleflight guarantees no other task in this controller
                    // is concurrently waking `sbx_id`. If the row is still `Provisioning` owned by
                    // us (e.g., a prior `complete_wake_tx` failed on a transient DB error), recover
                    // it cleanly and bump `lease_epoch` to fence any stale worker RPC.
                    sbx.state = SandboxState::Failed;
                }
                Some(_) => {
                    tx.rollback_clean().await;
                    return Err(OrchError::conflict(format!(
                        "sandbox '{sbx_id}' is already Provisioning on this controller"
                    )));
                }
                None => {
                    tx.rollback_clean().await;
                    return Err(OrchError::conflict(format!(
                        "sandbox '{sbx_id}' is Provisioning without an active transition owner"
                    )));
                }
            }
        }

        if enforce_running_limit
            && let Some(limit) = max_running_sandboxes
        {
            let active = count_running_in_tx(&tx, Some(sbx_id)).await?;
            if active >= limit {
                tx.rollback_clean().await;
                return Err(OrchError::too_many_requests(format!(
                    "controller max_running_sandboxes limit reached ({active}/{limit} active; hibernated sandboxes excluded)"
                )));
            }
        }

        let Some(prof_row) = tx
            .query_opt(
                "SELECT spec FROM orch_profiles WHERE name = $1 FOR KEY SHARE",
                &[&sbx.profile],
            )
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!(
                "profile '{}' not found",
                sbx.profile
            )));
        };
        let profile: SandboxProfile = prof_row.get::<_, Json<SandboxProfile>>(0).0;

        // Compute authoritative live slot counts across all replicas via a single GROUP BY join.
        // Exclude `sbx_id` itself so a `Migrating`/`Provisioning` sandbox is never double-counted
        // against the node it is transitioning on.
        let node_rows = tx
            .query(
                "SELECT n.spec, COALESCE(c.live_cnt, 0) \
                 FROM orch_nodes n \
                 LEFT JOIN ( \
                     SELECT assigned_node, COUNT(*) AS live_cnt \
                     FROM orch_sandboxes \
                     WHERE state IN ('running', 'provisioning', 'warm_pooled', 'migrating', 'hibernating', 'stopping', 'terminating') \
                       AND id <> $2 \
                     GROUP BY assigned_node \
                 ) c ON c.assigned_node = n.node_id \
                 WHERE n.state = 'ready' OR n.node_id = $1",
                &[&sbx.assigned_node, &sbx_id],
            )
            .await
            .map_err(map_pg_err)?;
        let mut nodes_map = BTreeMap::new();
        for nr in node_rows {
            let mut n: NodeRecord = nr.get::<_, Json<NodeRecord>>(0).0;
            let live_cnt: i64 = nr.get(1);
            n.active_sandboxes = live_cnt.max(0) as usize;
            nodes_map.insert(n.node_id.clone(), n);
        }

        if sbx
            .assigned_node
            .as_ref()
            .and_then(|id| nodes_map.get(id))
            .is_some_and(|n| !n.capabilities.supports_current_protocol())
        {
            tx.rollback_clean().await;
            return Err(OrchError::conflict(
                "hibernate on the legacy worker before transferring its lease",
            ));
        }

        let mounts = match &req.mounts {
            Some(m) => m.clone(),
            None => sbx.mounts.clone(),
        };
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

        let req_cg_controllers = profile.limits.required_controllers();
        let require_cg_v2 = profile.limits.cgroup_mode == rsandbox::config::CgroupMode::Required;
        let picked = match Scheduler::select_node(
            &nodes_map,
            &PlacementRequest {
                sandbox_id: &sbx.id,
                rsandbox_id: sbx.rsandbox_id.as_deref(),
                image: &profile.image,
                expected_image_digest: expected_image_digest.or(sbx.image_digest.as_deref()),
                node_selector: &sbx.node_selector,
                mounts: &mounts,
                require_linux_exec: req.require_linux_exec,
                require_cgroup_v2: require_cg_v2,
                required_cgroup_controllers: &req_cg_controllers,
                preferred_node: preferred,
                soft_preferred_node: soft_preferred,
                exclude_node,
            },
        ) {
            Ok(n) => n.clone(),
            Err(e) => {
                tx.rollback_clean().await;
                return Err(e);
            }
        };

        let new_epoch = sbx.lease_epoch + 1;
        sbx.state = SandboxState::Provisioning;
        sbx.is_warm_provisioning = !enforce_running_limit;
        sbx.mounts = mounts.clone();
        sbx.lease_epoch = new_epoch;
        sbx.assigned_node = Some(picked.node_id.clone());
        sbx.updated_at = now;
        sbx.last_error = None;

        // Atomically extend our own `orch_controllers.expires_at` in the SAME transaction that
        // stamps `transition_owner = self.controller_id`, eliminating peer takeover split-brain
        // even if the background HA heartbeat loop experienced jitter.
        refresh_controller_lease_in_tx(
            &tx,
            &self.controller_id,
            self.advertise_url.as_deref(),
            self.lease_ttl_secs,
        )
        .await?;
        upsert_sandbox_in_tx(
            &tx,
            &sbx,
            !enforce_running_limit,
            Some(&self.controller_id),
            Some(now),
        )
        .await?;

        tx.commit().await.map_err(map_pg_err)?;
        Ok(PgWakeDecision::Leader(Box::new(PgWakeLeaderPlan {
            sbx,
            profile,
            chosen_node: picked,
            new_epoch,
            mounts,
        })))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_wake_tx(
        &self,
        sbx_id: &str,
        expected_epoch: u64,
        chosen_node_id: &str,
        profile_updated_at: DateTime<Utc>,
        wake_ok: std::result::Result<(String, Option<u64>, Option<String>), OrchError>,
        target_warm_pool: bool,
    ) -> Result<SandboxInstance> {
        let span = tracing::debug_span!(
            "pg.tx",
            op = "complete_wake",
            sandbox_id = %sbx_id,
            node_id = %chosen_node_id,
            lease_epoch = expected_epoch
        );
        observe_pg_op("complete_wake", span, async {
            let mut last_err = None;
            for attempt in 0..3u64 {
                match self
                    .complete_wake_tx_inner(
                        sbx_id,
                        expected_epoch,
                        chosen_node_id,
                        profile_updated_at,
                        &wake_ok,
                        target_warm_pool,
                    )
                    .await
                {
                    Ok(sbx) => return Ok(sbx),
                    Err(e) if e.code == OrchErrorCode::Internal && attempt < 2 => {
                        last_err = Some(e);
                        tokio::time::sleep(Duration::from_millis(50 * (attempt + 1))).await;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(last_err.unwrap_or_else(|| OrchError::internal("complete_wake_tx failed")))
        })
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_wake_tx_inner(
        &self,
        sbx_id: &str,
        expected_epoch: u64,
        chosen_node_id: &str,
        profile_updated_at: DateTime<Utc>,
        wake_ok: &std::result::Result<(String, Option<u64>, Option<String>), OrchError>,
        target_warm_pool: bool,
    ) -> Result<SandboxInstance> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;

        // Lock `orch_nodes` (FOR KEY SHARE) BEFORE `orch_sandboxes` (FOR UPDATE) to obey the
        // global lock order (`orch_nodes` -> `orch_sandboxes`) shared by `heartbeat_node` and
        // `reconcile_housekeeping_tx`, preventing both AB-BA deadlocks and committing `Running`
        // onto a node that was already marked `offline`.
        let node_is_offline = if wake_ok.is_ok() {
            let node_row = tx
                .query_opt(
                    "SELECT state FROM orch_nodes WHERE node_id = $1 FOR KEY SHARE",
                    &[&chosen_node_id],
                )
                .await
                .map_err(map_pg_err)?;
            node_row.is_none_or(|r| r.get::<_, String>(0) == "offline")
        } else {
            false
        };

        let row_opt = tx
            .query_opt(
                "SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE",
                &[&sbx_id],
            )
            .await
            .map_err(map_pg_err)?;
        let Some(row) = row_opt else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!("sandbox '{sbx_id}' disappeared")));
        };
        let mut sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
        let owner: Option<String> = row.get(1);
        // CRITICAL: Verify BOTH state (`Provisioning`) AND ownership (`self.controller_id`) AND
        // `lease_epoch` so a delayed wake completion from an expired replica can NEVER resurrect
        // a `Terminated`/`Hibernated` sandbox (shutdown does not bump `lease_epoch`).
        let owns_provisioning = sbx.state == SandboxState::Provisioning
            && sbx.lease_epoch == expected_epoch
            && owner.as_deref() == Some(self.controller_id.as_str());

        match wake_ok {
            Ok((rsandbox_id, sync_rev, image_digest)) => {
                let mut bus_ev = None;
                let mut offline_err = None;
                if owns_provisioning {
                    sbx.rsandbox_id = Some(rsandbox_id.clone());
                    sbx.sync_revision = (*sync_rev).or(sbx.sync_revision);
                    sbx.profile_updated_at = Some(profile_updated_at);
                    if let Some(d) = image_digest {
                        sbx.image_digest = Some(d.clone());
                    }
                    sbx.is_warm_provisioning = false;
                    sbx.updated_at = now;
                    if node_is_offline {
                        let msg = format!(
                            "worker node '{chosen_node_id}' went offline before wake completed"
                        );
                        sbx.state = if target_warm_pool {
                            SandboxState::Terminated
                        } else {
                            SandboxState::Failed
                        };
                        sbx.assigned_node = None;
                        sbx.last_error = Some(msg.clone());
                        upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                        let ev = PgBusEvent::WakeFinished {
                            sandbox_id: sbx_id.to_string(),
                            ok: false,
                            err_code: Some(OrchErrorCode::WorkerUnavailable),
                            err_msg: Some(truncate_utf8(&msg, PG_NOTIFY_MAX_ERR_BYTES)),
                            origin_controller_id: self.controller_id.clone(),
                        };
                        emit_pg_notify_in_tx(&tx, &ev).await?;
                        bus_ev = Some(ev);
                        offline_err = Some(OrchError::worker_unavailable(msg));
                    } else {
                        sbx.state = if target_warm_pool {
                            SandboxState::WarmPooled
                        } else {
                            SandboxState::Running
                        };
                        sbx.assigned_node = Some(chosen_node_id.to_string());
                        sbx.last_node = Some(chosen_node_id.to_string());
                        sbx.last_active_at = now;
                        sbx.last_error = None;
                        upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                        let ev = PgBusEvent::WakeFinished {
                            sandbox_id: sbx_id.to_string(),
                            ok: true,
                            err_code: None,
                            err_msg: None,
                            origin_controller_id: self.controller_id.clone(),
                        };
                        emit_pg_notify_in_tx(&tx, &ev).await?;
                        bus_ev = Some(ev);
                    }
                }
                if bus_ev.is_some() {
                    tx.commit().await.map_err(map_pg_err)?;
                } else {
                    tx.rollback_clean().await;
                }
                if let Some(ev) = bus_ev {
                    let _ = self.bus_tx.send(ev);
                    if let Some(err) = offline_err {
                        return Err(err);
                    }
                    return Ok(sbx);
                }
                if sbx.state == SandboxState::Running && sbx.lease_epoch == expected_epoch {
                    return Ok(sbx);
                }
                Err(OrchError::lease_fenced(format!(
                    "sandbox '{sbx_id}' state/ownership/epoch changed during wake (state={:?}, epoch={}, expected={expected_epoch})",
                    sbx.state, sbx.lease_epoch
                )))
            }
            Err(err) => {
                let mut bus_ev = None;
                if owns_provisioning {
                    sbx.state = SandboxState::Failed;
                    sbx.is_warm_provisioning = false;
                    sbx.last_error = Some(err.message.clone());
                    sbx.updated_at = now;
                    upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                    let ev = PgBusEvent::WakeFinished {
                        sandbox_id: sbx_id.to_string(),
                        ok: false,
                        err_code: Some(err.code),
                        err_msg: Some(truncate_utf8(&err.message, PG_NOTIFY_MAX_ERR_BYTES)),
                        origin_controller_id: self.controller_id.clone(),
                    };
                    emit_pg_notify_in_tx(&tx, &ev).await?;
                    bus_ev = Some(ev);
                }
                if bus_ev.is_some() {
                    tx.commit().await.map_err(map_pg_err)?;
                } else {
                    tx.rollback_clean().await;
                }
                if let Some(ev) = bus_ev {
                    let _ = self.bus_tx.send(ev);
                }
                Err(err.clone())
            }
        }
    }

    pub async fn await_remote_wake(&self, sbx_id: &str, timeout: Duration) -> Result<SandboxInstance> {
        let mut rx = self.bus_tx.subscribe();
        let deadline_sleep = tokio::time::sleep(timeout);
        tokio::pin!(deadline_sleep);
        // LISTEN/NOTIFY delivers WakeFinished immediately; poll PG at 1s as a safety fallback.
        let mut poll_ticker = tokio::time::interval(Duration::from_secs(1));
        poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = &mut deadline_sleep => {
                    return Err(OrchError::new(
                        OrchErrorCode::Timeout,
                        format!("timed out awaiting cross-controller wake of sandbox '{sbx_id}'"),
                    ));
                }
                msg = rx.recv() => {
                    if let Ok(PgBusEvent::WakeFinished { sandbox_id, ok, err_code, err_msg, .. }) = msg
                        && sandbox_id == sbx_id
                    {
                        if ok {
                            return self.get_sandbox(sbx_id).await;
                        }
                        let code = err_code.unwrap_or(OrchErrorCode::WorkerUnavailable);
                        let msg = err_msg.unwrap_or_else(|| "remote wake failed".to_string());
                        return Err(OrchError::new(code, msg));
                    }
                }
                _ = poll_ticker.tick() => {
                    let mut client = self.pool.get().await?;
                    if let Some(row) = client
                        .query_opt(
                            "SELECT s.spec, s.transition_owner, \
                                    EXISTS(SELECT 1 FROM orch_controllers c WHERE c.controller_id = s.transition_owner AND c.expires_at >= now()) \
                             FROM orch_sandboxes s WHERE s.id = $1",
                            &[&sbx_id],
                        )
                        .await
                        .map_err(map_pg_err)?
                    {
                        let sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
                        let owner: Option<String> = row.get(1);
                        let owner_alive: bool = row.get(2);
                        if sbx.state == SandboxState::Running {
                            return Ok(sbx);
                        }
                        if sbx.state != SandboxState::Provisioning {
                            let msg = sbx.last_error.unwrap_or_else(|| {
                                format!("wake ended in state {:?}", sbx.state)
                            });
                            return Err(OrchError::worker_unavailable(msg));
                        }
                        if owner.is_some() && !owner_alive {
                            return Err(OrchError::worker_unavailable(
                                "remote controller crashed mid-wake; retryable",
                            ));
                        }
                    } else {
                        return Err(OrchError::not_found(format!("sandbox '{sbx_id}' not found")));
                    }
                }
            }
        }
    }

    pub async fn begin_shutdown_tx(
        &self,
        id_or_name: &str,
        req: &ShutdownSandboxRequest,
        expected_state: Option<SandboxState>,
        idle_only: bool,
    ) -> Result<PgShutdownDecision> {
        let span = tracing::debug_span!("pg.tx", op = "begin_shutdown", sandbox_id = %id_or_name);
        observe_pg_op(
            "begin_shutdown",
            span,
            self.begin_shutdown_tx_inner(id_or_name, req, expected_state, idle_only),
        )
        .await
    }

    async fn begin_shutdown_tx_inner(
        &self,
        id_or_name: &str,
        req: &ShutdownSandboxRequest,
        expected_state: Option<SandboxState>,
        idle_only: bool,
    ) -> Result<PgShutdownDecision> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;

        let mut cur = match resolve_sandbox_row_in_tx(&tx, id_or_name, true).await {
            Ok(s) => s,
            Err(e) => {
                tx.rollback_clean().await;
                return Err(e);
            }
        };

        if expected_state.is_some_and(|exp| cur.state != exp) {
            tx.rollback_clean().await;
            return Err(OrchError::conflict("sandbox state changed"));
        }
        if idle_only {
            let idle_secs = cur.idle_ttl_secs;
            let clamped_secs = idle_secs.min(MAX_IDLE_TTL_SECS) as i64;
            if cur.state != SandboxState::Running
                || idle_secs == 0
                || now - cur.last_active_at < ChronoDuration::seconds(clamped_secs)
            {
                tx.rollback_clean().await;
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
                tx.rollback_clean().await;
                return Err(OrchError::conflict(
                    "a different shutdown operation is pending",
                ));
            }
        }

        if cur.state == SandboxState::Hibernated && req.mode == ShutdownMode::Hibernate {
            tx.rollback_clean().await;
            return Ok(PgShutdownDecision::AlreadyDone(cur));
        }
        if cur.state == SandboxState::Stopped && req.mode == ShutdownMode::Stop {
            tx.rollback_clean().await;
            return Ok(PgShutdownDecision::AlreadyDone(cur));
        }
        if cur.state == SandboxState::Terminated {
            tx.rollback_clean().await;
            return Ok(PgShutdownDecision::AlreadyDone(cur));
        }
        if req.mode == ShutdownMode::Hibernate && cur.rsandbox_id.is_none() {
            tx.rollback_clean().await;
            return Err(OrchError::conflict(
                "sandbox has no checkpoint to hibernate",
            ));
        }
        if req.mode == ShutdownMode::Hibernate && cur.assigned_node.is_none() {
            tx.rollback_clean().await;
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
            tx.rollback_clean().await;
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is already in transitional state {:?}",
                cur.id, cur.state
            )));
        }

        let snapshot_before = cur.clone();
        cur.pending_shutdown = Some(req.clone());
        cur.state = match req.mode {
            ShutdownMode::Hibernate => SandboxState::Hibernating,
            ShutdownMode::Stop => SandboxState::Stopping,
            ShutdownMode::Destroy => SandboxState::Terminating,
        };
        cur.updated_at = now;
        refresh_controller_lease_in_tx(
            &tx,
            &self.controller_id,
            self.advertise_url.as_deref(),
            self.lease_ttl_secs,
        )
        .await?;
        upsert_sandbox_in_tx(&tx, &cur, false, Some(&self.controller_id), Some(now)).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(PgShutdownDecision::Proceed(snapshot_before))
    }

    pub async fn complete_shutdown_tx(
        &self,
        sbx_id: &str,
        mode: ShutdownMode,
        new_rev: Option<u64>,
        err_opt: Option<&OrchError>,
        into_migrating: bool,
    ) -> Result<SandboxInstance> {
        let span = tracing::debug_span!("pg.tx", op = "complete_shutdown", sandbox_id = %sbx_id);
        observe_pg_op("complete_shutdown", span, async {
            let mut last_err = None;
            for attempt in 0..3u64 {
                match self
                    .complete_shutdown_tx_inner(sbx_id, mode, new_rev, err_opt, into_migrating)
                    .await
                {
                    Ok(s) => return Ok(s),
                    Err(e) if e.code == OrchErrorCode::Internal && attempt < 2 => {
                        last_err = Some(e);
                        tokio::time::sleep(Duration::from_millis(50 * (attempt + 1))).await;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(last_err.unwrap_or_else(|| OrchError::internal("complete_shutdown_tx failed")))
        })
        .await
    }

    async fn complete_shutdown_tx_inner(
        &self,
        sbx_id: &str,
        mode: ShutdownMode,
        new_rev: Option<u64>,
        err_opt: Option<&OrchError>,
        into_migrating: bool,
    ) -> Result<SandboxInstance> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;

        let Some(row) = tx
            .query_opt(
                "SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE",
                &[&sbx_id],
            )
            .await
            .map_err(map_pg_err)?
        else {
            tx.rollback_clean().await;
            return Err(OrchError::not_found(format!(
                "sandbox '{sbx_id}' disappeared"
            )));
        };
        let mut s: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
        let owner: Option<String> = row.get(1);

        let expected_state = match mode {
            ShutdownMode::Hibernate => SandboxState::Hibernating,
            ShutdownMode::Stop => SandboxState::Stopping,
            ShutdownMode::Destroy => SandboxState::Terminating,
        };
        if s.state != expected_state || owner.as_deref() != Some(self.controller_id.as_str()) {
            tx.rollback_clean().await;
            return Err(OrchError::lease_fenced(format!(
                "shutdown transition ownership lost for sandbox '{sbx_id}' (state={:?}, owner={:?})",
                s.state, owner
            )));
        }

        if let Some(err) = err_opt {
            s.state = SandboxState::Failed;
            s.last_error = Some(err.message.clone());
            s.updated_at = now;
            upsert_sandbox_in_tx(&tx, &s, false, None, None).await?;
            tx.commit().await.map_err(map_pg_err)?;
            return Ok(s);
        }

        s.sync_revision = new_rev.or(s.sync_revision);
        s.updated_at = now;
        s.pending_shutdown = None;
        s.last_error = None;
        let (next_owner, next_started) = match mode {
            ShutdownMode::Hibernate if into_migrating => {
                s.state = SandboxState::Migrating;
                s.assigned_node = None;
                refresh_controller_lease_in_tx(
                    &tx,
                    &self.controller_id,
                    self.advertise_url.as_deref(),
                    self.lease_ttl_secs,
                )
                .await?;
                (Some(self.controller_id.as_str()), Some(now))
            }
            ShutdownMode::Hibernate => {
                s.state = SandboxState::Hibernated;
                s.assigned_node = None;
                (None, None)
            }
            ShutdownMode::Stop => {
                s.state = SandboxState::Stopped;
                (None, None)
            }
            ShutdownMode::Destroy => {
                s.state = SandboxState::Terminated;
                s.assigned_node = None;
                (None, None)
            }
        };
        upsert_sandbox_in_tx(&tx, &s, false, next_owner, next_started).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(s)
    }

    /// Atomically claims `SandboxState::Migrating` on an already-hibernated/created/failed sandbox.
    pub async fn begin_migrate_tx(&self, sbx_id: &str) -> Result<SandboxState> {
        let span = tracing::debug_span!("pg.tx", op = "begin_migrate", sandbox_id = %sbx_id);
        observe_pg_op("begin_migrate", span, async {
            let mut client = self.pool.get().await?;
            let tx = client.transaction().await.map_err(map_pg_err)?;
            let now = pg_now_in_tx(&tx).await?;
            let mut s = match resolve_sandbox_row_in_tx(&tx, sbx_id, true).await {
                Ok(s) => s,
                Err(e) => {
                    tx.rollback_clean().await;
                    return Err(e);
                }
            };
            if s.pending_shutdown.is_some() {
                tx.rollback_clean().await;
                return Err(OrchError::conflict("shutdown pending"));
            }
            if !matches!(
                s.state,
                SandboxState::Hibernated | SandboxState::Created | SandboxState::Failed
            ) {
                tx.rollback_clean().await;
                return Err(OrchError::conflict(format!(
                    "sandbox '{}' is {:?} and cannot begin migration",
                    s.id, s.state
                )));
            }
            let prev = s.state;
            s.state = SandboxState::Migrating;
            s.updated_at = now;
            refresh_controller_lease_in_tx(
                &tx,
                &self.controller_id,
                self.advertise_url.as_deref(),
                self.lease_ttl_secs,
            )
            .await?;
            upsert_sandbox_in_tx(&tx, &s, false, Some(&self.controller_id), Some(now)).await?;
            tx.commit().await.map_err(map_pg_err)?;
            Ok(prev)
        })
        .await
    }

    /// Reverts a `Migrating` sandbox back to `revert_state` if migration could not enter wake.
    pub async fn abort_migrate_tx(&self, sbx_id: &str, revert_state: SandboxState) {
        let Ok(mut client) = self.pool.get().await else {
            return;
        };
        let Ok(tx) = client.transaction().await else {
            return;
        };
        let Ok(now) = pg_now_in_tx(&tx).await else {
            return;
        };
        let row = match tx
            .query_opt(
                "SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE",
                &[&sbx_id],
            )
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                tx.rollback_clean().await;
                return;
            }
            Err(_) => return,
        };
        let mut s: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
        let owner: Option<String> = row.get(1);
        if s.state == SandboxState::Migrating
            && owner.as_deref() == Some(self.controller_id.as_str())
        {
            s.state = revert_state;
            s.updated_at = now;
            if upsert_sandbox_in_tx(&tx, &s, false, None, None).await.is_ok() {
                let _ = tx.commit().await;
            }
        } else {
            tx.rollback_clean().await;
        }
    }

    pub async fn mark_stale_for_rewake(
        &self,
        sandbox_id: &str,
        failed_epoch: u64,
        has_store: bool,
    ) {
        let Ok(mut client) = self.pool.get().await else {
            return;
        };
        let Ok(tx) = client.transaction().await else {
            return;
        };
        let Ok(now) = pg_now_in_tx(&tx).await else {
            return;
        };
        let row = match tx
            .query_opt(
                "SELECT spec FROM orch_sandboxes WHERE id = $1 FOR UPDATE",
                &[&sandbox_id],
            )
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) => {
                tx.rollback_clean().await;
                return;
            }
            Err(_) => return,
        };
        let mut s: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
        if let Some(ref nid) = s.assigned_node
            && let Ok(Some(nr)) = tx
                .query_opt("SELECT spec FROM orch_nodes WHERE node_id = $1", &[nid])
                .await
        {
            let node: NodeRecord = nr.get::<_, Json<NodeRecord>>(0).0;
            if !node.capabilities.supports_current_protocol() {
                tx.rollback_clean().await;
                return;
            }
        }
        if s.lease_epoch == failed_epoch && s.state == SandboxState::Running {
            if has_store && s.rsandbox_id.is_some() {
                s.state = SandboxState::Hibernated;
                s.assigned_node = None;
            } else {
                s.state = SandboxState::Stopped;
            }
            s.updated_at = now;
            if upsert_sandbox_in_tx(&tx, &s, false, None, None).await.is_ok() {
                let _ = tx.commit().await;
            }
        } else {
            tx.rollback_clean().await;
        }
    }

    pub async fn update_sandbox_idle_ttl(
        &self,
        id_or_name: &str,
        idle_ttl_secs: u64,
    ) -> Result<SandboxInstance> {
        let ttl_i64 = validate_idle_ttl(idle_ttl_secs)?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        let now = pg_now_in_tx(&tx).await?;
        let mut sbx = match resolve_sandbox_row_in_tx(&tx, id_or_name, true).await {
            Ok(s) => s,
            Err(e) => {
                tx.rollback_clean().await;
                return Err(e);
            }
        };
        if sbx.state == SandboxState::Terminated {
            tx.rollback_clean().await;
            return Err(OrchError::conflict(format!(
                "sandbox '{}' is Terminated and cannot be updated",
                sbx.id
            )));
        }
        sbx.idle_ttl_secs = idle_ttl_secs;
        sbx.updated_at = now;
        tx.execute(
            "UPDATE orch_sandboxes SET idle_ttl_secs = $2, updated_at = $3, spec = $4 WHERE id = $1",
            &[&sbx.id, &ttl_i64, &now, &Json(&sbx)],
        )
        .await
        .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(sbx)
    }

    pub async fn purge_terminated_sandbox(&self, sandbox_id: &str) {
        if let Ok(mut client) = self.pool.get().await {
            let _ = client
                .execute(
                    "DELETE FROM orch_sandboxes WHERE id = $1 AND state = 'terminated'",
                    &[&sandbox_id],
                )
                .await;
        }
    }

    pub async fn delete_sandbox_row(&self, sandbox_id: &str) {
        if let Ok(mut client) = self.pool.get().await {
            let _ = client
                .execute(
                    "DELETE FROM orch_sandboxes \
                     WHERE id = $1 AND (is_warm_provisioning OR state IN ('created', 'failed'))",
                    &[&sandbox_id],
                )
                .await;
        }
    }

    pub async fn queue_touch(&self, sandbox_id: &str, sync_rev: Option<u64>) {
        let now = Instant::now();
        let mut map = self.pending_touches.lock().await;
        let entry = map.entry(sandbox_id.to_string()).or_insert((now, sync_rev));
        if now > entry.0 {
            entry.0 = now;
        }
        if let Some(r) = sync_rev {
            entry.1 = Some(entry.1.map_or(r, |prev| prev.max(r)));
        }
    }

    pub async fn flush_touches(&self) -> Result<()> {
        let _flush_guard = self.flush_lock.lock().await;
        let mut batch: Vec<(String, Instant, Option<u64>)> = {
            let mut map = self.pending_touches.lock().await;
            if map.is_empty() {
                return Ok(());
            }
            map.drain().map(|(id, (ts, rev))| (id, ts, rev)).collect()
        };
        // Sort by id for deterministic row-lock ordering across concurrent flushers
        batch.sort_by(|a, b| a.0.cmp(&b.0));

        let flush_now = Instant::now();
        let ids: Vec<&str> = batch.iter().map(|(id, _, _)| id.as_str()).collect();
        // Send monotonic age relative to PG `now()` so controller-vs-PG wall-clock skew can
        // never lag `last_active_at` behind DB time and trigger premature idle hibernation.
        let ages_secs: Vec<f64> = batch
            .iter()
            .map(|(_, ts, _)| flush_now.saturating_duration_since(*ts).as_secs_f64())
            .collect();
        let revs: Vec<Option<i64>> = batch.iter().map(|(_, _, r)| r.map(to_pg_i64)).collect();

        let span = tracing::debug_span!("pg.tx", op = "flush_touches", count = batch.len());
        let exec_res = observe_pg_op("flush_touches", span, async {
            let mut client = self.pool.get().await?;
            let stmt = client
                .prepare_cached(
                    "WITH locked AS MATERIALIZED ( \
                         SELECT id FROM orch_sandboxes WHERE id = ANY($1) ORDER BY id ASC FOR UPDATE \
                     ), \
                     updates AS ( \
                         SELECT u.id, \
                                now() - make_interval(secs => u.age_secs) AS eff_ts, \
                                to_char((now() - make_interval(secs => u.age_secs)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS eff_ts_str, \
                                u.rev \
                         FROM unnest($1::text[], $2::double precision[], $3::bigint[]) AS u(id, age_secs, rev) \
                         JOIN locked l ON l.id = u.id \
                     ) \
                     UPDATE orch_sandboxes s \
                        SET last_active_at = GREATEST(s.last_active_at, u.eff_ts), \
                            spec = s.spec \
                                || CASE WHEN u.eff_ts > s.last_active_at THEN jsonb_build_object('last_active_at', u.eff_ts_str) ELSE '{}'::jsonb END \
                                || CASE WHEN u.rev IS NOT NULL THEN jsonb_build_object('sync_revision', GREATEST(COALESCE((s.spec->>'sync_revision')::bigint, 0), u.rev)) ELSE '{}'::jsonb END \
                     FROM updates u \
                     WHERE s.id = u.id \
                       AND (u.eff_ts > s.last_active_at OR u.rev IS NOT NULL)",
                )
                .await?;
            // Single auto-committed CTE: locks rows in deterministic ascending `id` order first
            // (eliminating deadlocks with heartbeat_node), derives activity time from DB `now()`, and updates in 1 RTT.
            client
                .execute(&stmt, &[&ids, &ages_secs, &revs])
                .await
                .map_err(map_pg_err)?;
            Ok::<(), OrchError>(())
        })
        .await;

        if let Err(err) = exec_res {
            // Re-merge unsaved batch back into pending_touches so transient PG blips never drop activity/revs!
            let mut map = self.pending_touches.lock().await;
            for (id, ts, rev) in batch {
                let entry = map.entry(id).or_insert((ts, rev));
                if ts > entry.0 {
                    entry.0 = ts;
                }
                if let Some(r) = rev {
                    entry.1 = Some(entry.1.map_or(r, |prev| prev.max(r)));
                }
            }
            return Err(err);
        }
        Ok(())
    }

    // ---------------- Reconciler & Metrics ----------------

    pub async fn reconcile_housekeeping_tx(
        &self,
        node_timeout_secs: u64,
        has_store: bool,
        embedded_node_id: Option<&str>,
    ) -> Result<()> {
        let span = tracing::debug_span!("pg.tx", op = "reconcile_housekeeping");
        observe_pg_op(
            "reconcile_housekeeping",
            span,
            self.reconcile_housekeeping_tx_inner(node_timeout_secs, has_store, embedded_node_id),
        )
        .await
    }

    async fn reconcile_housekeeping_tx_inner(
        &self,
        node_timeout_secs: u64,
        has_store: bool,
        embedded_node_id: Option<&str>,
    ) -> Result<()> {
        let mut client = self.pool.get().await?;

        // Transaction 1: Prune expired metadata/terminated/audit rows + recover orphaned or stale transitions.
        // Kept in a separate transaction from node marking (Tx 2) so we never acquire
        // `orch_sandboxes` locks before `orch_nodes` locks (eliminates AB-BA deadlock with `heartbeat_node`).
        {
            let tx = client.transaction().await.map_err(map_pg_err)?;
            let now = pg_now_in_tx(&tx).await?;
            tx.execute(
                "DELETE FROM orch_idempotency WHERE created_at < now() - interval '24 hours'",
                &[],
            )
            .await
            .map_err(map_pg_err)?;
            tx.execute(
                "DELETE FROM orch_controllers WHERE expires_at < now() - interval '5 minutes'",
                &[],
            )
            .await
            .map_err(map_pg_err)?;
            tx.execute(
                "DELETE FROM orch_sandboxes WHERE state = 'terminated' AND updated_at < now() - interval '24 hours'",
                &[],
            )
            .await
            .map_err(map_pg_err)?;
            tx.execute(
                "DELETE FROM orch_audit_events WHERE ts < now() - interval '30 days'",
                &[],
            )
            .await
            .map_err(map_pg_err)?;

            let orphan_rows = tx
                .query(
                    "SELECT s.spec, s.is_warm_provisioning FROM orch_sandboxes s \
                     WHERE s.state IN ('created', 'provisioning', 'hibernating', 'stopping', 'terminating', 'migrating') \
                       AND ( \
                           (s.transition_owner IS NOT NULL AND NOT EXISTS ( \
                               SELECT 1 FROM orch_controllers c \
                               WHERE c.controller_id = s.transition_owner AND c.expires_at >= now() \
                           )) \
                           OR (s.transition_started_at IS NOT NULL AND s.transition_started_at < now() - interval '5 minutes') \
                       ) \
                     ORDER BY s.id ASC FOR UPDATE OF s",
                    &[],
                )
                .await
                .map_err(map_pg_err)?;
            let mut orphan_wake_events = Vec::new();
            for r in orphan_rows {
                let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                let is_warm: bool = r.get(1);
                if is_warm || sbx.is_warm_provisioning {
                    tx.execute("DELETE FROM orch_sandboxes WHERE id = $1", &[&sbx.id])
                        .await
                        .map_err(map_pg_err)?;
                    continue;
                }
                let prev_st = sbx.state;
                sbx.state = SandboxState::Failed;
                sbx.is_warm_provisioning = false;
                sbx.last_error = Some(format!(
                    "transition timed out or owning controller crashed before {prev_st:?} completed"
                ));
                sbx.updated_at = now;
                upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                if prev_st == SandboxState::Provisioning {
                    let ev = PgBusEvent::WakeFinished {
                        sandbox_id: sbx.id.clone(),
                        ok: false,
                        err_code: Some(OrchErrorCode::WorkerUnavailable),
                        err_msg: Some(
                            "remote controller crashed mid-wake; swept by reconciler; retryable"
                                .to_string(),
                        ),
                        origin_controller_id: self.controller_id.clone(),
                    };
                    emit_pg_notify_in_tx(&tx, &ev).await?;
                    orphan_wake_events.push(ev);
                }
            }
            tx.commit().await.map_err(map_pg_err)?;
            for ev in orphan_wake_events {
                let _ = self.bus_tx.send(ev);
            }
        }

        // Transaction 2: Lock `orch_nodes` (ORDER BY node_id ASC) BEFORE `orch_sandboxes` (ORDER BY id ASC),
        // strictly matching the lock acquisition order of `heartbeat_node`.
        // Also sweeps any sandboxes still stuck on ALREADY-offline current-protocol nodes so a
        // wake/offline race can never strand a sandbox permanently on an offline node.
        {
            let tx = client.transaction().await.map_err(map_pg_err)?;
            let now = pg_now_in_tx(&tx).await?;
            let node_timeout_f64 = to_pg_i64(node_timeout_secs) as f64;
            let stale_or_offline_rows = tx
                .query(
                    "SELECT n.spec FROM orch_nodes n \
                     WHERE (n.state <> 'offline' AND n.last_heartbeat_at < now() - make_interval(secs => $1)) \
                        OR (n.state = 'offline' AND EXISTS ( \
                            SELECT 1 FROM orch_sandboxes s \
                            WHERE s.assigned_node = n.node_id \
                              AND s.state IN ('running', 'stopped', 'warm_pooled') \
                        )) \
                     ORDER BY n.node_id ASC FOR UPDATE",
                    &[&node_timeout_f64],
                )
                .await
                .map_err(map_pg_err)?;

            let mut offline_nodes = Vec::new();
            for nr in stale_or_offline_rows {
                let mut node: NodeRecord = nr.get::<_, Json<NodeRecord>>(0).0;
                if embedded_node_id == Some(node.node_id.as_str()) {
                    continue;
                }
                if node.state != NodeState::Offline {
                    node.state = NodeState::Offline;
                    node.active_sandboxes = 0;
                    tx.execute(
                        "UPDATE orch_nodes SET state = 'offline', active_sandboxes = 0, spec = $2 WHERE node_id = $1",
                        &[&node.node_id, &Json(&node)],
                    )
                    .await
                    .map_err(map_pg_err)?;
                }
                if node.capabilities.supports_current_protocol() {
                    offline_nodes.push(node.node_id.clone());
                }
            }

            if !offline_nodes.is_empty() {
                let affected = tx
                    .query(
                        "SELECT spec FROM orch_sandboxes \
                         WHERE assigned_node = ANY($1) \
                           AND state IN ('running', 'stopped', 'warm_pooled') \
                         ORDER BY id ASC FOR UPDATE",
                        &[&offline_nodes],
                    )
                    .await
                    .map_err(map_pg_err)?;
                for r in affected {
                    let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                    sbx.state = if sbx.state == SandboxState::WarmPooled {
                        SandboxState::Terminated
                    } else if has_store && sbx.rsandbox_id.is_some() {
                        SandboxState::Hibernated
                    } else {
                        SandboxState::Failed
                    };
                    sbx.assigned_node = None;
                    sbx.updated_at = now;
                    upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                }
            }
            tx.commit().await.map_err(map_pg_err)?;
        }

        Ok(())
    }

    pub async fn list_pending_shutdowns(&self) -> Result<Vec<(String, ShutdownSandboxRequest)>> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT spec FROM orch_sandboxes \
                 WHERE state = 'failed' \
                   AND spec->'pending_shutdown' IS NOT NULL \
                   AND spec->>'pending_shutdown' <> 'null'",
            )
            .await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        let mut out = Vec::new();
        for r in rows {
            let s: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
            if let Some(req) = s.pending_shutdown {
                out.push((s.id, req));
            }
        }
        Ok(out)
    }

    pub async fn list_idle_expired_sandboxes(&self) -> Result<Vec<String>> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT id FROM orch_sandboxes \
                 WHERE state = 'running' AND idle_ttl_secs > 0 \
                   AND last_active_at + make_interval(secs => idle_ttl_secs::double precision) < now()",
            )
            .await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        Ok(rows.into_iter().map(|r| r.get(0)).collect())
    }

    pub async fn list_warm_pooled_sandboxes(&self) -> Result<Vec<SandboxInstance>> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached("SELECT spec FROM orch_sandboxes WHERE state = 'warm_pooled'")
            .await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| r.get::<_, Json<SandboxInstance>>(0).0)
            .collect())
    }

    pub async fn compute_warm_deficits(&self) -> Result<Vec<(SandboxProfile, usize)>> {
        let mut client = self.pool.get().await?;
        let ready_stmt = client
            .prepare_cached("SELECT COUNT(*) FROM orch_nodes WHERE state = 'ready'")
            .await?;
        let ready_nodes: i64 = client
            .query_one(&ready_stmt, &[])
            .await
            .map_err(map_pg_err)?
            .get(0);
        if ready_nodes == 0 {
            return Ok(Vec::new());
        }
        let deficit_stmt = client
            .prepare_cached(
                "SELECT p.spec, COALESCE(c.cnt, 0) \
                 FROM orch_profiles p \
                 LEFT JOIN ( \
                     SELECT profile, COUNT(*) AS cnt \
                     FROM orch_sandboxes \
                     WHERE state = 'warm_pooled' OR is_warm_provisioning \
                     GROUP BY profile \
                 ) c ON c.profile = p.name",
            )
            .await?;
        let rows = client.query(&deficit_stmt, &[]).await.map_err(map_pg_err)?;
        let mut deficits = Vec::new();
        for r in rows {
            let prof: SandboxProfile = r.get::<_, Json<SandboxProfile>>(0).0;
            let cur: i64 = r.get(1);
            if prof.min_warm_pool > 0 && (cur.max(0) as usize) < prof.min_warm_pool {
                deficits.push((prof.clone(), prof.min_warm_pool - (cur.max(0) as usize)));
            }
        }
        Ok(deficits)
    }

    pub async fn metrics_counts(&self) -> Result<PgMetricsCounts> {
        let mut client = self.pool.get().await?;
        let stmt = client
            .prepare_cached(
                "SELECT n.total, n.ready, s.total, s.running, s.hibernated, s.warm_pooled, t.total, c.active \
                 FROM (SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE state = 'ready') AS ready FROM orch_nodes) n \
                 CROSS JOIN ( \
                     SELECT COUNT(*) FILTER (WHERE state NOT IN ('warm_pooled', 'terminated') AND NOT is_warm_provisioning) AS total, \
                            COUNT(*) FILTER (WHERE state = 'running') AS running, \
                            COUNT(*) FILTER (WHERE state = 'hibernated') AS hibernated, \
                            COUNT(*) FILTER (WHERE state = 'warm_pooled') AS warm_pooled \
                     FROM orch_sandboxes \
                 ) s \
                 CROSS JOIN (SELECT COUNT(*) AS total FROM orch_types) t \
                 CROSS JOIN (SELECT COUNT(*) AS active FROM orch_controllers WHERE expires_at >= now()) c",
            )
            .await?;
        let row = client.query_one(&stmt, &[]).await.map_err(map_pg_err)?;
        Ok(PgMetricsCounts {
            nodes_total: row.get::<_, i64>(0).max(0) as usize,
            nodes_ready: row.get::<_, i64>(1).max(0) as usize,
            sandboxes_total: row.get::<_, i64>(2).max(0) as usize,
            sandboxes_running: row.get::<_, i64>(3).max(0) as usize,
            sandboxes_hibernated: row.get::<_, i64>(4).max(0) as usize,
            sandboxes_warm_pooled: row.get::<_, i64>(5).max(0) as usize,
            sandbox_types_total: row.get::<_, i64>(6).max(0) as usize,
            active_controllers: (row.get::<_, i64>(7).max(0) as usize).max(1),
        })
    }

    pub fn append_audit_async(self: &Arc<Self>, ev: AuditEvent) {
        // Bounded non-blocking enqueue; background batch writer inserts up to 64 events per query.
        let _ = self.audit_tx.try_send(ev);
    }

    pub async fn list_audit_events(&self, query: &AuditListQuery) -> Result<AuditListResponse> {
        let span = tracing::info_span!(
            "orch.pg.list_audit_events",
            controller_id = %self.controller_id,
            limit = query.clamped_limit()
        );
        observe_pg_op("list_audit_events", span, async move {
            let mut client = self.pool.get().await?;
            let stmt = client
                .prepare_cached(
                    "SELECT id, ts, controller, kind, sandbox_id, node_id, detail \
                     FROM orch_audit_events \
                     WHERE ($1::TEXT IS NULL OR sandbox_id = $1) \
                       AND ($2::TEXT IS NULL OR node_id = $2) \
                       AND ($3::TEXT IS NULL OR kind = $3) \
                       AND ($4::TIMESTAMPTZ IS NULL OR ts < $4) \
                     ORDER BY ts DESC, id DESC \
                     LIMIT $5",
                )
                .await?;
            let limit = query.clamped_limit();
            let fetch_limit = (limit + 1) as i64;
            let sandbox_id = query.sandbox_id.as_deref().filter(|s| !s.is_empty());
            let node_id = query.node_id.as_deref().filter(|s| !s.is_empty());
            let kind = query.kind.as_deref().filter(|s| !s.is_empty());
            let before_ts = query.before_ts;
            let rows = client
                .query(
                    &stmt,
                    &[&sandbox_id, &node_id, &kind, &before_ts, &fetch_limit],
                )
                .await
                .map_err(map_pg_err)?;
            let has_more = rows.len() > limit;
            let events = rows
                .into_iter()
                .take(limit)
                .map(|row| AuditEventView {
                    id: Some(row.get::<_, i64>(0)),
                    timestamp: row.get::<_, DateTime<Utc>>(1),
                    controller: Some(row.get::<_, String>(2)),
                    kind: row.get::<_, String>(3),
                    sandbox_id: row.get::<_, Option<String>>(4),
                    node_id: row.get::<_, Option<String>>(5),
                    detail: row.get::<_, String>(6),
                })
                .collect();
            Ok(AuditListResponse { events, has_more })
        })
        .await
    }

    pub async fn import_cluster_state(&self, st: &ClusterState) -> Result<(usize, usize, usize)> {
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await.map_err(map_pg_err)?;
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_ADVISORY_LOCK])
            .await
            .map_err(map_pg_err)?;

        for prof in st.profiles.values() {
            upsert_profile_in_tx(&tx, prof).await?;
        }
        for stype in st.types.values() {
            upsert_type_in_tx(&tx, stype).await?;
        }
        for sbx in st.sandboxes.values() {
            upsert_sandbox_in_tx(&tx, sbx, sbx.is_warm_provisioning, None, None).await?;
        }
        for (ik, rec) in &st.idempotency {
            tx.execute(
                "INSERT INTO orch_idempotency (idem_key, request_hash, sandbox_id, created_at) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT (idem_key) DO NOTHING",
                &[&ik, &rec.request_hash, &rec.sandbox_id, &rec.created_at],
            )
            .await
            .map_err(map_pg_err)?;
        }
        tx.commit().await.map_err(map_pg_err)?;
        Ok((st.profiles.len(), st.types.len(), st.sandboxes.len()))
    }
}

async fn pg_now_in_tx(tx: &tokio_postgres::Transaction<'_>) -> Result<DateTime<Utc>> {
    let row = tx.query_one("SELECT now()", &[]).await.map_err(map_pg_err)?;
    Ok(row.get(0))
}

async fn refresh_controller_lease_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    controller_id: &str,
    advertise_url: Option<&str>,
    lease_ttl_secs: i64,
) -> Result<()> {
    let ttl_f64 = lease_ttl_secs.max(2) as f64;
    tx.execute(
        "INSERT INTO orch_controllers (controller_id, advertise_url, started_at, last_heartbeat, expires_at) \
         VALUES ($1, $2, now(), now(), now() + make_interval(secs => $3)) \
         ON CONFLICT (controller_id) DO UPDATE \
           SET advertise_url = EXCLUDED.advertise_url, \
               last_heartbeat = now(), \
               expires_at = GREATEST(orch_controllers.expires_at, now() + make_interval(secs => $3))",
        &[&controller_id, &advertise_url, &ttl_f64],
    )
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn emit_pg_notify_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    ev: &PgBusEvent,
) -> Result<()> {
    if let Ok(payload) = serde_json::to_string(ev) {
        tx.execute("SELECT pg_notify($1, $2)", &[&PG_EVENT_CHANNEL, &payload])
            .await
            .map_err(map_pg_err)?;
    }
    Ok(())
}

async fn upsert_profile_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    profile: &SandboxProfile,
) -> Result<()> {
    tx.execute(
        "INSERT INTO orch_profiles (name, spec, updated_at) VALUES ($1, $2, $3) \
         ON CONFLICT (name) DO UPDATE SET spec = EXCLUDED.spec, updated_at = EXCLUDED.updated_at",
        &[&profile.name, &Json(profile), &profile.updated_at],
    )
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn upsert_type_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    stype: &SandboxType,
) -> Result<()> {
    tx.execute(
        "INSERT INTO orch_types (name, profile, spec, updated_at) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (name) DO UPDATE SET profile = EXCLUDED.profile, spec = EXCLUDED.spec, updated_at = EXCLUDED.updated_at",
        &[&stype.name, &stype.profile, &Json(stype), &stype.updated_at],
    )
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn lookup_idempotency_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    ik: &str,
    request_hash: &str,
) -> Result<Option<SandboxInstance>> {
    let Some(row) = tx
        .query_opt(
            "SELECT request_hash, sandbox_id FROM orch_idempotency WHERE idem_key = $1 FOR UPDATE",
            &[&ik],
        )
        .await
        .map_err(map_pg_err)?
    else {
        return Ok(None);
    };
    let saved_hash: Option<String> = row.get(0);
    let saved_sbx_id: String = row.get(1);
    if saved_hash.as_deref().is_some_and(|h| h != request_hash) {
        return Err(OrchError::conflict(
            "idempotency key already used for a different request",
        ));
    }
    if let Some(sbx_row) = tx
        .query_opt(
            "SELECT spec FROM orch_sandboxes WHERE id = $1",
            &[&saved_sbx_id],
        )
        .await
        .map_err(map_pg_err)?
    {
        return Ok(Some(sbx_row.get::<_, Json<SandboxInstance>>(0).0));
    }
    // Previously created sandbox was already purged: remove dangling idempotency row so a fresh create succeeds.
    tx.execute("DELETE FROM orch_idempotency WHERE idem_key = $1", &[&ik])
        .await
        .map_err(map_pg_err)?;
    Ok(None)
}

/// Atomically claims `ik -> sandbox_id` inside `tx`. Returns `Ok(None)` if freshly claimed,
/// `Ok(Some(existing))` if a concurrent request already committed the same idempotency key with
/// matching hash, or `Err(Conflict)` on hash mismatch / concurrent collision.
async fn claim_idempotency_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    ik: &str,
    request_hash: &str,
    sandbox_id: &str,
    now: DateTime<Utc>,
) -> Result<Option<SandboxInstance>> {
    const INSERT_SQL: &str = "INSERT INTO orch_idempotency (idem_key, request_hash, sandbox_id, created_at) \
         VALUES ($1, $2, $3, $4) ON CONFLICT (idem_key) DO NOTHING";
    let req_hash_opt = Some(request_hash);
    let inserted = tx
        .execute(INSERT_SQL, &[&ik, &req_hash_opt, &sandbox_id, &now])
        .await
        .map_err(map_pg_err)?;
    if inserted > 0 {
        return Ok(None);
    }
    if let Some(existing) = lookup_idempotency_in_tx(tx, ik, request_hash).await? {
        return Ok(Some(existing));
    }
    // Dangling idempotency row was deleted by lookup_idempotency_in_tx; re-insert once.
    let reinserted = tx
        .execute(INSERT_SQL, &[&ik, &req_hash_opt, &sandbox_id, &now])
        .await
        .map_err(map_pg_err)?;
    if reinserted == 0 {
        return Err(OrchError::conflict(
            "concurrent idempotency key conflict; retry",
        ));
    }
    Ok(None)
}

async fn resolve_sandbox_row_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    id_or_name: &str,
    for_update: bool,
) -> Result<SandboxInstance> {
    let sql = if for_update {
        "SELECT spec, last_active_at FROM orch_sandboxes \
         WHERE id = $1 OR (name = $1 AND state <> 'terminated') \
         ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1 FOR UPDATE"
    } else {
        "SELECT spec, last_active_at FROM orch_sandboxes \
         WHERE id = $1 OR (name = $1 AND state <> 'terminated') \
         ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1"
    };
    let row = tx
        .query_opt(sql, &[&id_or_name])
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
    let mut sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
    let col_last_active: DateTime<Utc> = row.get(1);
    if col_last_active > sbx.last_active_at {
        sbx.last_active_at = col_last_active;
    }
    Ok(sbx)
}

async fn count_running_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    exclude_id: Option<&str>,
) -> Result<usize> {
    let cnt: i64 = match exclude_id {
        Some(ex) => tx
            .query_one(
                "SELECT COUNT(*) FROM orch_sandboxes \
                 WHERE state IN ('running', 'provisioning', 'migrating') \
                   AND NOT is_warm_provisioning AND id <> $1",
                &[&ex],
            )
            .await
            .map_err(map_pg_err)?
            .get(0),
        None => tx
            .query_one(
                "SELECT COUNT(*) FROM orch_sandboxes \
                 WHERE state IN ('running', 'provisioning', 'migrating') \
                   AND NOT is_warm_provisioning",
                &[],
            )
            .await
            .map_err(map_pg_err)?
            .get(0),
    };
    Ok(cnt.max(0) as usize)
}

async fn upsert_sandbox_in_tx(
    tx: &tokio_postgres::Transaction<'_>,
    sbx: &SandboxInstance,
    is_warm_provisioning: bool,
    transition_owner: Option<&str>,
    transition_started_at: Option<DateTime<Utc>>,
) -> Result<()> {
    let st_str = state_to_db_str(sbx.state);
    let epoch = to_pg_i64(sbx.lease_epoch);
    let ttl = to_pg_i64(sbx.idle_ttl_secs.min(MAX_IDLE_TTL_SECS));
    tx.execute(
        "INSERT INTO orch_sandboxes ( \
            id, name, profile, sandbox_type, state, assigned_node, lease_epoch, \
            is_warm_provisioning, transition_owner, transition_started_at, \
            idle_ttl_secs, created_at, last_active_at, updated_at, spec \
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
         ON CONFLICT (id) DO UPDATE SET \
            name = EXCLUDED.name, \
            profile = EXCLUDED.profile, \
            sandbox_type = EXCLUDED.sandbox_type, \
            state = EXCLUDED.state, \
            assigned_node = EXCLUDED.assigned_node, \
            lease_epoch = EXCLUDED.lease_epoch, \
            is_warm_provisioning = EXCLUDED.is_warm_provisioning, \
            transition_owner = EXCLUDED.transition_owner, \
            transition_started_at = EXCLUDED.transition_started_at, \
            idle_ttl_secs = EXCLUDED.idle_ttl_secs, \
            last_active_at = EXCLUDED.last_active_at, \
            updated_at = EXCLUDED.updated_at, \
            spec = EXCLUDED.spec",
        &[
            &sbx.id,
            &sbx.name,
            &sbx.profile,
            &sbx.sandbox_type,
            &st_str,
            &sbx.assigned_node,
            &epoch,
            &is_warm_provisioning,
            &transition_owner,
            &transition_started_at,
            &ttl,
            &sbx.created_at,
            &sbx.last_active_at,
            &sbx.updated_at,
            &Json(sbx),
        ],
    )
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

async fn run_listen_session<S, T>(
    store: &Arc<PgStore>,
    client: Client,
    conn: &mut tokio_postgres::Connection<S, T>,
    mcp_notify_tx: &broadcast::Sender<String>,
    is_reconnect: bool,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> (bool, std::result::Result<(), tokio_postgres::Error>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::StreamExt;
    let mut msg_stream = stream::poll_fn(|cx| conn.poll_message(cx));

    // Drive `LISTEN` and periodic `SELECT 1` keepalives on a separate task so `msg_stream`
    // continuously polls `conn` in this task (avoiding the tokio-postgres same-task deadlock!).
    let session_stop = Arc::new(Notify::new());
    let session_stop_bg = Arc::clone(&session_stop);
    let listen_established = Arc::new(AtomicBool::new(false));
    let listen_established_bg = Arc::clone(&listen_established);
    let (err_tx, mut err_rx) = tokio::sync::oneshot::channel::<Option<tokio_postgres::Error>>();
    let notify_on_listen = is_reconnect.then(|| mcp_notify_tx.clone());

    let driver_handle = tokio::spawn(async move {
        let listen_sql = format!("LISTEN {PG_EVENT_CHANNEL}");
        match tokio::time::timeout(Duration::from_secs(5), client.batch_execute(&listen_sql)).await
        {
            Ok(Ok(())) => {
                listen_established_bg.store(true, Ordering::Release);
            }
            Ok(Err(e)) => {
                let _ = err_tx.send(Some(e));
                return;
            }
            Err(_) => {
                let _ = err_tx.send(None);
                return;
            }
        }
        // Only trigger MCP list refresh after LISTEN actually succeeds on reconnect (never during failed backoff).
        if let Some(tx) = notify_on_listen {
            let _ = tx.send("*".to_string());
        }
        let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
        ping_interval.tick().await; // consume immediate first tick
        loop {
            tokio::select! {
                _ = session_stop_bg.notified() => break,
                _ = ping_interval.tick() => {
                    match tokio::time::timeout(
                        Duration::from_secs(5),
                        client.simple_query("SELECT 1"),
                    ).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            let _ = err_tx.send(Some(e));
                            break;
                        }
                        Err(_) => {
                            let _ = err_tx.send(None);
                            break;
                        }
                    }
                }
            }
        }
    });
    let _driver_guard = AbortOnDrop(Some(driver_handle));

    let res = loop {
        if *shutdown_rx.borrow() {
            break Ok(());
        }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break Ok(());
                }
            }
            driver_err = &mut err_rx => {
                match driver_err {
                    Ok(Some(e)) => break Err(e),
                    _ => break Ok(()),
                }
            }
            next_msg = msg_stream.next() => {
                match next_msg {
                    Some(Ok(AsyncMessage::Notification(notif))) => {
                        if let Ok(ev) = serde_json::from_str::<PgBusEvent>(notif.payload()) {
                            // Suppress self-echo: originating controller already emitted locally on commit.
                            if ev.origin_controller_id() == store.controller_id {
                                continue;
                            }
                            if let PgBusEvent::McpTypeChanged { ref type_name, .. } = ev {
                                let _ = mcp_notify_tx.send(type_name.clone());
                            }
                            let _ = store.bus_tx.send(ev);
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break Err(e),
                    None => break Ok(()),
                }
            }
        }
    };

    session_stop.notify_waiters();
    (listen_established.load(Ordering::Acquire), res)
}
