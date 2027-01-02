use crate::controller::transitions::{
    apply_begin_shutdown, apply_complete_shutdown_ok, apply_offline_node_sandbox, apply_warm_claim,
    classify_drain_sandbox, heartbeat_lease_valid_state, is_offline_node_evacuatable,
    maybe_reap_missing_heartbeat_lease, resolve_wake_node_preferences, shutdown_transitional_state,
    validate_begin_migrate, warm_candidate_matches,
};
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::model::{
    AuditEventView, AuditListQuery, AuditListResponse, AuditOutcome, NodeRecord, NodeState, SandboxInstance,
    SandboxProfile, SandboxState, SandboxType, ShutdownMode, ShutdownSandboxRequest,
    StartSandboxRequest, VolumeMountRequest, WorkerHeartbeatRequest, WorkerHeartbeatResponse,
    WorkerRegisterRequest,
};
use crate::scheduler::{PlacementRequest, Scheduler};
use crate::state::{AuditEvent, ClusterState};
use chrono::{DateTime, Utc};
use futures_util::stream;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, broadcast, mpsc, watch};
use tokio_postgres::config::SslMode;
use tokio_postgres::types::{Json, ToSql};
use tokio_postgres::{AsyncMessage, Client, Config as PgConfig, NoTls, Row, Statement, ToStatement};
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

const MIGRATION_ADVISORY_LOCK: i64 = 72_819_000;
const SCHEDULER_ADVISORY_LOCK: i64 = 72_819_001;
const SECRETS_ADVISORY_LOCK: i64 = 72_819_002;

fn idempotency_advisory_lock_key(key: &str) -> i64 {
    let digest = Sha256::digest([b"rsbx-idem-v1:".as_slice(), key.as_bytes()].concat());
    let mut raw = i64::from_le_bytes(digest[..8].try_into().unwrap());
    if matches!(raw, MIGRATION_ADVISORY_LOCK | SCHEDULER_ADVISORY_LOCK | SECRETS_ADVISORY_LOCK) {
        raw ^= 0x5a5a_5a5a_5a5a_5a5a;
    }
    raw
}
const PG_EVENT_CHANNEL: &str = "rsandbox_events";
const PG_POOL_MAX_IDLE_AGE: Duration = Duration::from_secs(60);
const PG_AUDIT_QUEUE_CAP: usize = 1024;
const PG_NOTIFY_MAX_ERR_BYTES: usize = 512;
pub const MAX_IDLE_TTL_SECS: u64 = 365 * 86_400 * 10;

fn to_pg_i32(v: usize) -> i32 { i32::try_from(v).unwrap_or(i32::MAX) }
fn to_pg_i64(v: u64) -> i64 { i64::try_from(v).unwrap_or(i64::MAX) }

fn validate_idle_ttl(v: u64) -> Result<i64> {
    if v > MAX_IDLE_TTL_SECS {
        return Err(OrchError::bad_request(format!("idle_ttl_secs ({v}) exceeds maximum allowed value ({MAX_IDLE_TTL_SECS})")));
    }
    Ok(v as i64)
}

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS orch_schema_migrations (version INTEGER PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS orch_cluster_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS orch_controllers (controller_id TEXT PRIMARY KEY, advertise_url TEXT, started_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_heartbeat TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS orch_leader_leases (lease_name TEXT PRIMARY KEY, holder_id TEXT NOT NULL, term_epoch BIGINT NOT NULL DEFAULT 1, acquired_at TIMESTAMPTZ NOT NULL DEFAULT now(), expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS orch_profiles (name TEXT PRIMARY KEY, spec JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS orch_types (name TEXT PRIMARY KEY, profile TEXT NOT NULL, spec JSONB NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS orch_nodes (node_id TEXT PRIMARY KEY, state TEXT NOT NULL, active_sandboxes INTEGER NOT NULL DEFAULT 0, max_sandboxes INTEGER NOT NULL DEFAULT 1, last_heartbeat_at TIMESTAMPTZ NOT NULL DEFAULT now(), spec JSONB NOT NULL);
CREATE INDEX IF NOT EXISTS idx_orch_nodes_state_hb ON orch_nodes (state, last_heartbeat_at);
CREATE TABLE IF NOT EXISTS orch_sandboxes (
    id TEXT PRIMARY KEY, name TEXT, profile TEXT NOT NULL, sandbox_type TEXT, state TEXT NOT NULL,
    assigned_node TEXT, lease_epoch BIGINT NOT NULL DEFAULT 0, is_warm_provisioning BOOLEAN NOT NULL DEFAULT FALSE,
    transition_owner TEXT, transition_started_at TIMESTAMPTZ, idle_ttl_secs BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_active_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(), spec JSONB NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_orch_sandboxes_active_name ON orch_sandboxes (name) WHERE name IS NOT NULL AND state <> 'terminated';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_state_profile ON orch_sandboxes (state, profile);
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_assigned_node ON orch_sandboxes (assigned_node) WHERE assigned_node IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_idle_scan ON orch_sandboxes (state, last_active_at) WHERE state = 'running' AND idle_ttl_secs > 0;
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_pending_shutdown ON orch_sandboxes (id) WHERE state = 'failed' AND spec->'pending_shutdown' IS NOT NULL AND spec->>'pending_shutdown' <> 'null';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_warm_prov ON orch_sandboxes (profile) WHERE is_warm_provisioning;
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_type_active ON orch_sandboxes (sandbox_type) WHERE sandbox_type IS NOT NULL AND state <> 'terminated';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_profile_active ON orch_sandboxes (profile) WHERE state <> 'terminated';
CREATE INDEX IF NOT EXISTS idx_orch_sandboxes_transitions ON orch_sandboxes (id) WHERE transition_owner IS NOT NULL OR transition_started_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS orch_idempotency (idem_key TEXT PRIMARY KEY, request_hash TEXT, sandbox_id TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_orch_idempotency_created ON orch_idempotency (created_at);
CREATE TABLE IF NOT EXISTS orch_audit_events (id BIGSERIAL PRIMARY KEY, ts TIMESTAMPTZ NOT NULL DEFAULT now(), controller TEXT NOT NULL, kind TEXT NOT NULL, sandbox_id TEXT, node_id TEXT, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_orch_audit_events_ts ON orch_audit_events (ts DESC);
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PgBusEvent {
    McpTypeChanged { type_name: String, #[serde(default)] origin_controller_id: String },
    WakeFinished {
        sandbox_id: String, ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")] err_code: Option<OrchErrorCode>,
        #[serde(default, skip_serializing_if = "Option::is_none")] err_msg: Option<String>,
        #[serde(default)] origin_controller_id: String,
    },
    OidcSessionRevoked {
        sid: String,
        exp_unix: i64,
        #[serde(default)] origin_controller_id: String,
    },
    /// Local-only bus event emitted when the PG `LISTEN` connection re-establishes so
    /// subscribers can reload any revocations missed while disconnected.
    ListenReconnected {
        #[serde(default)] origin_controller_id: String,
    },
}

impl PgBusEvent {
    fn origin_controller_id(&self) -> &str {
        match self {
            Self::McpTypeChanged { origin_controller_id, .. }
            | Self::WakeFinished { origin_controller_id, .. }
            | Self::OidcSessionRevoked { origin_controller_id, .. }
            | Self::ListenReconnected { origin_controller_id } => origin_controller_id.as_str(),
        }
    }
}

pub enum PgCreateOutcome { Existing(SandboxInstance), ClaimedWarm(SandboxInstance), Inserted(SandboxInstance) }

pub struct PgWakeLeaderPlan {
    pub sbx: SandboxInstance, pub profile: SandboxProfile, pub chosen_node: NodeRecord,
    pub new_epoch: u64, pub mounts: Vec<VolumeMountRequest>,
}

pub enum PgWakeDecision { AlreadyRunning(Box<SandboxInstance>), JoinRemoteWake, Leader(Box<PgWakeLeaderPlan>) }
pub enum PgShutdownDecision { AlreadyDone(SandboxInstance), Proceed(SandboxInstance) }

#[derive(Debug, Clone)]
pub struct DrainTarget { pub sandbox_id: String, pub is_warm: bool, pub pending_shutdown: Option<ShutdownSandboxRequest> }

#[derive(Debug, Clone)]
pub struct PgMetricsCounts {
    pub nodes_total: usize, pub nodes_ready: usize, pub sandboxes_total: usize, pub sandboxes_running: usize,
    pub sandboxes_hibernated: usize, pub sandboxes_warm_pooled: usize, pub sandbox_types_total: usize, pub active_controllers: usize,
}

fn state_to_db_str(st: SandboxState) -> &'static str {
    match st {
        SandboxState::Created => "created", SandboxState::WarmPooled => "warm_pooled",
        SandboxState::Provisioning => "provisioning", SandboxState::Running => "running",
        SandboxState::Hibernating => "hibernating", SandboxState::Hibernated => "hibernated",
        SandboxState::Stopping => "stopping", SandboxState::Stopped => "stopped",
        SandboxState::Migrating => "migrating", SandboxState::Terminating => "terminating",
        SandboxState::Terminated => "terminated", SandboxState::Failed => "failed",
    }
}

fn node_state_to_db_str(st: NodeState) -> &'static str {
    match st { NodeState::Ready => "ready", NodeState::Draining => "draining", NodeState::Offline => "offline" }
}

fn map_pg_err(e: tokio_postgres::Error) -> OrchError {
    if let Some(db_err) = e.as_db_error() && db_err.code() == &tokio_postgres::error::SqlState::UNIQUE_VIOLATION {
        return OrchError::conflict(format!("database uniqueness conflict: {}", db_err.message()));
    }
    OrchError::internal(format!("postgres error: {e}"))
}

static CACHED_RUSTLS_CFG: OnceLock<std::result::Result<rustls::ClientConfig, String>> = OnceLock::new();

fn build_rustls_connector() -> Result<MakeRustlsConnect> {
    let cfg = CACHED_RUSTLS_CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs { let _ = roots.add(cert); }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("rustls protocol config error: {e}"))
            .map(|b| b.with_root_certificates(roots).with_no_client_auth())
    });
    cfg.as_ref().map(|c| MakeRustlsConnect::new(c.clone())).map_err(|m| OrchError::internal(m.clone()))
}

type DsnResolveFn = Arc<dyn Fn() -> Result<Zeroizing<String>> + Send + Sync>;
type PasswordResolveFn = Arc<dyn Fn() -> Result<Option<Zeroizing<String>>> + Send + Sync>;

/// Dynamic PostgreSQL DSN + password provider supporting Vault / file rotation on every
/// newly opened pool connection and LISTEN reconnect, without leaking raw DSNs in logs/errors.
#[derive(Clone)]
pub struct PgDsnProvider {
    dsn_fn: DsnResolveFn,
    password_fn: Option<PasswordResolveFn>,
}

impl std::fmt::Debug for PgDsnProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgDsnProvider")
            .field("has_password_override", &self.password_fn.is_some())
            .finish()
    }
}

impl PgDsnProvider {
    pub fn static_url(database_url: impl Into<String>) -> Self {
        let url = Arc::new(Zeroizing::new(database_url.into()));
        Self {
            dsn_fn: Arc::new(move || Ok((*url).clone())),
            password_fn: None,
        }
    }

    pub fn from_resolver(
        raw_dsn: Option<String>,
        raw_password: Option<String>,
        resolver: Arc<rsandbox::secret::SecretResolver>,
    ) -> Self {
        let res_dsn = Arc::clone(&resolver);
        let dsn_fn: DsnResolveFn = Arc::new(move || {
            res_dsn
                .resolve_optional(raw_dsn.as_deref(), "database_url")
                .map_err(OrchError::from)?
                .ok_or_else(|| OrchError::bad_request("PostgreSQL database URL is missing"))
        });
        let has_pw_source = raw_password.as_deref().is_some_and(|s| !s.trim().is_empty()) || resolver.has_bundle_source();
        let password_fn = has_pw_source.then(|| {
            let res_pw = Arc::clone(&resolver);
            let f: PasswordResolveFn = Arc::new(move || {
                res_pw
                    .resolve_optional(raw_password.as_deref(), "database_password")
                    .map_err(OrchError::from)
            });
            f
        });
        Self { dsn_fn, password_fn }
    }

    pub fn build_pg_config(&self) -> Result<PgConfig> {
        let dsn = (self.dsn_fn)()?;
        let mut cfg = parse_pg_config(&dsn)?;
        if let Some(ref pw_fn) = self.password_fn
            && let Some(pw) = pw_fn()?
            && !pw.is_empty()
        {
            cfg.password(pw.as_bytes());
        }
        Ok(cfg)
    }

    pub async fn build_pg_config_async(self: &Arc<Self>) -> Result<PgConfig> {
        let p = Arc::clone(self);
        tokio::task::spawn_blocking(move || p.build_pg_config())
            .await
            .map_err(|e| OrchError::internal(format!("PostgreSQL DSN resolution task failed: {e}")))?
    }
}

fn parse_pg_config(database_url: &str) -> Result<PgConfig> {
    let mut cfg: PgConfig = database_url.parse().map_err(|_| {
        OrchError::bad_request("invalid PostgreSQL connection URL (check --database-url / RSANDBOXD_DATABASE_URL syntax)")
    })?;
    cfg.connect_timeout(Duration::from_secs(10)).keepalives(true)
        .keepalives_idle(Duration::from_secs(30)).keepalives_interval(Duration::from_secs(5)).keepalives_retries(3);
    if cfg.get_options().is_none() {
        cfg.options("-c lock_timeout=10000 -c statement_timeout=30000 -c idle_in_transaction_session_timeout=30000");
    }
    Ok(cfg)
}

enum PgConnection {
    Tls(Box<tokio_postgres::Connection<tokio_postgres::Socket, <MakeRustlsConnect as tokio_postgres::tls::MakeTlsConnect<tokio_postgres::Socket>>::Stream>>),
    Plain(Box<tokio_postgres::Connection<tokio_postgres::Socket, tokio_postgres::tls::NoTlsStream>>),
}

async fn connect_pg_parts_from_provider(dsn_provider: &Arc<PgDsnProvider>) -> Result<(Client, PgConnection)> {
    let cfg = dsn_provider.build_pg_config_async().await?;
    match cfg.get_ssl_mode() {
        SslMode::Disable => {
            let (client, conn) = cfg.connect(NoTls).await.map_err(|e| OrchError::internal(format!("failed connecting to PostgreSQL: {e}")))?;
            Ok((client, PgConnection::Plain(Box::new(conn))))
        }
        SslMode::Prefer | SslMode::Require | _ => {
            let (client, conn) = cfg.connect(build_rustls_connector()?).await.map_err(|e| OrchError::internal(format!("failed connecting to PostgreSQL (TLS): {e}")))?;
            Ok((client, PgConnection::Tls(Box::new(conn))))
        }
    }
}

async fn connect_raw_pg(dsn_provider: &Arc<PgDsnProvider>) -> Result<Client> {
    let (client, conn) = connect_pg_parts_from_provider(dsn_provider).await?;
    match conn {
        PgConnection::Tls(c) => { tokio::spawn(async move { let _ = c.await; }); }
        PgConnection::Plain(c) => { tokio::spawn(async move { let _ = c.await; }); }
    }
    Ok(client)
}

struct PooledEntry { client: Client, stmts: HashMap<&'static str, Statement>, returned_at: Instant }

pub struct PgPool {
    dsn_provider: Arc<PgDsnProvider>, max_connections: usize, acquire_timeout: Duration,
    sem: Arc<Semaphore>, idle: Arc<std::sync::Mutex<Vec<PooledEntry>>>,
}

pub struct PooledPgClient {
    client: Option<Client>, stmts: HashMap<&'static str, Statement>,
    idle: Arc<std::sync::Mutex<Vec<PooledEntry>>>, permit: Option<OwnedSemaphorePermit>, tainted: bool,
}

/// Taint-guarded PG transaction: `tainted` is set BEFORE `.await` in `transaction()` and cleared
/// ONLY when `commit()` or `rollback_clean()` completes cleanly.
pub struct PgTx<'a> {
    tx: tokio_postgres::Transaction<'a>,
    stmts: &'a mut HashMap<&'static str, Statement>,
    tainted: &'a mut bool,
}

impl<'a> std::ops::Deref for PgTx<'a> {
    type Target = tokio_postgres::Transaction<'a>;
    fn deref(&self) -> &Self::Target { &self.tx }
}

impl PgTx<'_> {
    pub async fn prepare_cached(&mut self, sql: &'static str) -> Result<Statement> {
        if let Some(stmt) = self.stmts.get(sql) { return Ok(stmt.clone()); }
        let stmt = self.tx.prepare(sql).await.map_err(map_pg_err)?;
        if self.stmts.len() < 128 { self.stmts.insert(sql, stmt.clone()); }
        Ok(stmt)
    }
    pub async fn commit(self) -> std::result::Result<(), tokio_postgres::Error> {
        self.tx.commit().await?;
        *self.tainted = false;
        Ok(())
    }
    pub async fn rollback_clean(self) {
        if self.tx.rollback().await.is_ok() { *self.tainted = false; }
    }
    async fn q<T: ?Sized + ToStatement>(&self, s: &T, p: &[&(dyn ToSql + Sync)]) -> Result<Vec<Row>> {
        self.tx.query(s, p).await.map_err(map_pg_err)
    }
    async fn q1<T: ?Sized + ToStatement>(&self, s: &T, p: &[&(dyn ToSql + Sync)]) -> Result<Row> {
        self.tx.query_one(s, p).await.map_err(map_pg_err)
    }
    async fn qopt<T: ?Sized + ToStatement>(&self, s: &T, p: &[&(dyn ToSql + Sync)]) -> Result<Option<Row>> {
        self.tx.query_opt(s, p).await.map_err(map_pg_err)
    }
    async fn exec<T: ?Sized + ToStatement>(&self, s: &T, p: &[&(dyn ToSql + Sync)]) -> Result<u64> {
        self.tx.execute(s, p).await.map_err(map_pg_err)
    }
    async fn now(&self) -> Result<DateTime<Utc>> { Ok(self.q1("SELECT now()", &[]).await?.get(0)) }
    async fn lock_advisory(&self, key: i64) -> Result<()> {
        self.exec("SELECT pg_advisory_xact_lock($1)", &[&key]).await?;
        Ok(())
    }
}

enum TxAction<T> { Commit(T), Rollback(T) }

async fn finish_tx<T>(tx: PgTx<'_>, res: Result<TxAction<T>>) -> Result<T> {
    match res {
        Ok(TxAction::Commit(v)) => { tx.commit().await.map_err(map_pg_err)?; Ok(v) }
        Ok(TxAction::Rollback(v)) => { tx.rollback_clean().await; Ok(v) }
        Err(e) => {
            if e.code != OrchErrorCode::Internal { tx.rollback_clean().await; }
            Err(e)
        }
    }
}

macro_rules! run_tx {
    ($pool:expr, $tx:ident, $body:block) => {
        async {
            let mut _c = $pool.get().await?;
            #[allow(unused_mut)]
            let mut $tx = _c.transaction().await.map_err(map_pg_err)?;
            let _res: Result<TxAction<_>> = async { $body }.await;
            finish_tx($tx, _res).await
        }
        .await
    };
}

macro_rules! run_tx_commit {
    ($pool:expr, $tx:ident, $body:block) => {{
        run_tx!($pool, $tx, { let _v = { $body }; Ok(TxAction::Commit(_v)) })
    }};
}

macro_rules! taint_guarded_client_ops {
    ($( $fn_name:ident -> $ret:ty );* $(;)?) => {
        $(
            pub async fn $fn_name<T: ?Sized + ToStatement>(
                &mut self, statement: &T, params: &[&(dyn ToSql + Sync)],
            ) -> std::result::Result<$ret, tokio_postgres::Error> {
                self.tainted = true;
                let res = self.client.as_ref().expect("pooled client active").$fn_name(statement, params).await;
                if res.is_ok() { self.tainted = false; }
                res
            }
        )*
    };
}

impl PooledPgClient {
    pub async fn transaction(&mut self) -> std::result::Result<PgTx<'_>, tokio_postgres::Error> {
        self.tainted = true;
        let tx = self.client.as_mut().expect("pooled client active").transaction().await?;
        Ok(PgTx { tx, stmts: &mut self.stmts, tainted: &mut self.tainted })
    }

    pub async fn prepare_cached(&mut self, sql: &'static str) -> Result<Statement> {
        if let Some(stmt) = self.stmts.get(sql) { return Ok(stmt.clone()); }
        self.tainted = true;
        let stmt = self.client.as_ref().expect("pooled client active").prepare(sql).await.map_err(map_pg_err)?;
        self.tainted = false;
        if self.stmts.len() < 128 { self.stmts.insert(sql, stmt.clone()); }
        Ok(stmt)
    }

    taint_guarded_client_ops! {
        query -> Vec<Row>;
        query_one -> Row;
        query_opt -> Option<Row>;
        execute -> u64;
    }
}

impl Drop for PooledPgClient {
    fn drop(&mut self) {
        if !self.tainted && let Some(client) = self.client.take() && !client.is_closed() {
            let stmts = std::mem::take(&mut self.stmts);
            self.idle.lock().unwrap_or_else(|e| e.into_inner())
                .push(PooledEntry { client, stmts, returned_at: Instant::now() });
        }
        drop(self.permit.take());
    }
}

impl PgPool {
    pub fn new(database_url: impl Into<String>, max_connections: usize) -> Self {
        Self::new_with_provider(Arc::new(PgDsnProvider::static_url(database_url)), max_connections, Duration::from_secs(10))
    }

    pub fn new_with_timeout(database_url: impl Into<String>, max_connections: usize, acquire_timeout: Duration) -> Self {
        Self::new_with_provider(Arc::new(PgDsnProvider::static_url(database_url)), max_connections, acquire_timeout)
    }

    pub fn new_with_provider(dsn_provider: Arc<PgDsnProvider>, max_connections: usize, acquire_timeout: Duration) -> Self {
        let cap = max_connections.clamp(2, 256);
        Self {
            dsn_provider, max_connections: cap, acquire_timeout,
            sem: Arc::new(Semaphore::new(cap)), idle: Arc::new(std::sync::Mutex::new(Vec::with_capacity(cap))),
        }
    }

    pub fn stats(&self) -> (usize, usize, usize) {
        let idle = {
            let mut g = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            g.retain(|e| !e.client.is_closed() && e.returned_at.elapsed() <= PG_POOL_MAX_IDLE_AGE);
            g.len()
        };
        (idle, self.max_connections.saturating_sub(self.sem.available_permits()), self.max_connections)
    }

    pub async fn get(&self) -> Result<PooledPgClient> {
        let permit = tokio::time::timeout(self.acquire_timeout, Arc::clone(&self.sem).acquire_owned()).await
            .map_err(|_| OrchError::internal("timed out acquiring PostgreSQL connection from pool"))?
            .map_err(|_| OrchError::internal("PostgreSQL connection pool closed"))?;
        let reused = {
            let mut g = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            g.retain(|e| !e.client.is_closed() && e.returned_at.elapsed() <= PG_POOL_MAX_IDLE_AGE);
            g.pop()
        };
        let (client, stmts) = match reused {
            Some(entry) => (entry.client, entry.stmts),
            None => (connect_raw_pg(&self.dsn_provider).await?, HashMap::new()),
        };
        Ok(PooledPgClient { client: Some(client), stmts, idle: Arc::clone(&self.idle), permit: Some(permit), tainted: false })
    }
}

async fn observe_pg_op<T, Fut>(op: &'static str, span: tracing::Span, fut: Fut) -> Result<T>
where Fut: std::future::Future<Output = Result<T>> {
    let started = Instant::now();
    let res = tracing::Instrument::instrument(fut, span).await;
    crate::telemetry::record_pg_tx(op, if res.is_ok() { "ok" } else { "error" }, started.elapsed().as_secs_f64());
    res
}

async fn retry_internal<T, F, Fut>(mut f: F, label: &str) -> Result<T>
where F: FnMut() -> Fut, Fut: std::future::Future<Output = Result<T>> {
    const BACKOFF_MS: [u64; 5] = [50, 100, 200, 400, 800];
    let mut last_err = None;
    for &delay_ms in &BACKOFF_MS {
        match f().await {
            Ok(v) => return Ok(v),
            Err(e) if e.code == OrchErrorCode::Internal => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            Err(e) => return Err(e),
        }
    }
    match f().await {
        Ok(v) => Ok(v),
        Err(e) => Err(last_err.map(|_| e).unwrap_or_else(|| OrchError::internal(label))),
    }
}

type PendingTouchMap = HashMap<String, (Instant, Option<u64>)>;

pub struct PgStore {
    pub controller_id: String,
    pub advertise_url: Option<String>,
    pub lease_ttl_secs: i64,
    dsn_provider: Arc<PgDsnProvider>,
    pool: PgPool,
    ha_pool: PgPool,
    bus_tx: broadcast::Sender<PgBusEvent>,
    is_reconcile_leader: AtomicBool,
    leader_valid_until: std::sync::Mutex<Option<Instant>>,
    pending_touches: Mutex<PendingTouchMap>,
    flush_lock: Mutex<()>,
    audit_tx: mpsc::Sender<AuditEvent>,
    audit_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl PgStore {
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_init(
        database_url: &str, max_connections: usize, controller_id: String, advertise_url: Option<String>,
        lease_ttl_secs: u64, cluster_token: &str, explicit_kek_b64: Option<&str>, mcp_notify_tx: broadcast::Sender<String>,
    ) -> Result<(Arc<Self>, String)> {
        Self::connect_and_init_with_seed_kek(
            database_url, max_connections, controller_id, advertise_url, lease_ttl_secs,
            cluster_token, explicit_kek_b64, None, mcp_notify_tx,
        ).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_init_with_seed_kek(
        database_url: &str, max_connections: usize, controller_id: String, advertise_url: Option<String>,
        lease_ttl_secs: u64, cluster_token: &str, explicit_kek_b64: Option<&str>,
        seed_default_keychain_kek_b64: Option<&str>, mcp_notify_tx: broadcast::Sender<String>,
    ) -> Result<(Arc<Self>, String)> {
        Self::connect_and_init_with_provider(
            Arc::new(PgDsnProvider::static_url(database_url)),
            max_connections, controller_id, advertise_url, lease_ttl_secs,
            cluster_token, explicit_kek_b64, seed_default_keychain_kek_b64, None, mcp_notify_tx,
        ).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_and_init_with_provider(
        dsn_provider: Arc<PgDsnProvider>, max_connections: usize, controller_id: String, advertise_url: Option<String>,
        lease_ttl_secs: u64, cluster_token: &str, explicit_kek_b64: Option<&str>,
        seed_default_keychain_kek_b64: Option<&str>, external_default_keychain_kek_b64: Option<&str>,
        mcp_notify_tx: broadcast::Sender<String>,
    ) -> Result<(Arc<Self>, String)> {
        let (bus_tx, _) = broadcast::channel(256);
        let (audit_tx, audit_rx) = mpsc::channel(PG_AUDIT_QUEUE_CAP);
        let (shutdown_tx, _) = watch::channel(false);
        let store = Arc::new(Self {
            controller_id, advertise_url, lease_ttl_secs: to_pg_i64(lease_ttl_secs.max(2)),
            pool: PgPool::new_with_provider(Arc::clone(&dsn_provider), max_connections, Duration::from_secs(10)),
            ha_pool: PgPool::new_with_provider(Arc::clone(&dsn_provider), 2, Duration::from_secs(2)),
            dsn_provider,
            bus_tx, is_reconcile_leader: AtomicBool::new(false),
            leader_valid_until: std::sync::Mutex::new(None),
            pending_touches: Mutex::new(HashMap::new()), flush_lock: Mutex::new(()),
            audit_tx, audit_task: Mutex::new(None), shutdown_tx,
        });
        store.run_migrations().await?;
        let shared_default_kek_b64 = store
            .init_or_verify_cluster_secrets(
                cluster_token,
                explicit_kek_b64,
                seed_default_keychain_kek_b64,
                external_default_keychain_kek_b64,
            )
            .await?;
        store.recover_own_crashed_transitions().await?;
        store.heartbeat_controller().await?;
        let _ = store.try_acquire_or_renew_leader("reconciler", store.lease_ttl_secs).await;
        store.spawn_event_listener(mcp_notify_tx);
        store.spawn_touch_flusher();
        *store.audit_task.lock().await = Some(store.spawn_audit_writer(audit_rx));
        Ok((store, shared_default_kek_b64))
    }

    pub fn is_reconcile_leader(&self) -> bool {
        self.is_reconcile_leader.load(Ordering::Acquire)
            && self.leader_valid_until.lock().unwrap_or_else(|e| e.into_inner()).is_some_and(|u| Instant::now() < u)
    }

    fn set_reconcile_leader(&self, won: bool, valid_until: Option<Instant>) {
        *self.leader_valid_until.lock().unwrap_or_else(|e| e.into_inner()) = if won { valid_until } else { None };
        self.is_reconcile_leader.store(won, Ordering::Release);
    }

    pub fn subscribe_bus(&self) -> broadcast::Receiver<PgBusEvent> { self.bus_tx.subscribe() }
    pub fn pool_stats(&self) -> (usize, usize, usize) { self.pool.stats() }

    async fn list_json_specs<T: DeserializeOwned + Send + Sync + 'static>(&self, sql: &'static str) -> Result<Vec<T>> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(sql).await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        Ok(rows.into_iter().map(|r| r.get::<_, Json<T>>(0).0).collect())
    }

    async fn get_json_spec<T: DeserializeOwned + Send + Sync + 'static>(&self, sql: &'static str, key: &str, label: &str) -> Result<T> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(sql).await?;
        let row = client.query_opt(&stmt, &[&key]).await.map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("{label} '{key}' not found")))?;
        Ok(row.get::<_, Json<T>>(0).0)
    }

    async fn run_migrations(&self) -> Result<()> {
        run_tx_commit!(self.pool, tx, {
            tx.lock_advisory(MIGRATION_ADVISORY_LOCK).await?;
            tx.batch_execute(SCHEMA_V1_SQL).await.map_err(map_pg_err)?;
            tx.exec("INSERT INTO orch_schema_migrations (version) VALUES (1) ON CONFLICT (version) DO NOTHING", &[]).await?;
            if tx.exec("INSERT INTO orch_schema_migrations (version) VALUES (2) ON CONFLICT DO NOTHING", &[]).await? == 1 {
                tx.batch_execute("ALTER TABLE orch_audit_events ADD COLUMN succeeded BOOLEAN").await.map_err(map_pg_err)?;
            }
            if tx.exec("INSERT INTO orch_schema_migrations (version) VALUES (3) ON CONFLICT DO NOTHING", &[]).await? == 1 {
                const MODES: &str = "('default_keychain_kek_b64', 'default_keychain_kek_sha256')";
                let count: i64 = tx.q1(&format!("SELECT count(*) FROM orch_cluster_kv WHERE k IN {MODES}"), &[]).await?.get(0);
                if count > 1 {
                    return Err(OrchError::conflict("database contains both local and Vault Keychain KEK records; reconcile the keys before startup"));
                }
                // Older controllers also write this table. The index protects against a
                // mixed-version replica introducing a second mode after this transaction.
                tx.batch_execute(&format!("CREATE UNIQUE INDEX orch_cluster_one_keychain_kek ON orch_cluster_kv ((1)) WHERE k IN {MODES}"))
                    .await.map_err(map_pg_err)?;
            }
            if tx.exec("INSERT INTO orch_schema_migrations (version) VALUES (4) ON CONFLICT DO NOTHING", &[]).await? == 1 {
                tx.batch_execute(
                    "ALTER TABLE orch_audit_events ADD COLUMN IF NOT EXISTS actor TEXT;\
                     CREATE INDEX IF NOT EXISTS idx_orch_audit_events_actor_ts ON orch_audit_events (actor, ts DESC, id DESC) WHERE actor IS NOT NULL;",
                )
                .await
                .map_err(map_pg_err)?;
            }
            if tx.exec("INSERT INTO orch_schema_migrations (version) VALUES (5) ON CONFLICT DO NOTHING", &[]).await? == 1 {
                tx.batch_execute(
                    "ALTER TABLE orch_nodes ADD COLUMN IF NOT EXISTS cordoned BOOLEAN NOT NULL DEFAULT FALSE;\
                     UPDATE orch_nodes SET cordoned = TRUE, spec = spec || '{\"cordoned\":true}'::jsonb WHERE state = 'draining';\
                     CREATE TABLE IF NOT EXISTS orch_oidc_revoked_sessions (sid TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);\
                     CREATE INDEX IF NOT EXISTS idx_orch_oidc_revoked_expires ON orch_oidc_revoked_sessions (expires_at);\
                     CREATE INDEX IF NOT EXISTS idx_orch_audit_events_sandbox_ts ON orch_audit_events (sandbox_id, ts DESC, id DESC) WHERE sandbox_id IS NOT NULL;\
                     CREATE INDEX IF NOT EXISTS idx_orch_audit_events_node_ts ON orch_audit_events (node_id, ts DESC, id DESC) WHERE node_id IS NOT NULL;\
                     CREATE INDEX IF NOT EXISTS idx_orch_audit_events_kind_ts ON orch_audit_events (kind, ts DESC, id DESC);\
                     CREATE INDEX IF NOT EXISTS idx_orch_audit_events_ts_id ON orch_audit_events (ts DESC, id DESC);",
                )
                .await
                .map_err(map_pg_err)?;
            }
            if tx.exec("INSERT INTO orch_schema_migrations (version) VALUES (6) ON CONFLICT DO NOTHING", &[]).await? == 1 {
                tx.batch_execute(
                    "UPDATE orch_nodes \
                     SET cordoned = TRUE, spec = spec || '{\"cordoned\":true}'::jsonb \
                     WHERE (state = 'draining' OR cordoned = TRUE) \
                       AND COALESCE((spec->>'cordoned')::boolean, FALSE) = FALSE;",
                )
                .await
                .map_err(map_pg_err)?;
            }
        })
    }

    async fn init_or_verify_cluster_secrets(
        &self,
        cluster_token: &str,
        explicit_kek_b64: Option<&str>,
        seed_default_keychain_kek_b64: Option<&str>,
        external_default_keychain_kek_b64: Option<&str>,
    ) -> Result<String> {
        let tok_fp = hex::encode(Sha256::digest(cluster_token.as_bytes()));
        let kek_fp = explicit_kek_b64.map(|k| hex::encode(Sha256::digest(k.as_bytes())));
        let ext_kc_fp = external_default_keychain_kek_b64.map(|k| hex::encode(Sha256::digest(k.as_bytes())));
        let initial_default_kek_b64 = match seed_default_keychain_kek_b64 {
            Some(seed) => seed.to_string(),
            None => {
                use base64::Engine;
                let rnd = rsandbox::crypto::random_token_hex(32).map_err(|e| OrchError::internal(format!("CSPRNG failed: {e}")))?;
                base64::engine::general_purpose::STANDARD.encode(rnd.as_bytes())
            }
        };
        let recorded_kek_fp = kek_fp.as_deref().unwrap_or("none");
        run_tx_commit!(self.pool, tx, {
            tx.lock_advisory(SECRETS_ADVISORY_LOCK).await?;
            if upsert_or_get_kv(&tx, "cluster_token_sha256", &tok_fp).await? != tok_fp {
                return Err(OrchError::forbidden("PostgreSQL cluster_token fingerprint mismatch: all Controller replicas MUST share the exact same --cluster-token"));
            }
            if upsert_or_get_kv(&tx, "master_kek_sha256", recorded_kek_fp).await? != recorded_kek_fp {
                return Err(OrchError::forbidden("PostgreSQL master_kek fingerprint mismatch: all Controller replicas MUST share the exact same RSANDBOX_MASTER_KEY / --key-file / Vault KMS configuration"));
            }
            let other_mode = if external_default_keychain_kek_b64.is_some() {
                "default_keychain_kek_b64"
            } else {
                "default_keychain_kek_sha256"
            };
            if tx.qopt("SELECT 1 FROM orch_cluster_kv WHERE k = $1", &[&other_mode]).await?.is_some() {
                return Err(OrchError::conflict("PostgreSQL Keychain KEK management mode differs from the existing cluster"));
            }
            if let (Some(ext_kek), Some(ext_fp)) = (external_default_keychain_kek_b64, ext_kc_fp.as_deref()) {
                if seed_default_keychain_kek_b64.is_some_and(|local| local != ext_kek) {
                    return Err(OrchError::conflict("local Keychain KEK does not match the Vault Keychain KEK; refusing to orphan existing secrets"));
                }
                // Vault-managed default keychain KEK: store and verify ONLY its SHA-256 fingerprint,
                // never persisting plaintext KEK into PostgreSQL orch_cluster_kv.
                if upsert_or_get_kv(&tx, "default_keychain_kek_sha256", ext_fp).await? != ext_fp {
                    return Err(OrchError::forbidden("PostgreSQL default_keychain_kek fingerprint mismatch: all Controller replicas MUST share the exact same Vault default_keychain_kek"));
                }
                ext_kek.to_string()
            } else {
                let shared_kek = upsert_or_get_kv(&tx, "default_keychain_kek_b64", &initial_default_kek_b64).await?;
                if let Some(seed) = seed_default_keychain_kek_b64 && shared_kek != seed {
                    return Err(OrchError::conflict("PostgreSQL already has a different default_keychain_kek_b64; refusing to overwrite or orphan existing local keychain secrets"));
                }
                shared_kek
            }
        })
    }

    async fn recover_own_crashed_transitions(&self) -> Result<()> {
        let events = run_tx_commit!(self.pool, tx, {
            let now = tx.now().await?;
            let rows = tx.q(
                "SELECT spec, is_warm_provisioning FROM orch_sandboxes WHERE transition_owner = $1 \
                 AND state IN ('created', 'provisioning', 'hibernating', 'stopping', 'terminating', 'migrating') ORDER BY id ASC FOR UPDATE",
                &[&self.controller_id],
            ).await?;
            let mut events = Vec::new();
            for r in rows {
                let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                if r.get::<_, bool>(1) || sbx.is_warm_provisioning {
                    tx.exec("DELETE FROM orch_sandboxes WHERE id = $1", &[&sbx.id]).await?;
                    continue;
                }
                let prev = sbx.state;
                sbx.state = SandboxState::Failed;
                sbx.is_warm_provisioning = false;
                sbx.last_error = Some(format!("owning controller '{}' restarted before {prev:?} completed", self.controller_id));
                sbx.updated_at = now;
                upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                if prev == SandboxState::Provisioning {
                    let ev = PgBusEvent::WakeFinished {
                        sandbox_id: sbx.id.clone(),
                        ok: false,
                        err_code: Some(OrchErrorCode::WorkerUnavailable),
                        err_msg: Some(format!("owning controller '{}' restarted before Provisioning completed", self.controller_id)),
                        origin_controller_id: self.controller_id.clone(),
                    };
                    emit_pg_notify_in_tx(&tx, &ev).await?;
                    events.push(ev);
                }
            }
            events
        })?;
        for ev in events { let _ = self.bus_tx.send(ev); }
        Ok(())
    }

    fn spawn_event_listener(self: &Arc<Self>, mcp_notify_tx: broadcast::Sender<String>) {
        let store = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let (mut backoff_ms, mut is_reconnect) = (200u64, false);
            while !*shutdown_rx.borrow() {
                match connect_pg_parts_from_provider(&store.dsn_provider).await {
                    Ok((client, conn)) => {
                        let started = Instant::now();
                        let (listen_ok, session_res) = match conn {
                            PgConnection::Tls(mut c) => run_listen_session(&store, client, &mut c, &mcp_notify_tx, is_reconnect, &mut shutdown_rx).await,
                            PgConnection::Plain(mut c) => run_listen_session(&store, client, &mut c, &mcp_notify_tx, is_reconnect, &mut shutdown_rx).await,
                        };
                        if let Err(e) = session_res {
                            tracing::warn!(controller_id = %store.controller_id, error = %e, "PostgreSQL LISTEN session ended with error; reconnecting");
                        }
                        is_reconnect = true;
                        if listen_ok && started.elapsed() >= Duration::from_secs(10) { backoff_ms = 200; }
                    }
                    Err(e) => {
                        is_reconnect = true;
                        tracing::warn!(controller_id = %store.controller_id, error = %e, "PostgreSQL LISTEN session connect failed; retrying");
                    }
                }
                if *shutdown_rx.borrow() { break; }
                tokio::select! {
                    _ = shutdown_rx.changed() => if *shutdown_rx.borrow() { break; },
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
                    _ = shutdown_rx.changed() => if *shutdown_rx.borrow() { break; },
                    _ = ticker.tick() => { let _ = store.flush_touches().await; }
                }
            }
        });
    }

    fn spawn_audit_writer(self: &Arc<Self>, mut rx: mpsc::Receiver<AuditEvent>) -> tokio::task::JoinHandle<()> {
        let store = Arc::clone(self);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut batch = Vec::with_capacity(64);
            loop {
                if *shutdown_rx.borrow() {
                    loop {
                        batch.clear();
                        while batch.len() < 64 && let Ok(ev) = rx.try_recv() { batch.push(ev); }
                        if batch.is_empty() { break; }
                        store.flush_audit_batch(&batch).await;
                    }
                    break;
                }
                batch.clear();
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {}
                    maybe_ev = rx.recv() => {
                        let Some(first) = maybe_ev else { break };
                        batch.push(first);
                        while batch.len() < 64 && let Ok(ev) = rx.try_recv() { batch.push(ev); }
                        store.flush_audit_batch(&batch).await;
                    }
                }
            }
        })
    }

    async fn flush_audit_batch(&self, batch: &[AuditEvent]) {
        if batch.is_empty() { return; }
        let Ok(mut client) = self.pool.get().await else { return };
        let Ok(stmt) = client.prepare_cached(
            "INSERT INTO orch_audit_events (ts, controller, kind, sandbox_id, node_id, detail, succeeded, actor) \
             SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], $7::boolean[], $8::text[])",
        ).await else { return };
        let ts: Vec<DateTime<Utc>> = batch.iter().map(|e| e.timestamp).collect();
        let ctrls: Vec<&str> = vec![self.controller_id.as_str(); batch.len()];
        let kinds: Vec<&str> = batch.iter().map(|e| e.kind.as_str()).collect();
        let sbxs: Vec<Option<&str>> = batch.iter().map(|e| e.sandbox_id.as_deref()).collect();
        let nodes: Vec<Option<&str>> = batch.iter().map(|e| e.node_id.as_deref()).collect();
        let details: Vec<&str> = batch.iter().map(|e| e.detail.as_str()).collect();
        let results: Vec<Option<bool>> = batch.iter().map(|e| e.outcome.succeeded()).collect();
        let actors: Vec<Option<&str>> = batch.iter().map(|e| e.actor.as_deref()).collect();
        let _ = client.execute(&stmt, &[&ts, &ctrls, &kinds, &sbxs, &nodes, &details, &results, &actors]).await;
    }

    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.flush_touches().await;
        if let Some(h) = self.audit_task.lock().await.take() { let _ = tokio::time::timeout(Duration::from_secs(2), h).await; }
        if let Ok(mut client) = self.ha_pool.get().await {
            let _ = client.execute("DELETE FROM orch_leader_leases WHERE holder_id = $1", &[&self.controller_id]).await;
            let _ = client.execute("DELETE FROM orch_controllers WHERE controller_id = $1", &[&self.controller_id]).await;
        }
        self.set_reconcile_leader(false, None);
    }

    pub async fn heartbeat_controller(&self) -> Result<()> {
        let span = tracing::debug_span!("pg.tx", op = "heartbeat_controller");
        observe_pg_op("heartbeat_controller", span, async {
            let mut client = self.ha_pool.get().await?;
            let stmt = client.prepare_cached(
                "INSERT INTO orch_controllers (controller_id, advertise_url, started_at, last_heartbeat, expires_at) \
                 VALUES ($1, $2, now(), now(), now() + make_interval(secs => $3)) \
                 ON CONFLICT (controller_id) DO UPDATE SET advertise_url = EXCLUDED.advertise_url, last_heartbeat = now(), \
                   expires_at = GREATEST(orch_controllers.expires_at, now() + make_interval(secs => $3))",
            ).await?;
            let ttl = self.lease_ttl_secs as f64;
            client.execute(&stmt, &[&self.controller_id, &self.advertise_url, &ttl]).await.map_err(map_pg_err)?;
            Ok(())
        }).await
    }

    pub async fn try_acquire_or_renew_leader(&self, lease_name: &str, ttl_secs: i64) -> Result<bool> {
        let clamped_ttl = ttl_secs.max(2);
        let ttl_f64 = clamped_ttl as f64;
        let started = Instant::now();
        let span = tracing::debug_span!("pg.tx", op = "leader_lease", lease_name = %lease_name);
        let res = observe_pg_op("leader_lease", span, async {
            let mut client = self.ha_pool.get().await?;
            let stmt = client.prepare_cached(
                "INSERT INTO orch_leader_leases (lease_name, holder_id, term_epoch, acquired_at, expires_at) \
                 VALUES ($1, $2, 1, now(), now() + make_interval(secs => $3)) \
                 ON CONFLICT (lease_name) DO UPDATE SET holder_id = EXCLUDED.holder_id, \
                   term_epoch = CASE WHEN orch_leader_leases.holder_id = EXCLUDED.holder_id THEN orch_leader_leases.term_epoch ELSE orch_leader_leases.term_epoch + 1 END, \
                   acquired_at = CASE WHEN orch_leader_leases.holder_id = EXCLUDED.holder_id THEN orch_leader_leases.acquired_at ELSE now() END, \
                   expires_at = now() + make_interval(secs => $3) \
                 WHERE orch_leader_leases.holder_id = EXCLUDED.holder_id OR orch_leader_leases.expires_at < now() RETURNING term_epoch",
            ).await?;
            Ok(!client.query(&stmt, &[&lease_name, &self.controller_id, &ttl_f64]).await.map_err(map_pg_err)?.is_empty())
        }).await;
        if lease_name == "reconciler" {
            let won = res.as_ref().copied().unwrap_or(false);
            self.set_reconcile_leader(won, won.then(|| started + Duration::from_secs(clamped_ttl as u64)));
        }
        res
    }

    pub async fn check_ready(&self) -> Result<(bool, usize)> {
        let fut = async {
            let mut client = self.pool.get().await.map_err(|e| OrchError::worker_unavailable(format!("PostgreSQL pool unavailable: {e}")))?;
            let active: i64 = client.query_one("SELECT COUNT(*) FROM orch_controllers WHERE expires_at >= now()", &[]).await
                .map_err(|e| OrchError::worker_unavailable(format!("PostgreSQL readiness query failed: {e}")))?.get(0);
            Ok::<_, OrchError>((self.is_reconcile_leader(), active.max(1) as usize))
        };
        tokio::time::timeout(Duration::from_secs(2), fut).await
            .map_err(|_| OrchError::worker_unavailable("PostgreSQL readiness check timed out"))?
    }

    // ---------------- Profiles & SandboxTypes ----------------

    pub async fn upsert_profile(&self, profile: &SandboxProfile) -> Result<()> {
        profile.limits.validate()?;
        run_tx_commit!(self.pool, tx, {
            if let Some(row) = tx.qopt("SELECT spec FROM orch_profiles WHERE name = $1 FOR UPDATE", &[&profile.name]).await? {
                let existing: SandboxProfile = row.get::<_, Json<SandboxProfile>>(0).0;
                if existing.encrypted != profile.encrypted
                    || existing.key_ref != profile.key_ref
                    || existing.image != profile.image
                {
                    let active: i64 = tx.q1(
                        "SELECT COUNT(*) FROM orch_sandboxes WHERE profile = $1 AND state <> 'terminated'",
                        &[&profile.name],
                    ).await?.get(0);
                    if active > 0 {
                        return Err(OrchError::conflict(format!(
                            "cannot modify encrypted, key_ref, or image on profile '{}' while {active} non-terminated sandbox(es) reference it",
                            profile.name
                        )));
                    }
                }
            }
            upsert_profile_in_tx(&tx, profile).await?;
        })
    }

    pub async fn list_profiles(&self) -> Result<Vec<SandboxProfile>> {
        self.list_json_specs("SELECT spec FROM orch_profiles ORDER BY name ASC").await
    }

    pub async fn get_profile(&self, name: &str) -> Result<SandboxProfile> {
        self.get_json_spec("SELECT spec FROM orch_profiles WHERE name = $1", name, "profile").await
    }

    pub async fn delete_profile(&self, name: &str, force: bool) -> Result<()> {
        run_tx_commit!(self.pool, tx, {
            if tx.qopt("SELECT 1 FROM orch_profiles WHERE name = $1 FOR UPDATE", &[&name]).await?.is_none() {
                return Err(OrchError::not_found(format!("profile '{name}' not found")));
            }
            if !force {
                if tx.q1("SELECT COUNT(*) FROM orch_types WHERE profile = $1", &[&name]).await?.get::<_, i64>(0) > 0 {
                    return Err(OrchError::conflict(format!("profile '{name}' is referenced by registered sandbox types")));
                }
                if tx.q1("SELECT COUNT(*) FROM orch_sandboxes WHERE profile = $1 AND state <> 'terminated'", &[&name]).await?.get::<_, i64>(0) > 0 {
                    return Err(OrchError::conflict(format!("profile '{name}' is referenced by active/hibernated sandboxes")));
                }
            }
            tx.exec("DELETE FROM orch_profiles WHERE name = $1", &[&name]).await?;
        })
    }

    pub async fn upsert_type(&self, stype: &SandboxType) -> Result<()> {
        let ev = PgBusEvent::McpTypeChanged { type_name: stype.name.clone(), origin_controller_id: self.controller_id.clone() };
        run_tx_commit!(self.pool, tx, {
            let prof_row = tx.qopt("SELECT spec FROM orch_profiles WHERE name = $1 FOR KEY SHARE", &[&stype.profile]).await?
                .ok_or_else(|| OrchError::not_found(format!("sandbox type '{}' references non-existent profile '{}'", stype.name, stype.profile)))?;
            let prof: SandboxProfile = prof_row.get::<_, Json<SandboxProfile>>(0).0;
            crate::controller::validate_mount_security(&stype.default_mounts, prof.encrypted)?;
            upsert_type_in_tx(&tx, stype).await?;
            emit_pg_notify_in_tx(&tx, &ev).await?;
        })?;
        let _ = self.bus_tx.send(ev);
        Ok(())
    }

    pub async fn list_types(&self) -> Result<Vec<SandboxType>> {
        self.list_json_specs("SELECT spec FROM orch_types ORDER BY name ASC").await
    }

    pub async fn get_type(&self, name: &str) -> Result<SandboxType> {
        self.get_json_spec("SELECT spec FROM orch_types WHERE name = $1", name, "sandbox type").await
    }

    pub async fn delete_type(&self, name: &str, force: bool) -> Result<()> {
        let ev = PgBusEvent::McpTypeChanged { type_name: name.to_string(), origin_controller_id: self.controller_id.clone() };
        run_tx_commit!(self.pool, tx, {
            if tx.qopt("SELECT 1 FROM orch_types WHERE name = $1 FOR UPDATE", &[&name]).await?.is_none() {
                return Err(OrchError::not_found(format!("sandbox type '{name}' not found")));
            }
            if !force && tx.q1("SELECT COUNT(*) FROM orch_sandboxes WHERE sandbox_type = $1 AND state <> 'terminated'", &[&name]).await?.get::<_, i64>(0) > 0 {
                return Err(OrchError::conflict(format!("sandbox type '{name}' is in use by active/hibernated sandboxes (pass force=true to override)")));
            }
            tx.exec("DELETE FROM orch_types WHERE name = $1", &[&name]).await?;
            emit_pg_notify_in_tx(&tx, &ev).await?;
        })?;
        let _ = self.bus_tx.send(ev);
        Ok(())
    }

    pub async fn get_sandbox_type_binding(&self, id_or_name: &str) -> Result<(String, Option<String>)> {
        let sbx = self.get_sandbox(id_or_name).await?;
        Ok((sbx.id, sbx.sandbox_type))
    }

    // ---------------- Nodes ----------------

    pub async fn register_node(&self, req: WorkerRegisterRequest) -> Result<NodeRecord> {
        run_tx_commit!(self.pool, tx, {
            let now = tx.now().await?;
            let prev = tx.qopt("SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE", &[&req.node_id]).await?
                .map(|r| r.get::<_, Json<NodeRecord>>(0).0);
            if prev.as_ref().is_some_and(|n| n.capabilities.worker_protocol != req.capabilities.worker_protocol) {
                let active: i64 = tx.q1("SELECT COUNT(*) FROM orch_sandboxes WHERE assigned_node = $1 AND state NOT IN ('terminated', 'hibernated')", &[&req.node_id]).await?.get(0);
                if active > 0 { return Err(OrchError::conflict("drain the existing worker before changing its protocol")); }
            }
            let cordoned = prev.as_ref().is_some_and(|n| n.cordoned || n.state == NodeState::Draining);
            let rec = NodeRecord {
                image_digests: req.image_digests, node_id: req.node_id.clone(), rpc_url: req.rpc_url,
                direct_url: req.direct_url,
                state: if cordoned { NodeState::Draining } else { NodeState::Ready },
                cordoned,
                capabilities: req.capabilities, max_sandboxes: req.max_sandboxes.max(1),
                active_sandboxes: prev.as_ref().map_or(0, |n| n.active_sandboxes),
                cache_used_bytes: 0, cache_budget_bytes: req.cache_budget_bytes, labels: req.labels,
                images: req.images, cached_sandboxes: Vec::new(), cached_datasets: Vec::new(),
                registered_at: prev.as_ref().map_or(now, |n| n.registered_at), last_heartbeat_at: now,
            };
            let (st_str, act_sbx, max_sbx) = (node_state_to_db_str(rec.state), to_pg_i32(rec.active_sandboxes), to_pg_i32(rec.max_sandboxes));
            tx.exec(
                "INSERT INTO orch_nodes (node_id, state, cordoned, active_sandboxes, max_sandboxes, last_heartbeat_at, spec) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (node_id) DO UPDATE SET state = EXCLUDED.state, cordoned = EXCLUDED.cordoned, active_sandboxes = EXCLUDED.active_sandboxes, \
                   max_sandboxes = EXCLUDED.max_sandboxes, last_heartbeat_at = EXCLUDED.last_heartbeat_at, spec = EXCLUDED.spec",
                &[&rec.node_id, &st_str, &rec.cordoned, &act_sbx, &max_sbx, &now, &Json(&rec)],
            ).await?;
            rec
        })
    }

    pub async fn heartbeat_node(&self, req: WorkerHeartbeatRequest, has_store: bool) -> Result<WorkerHeartbeatResponse> {
        let span = tracing::debug_span!("pg.tx", op = "heartbeat_node", node_id = %req.node_id);
        observe_pg_op("heartbeat_node", span, async {
            run_tx_commit!(self.pool, tx, {
                let now_stmt = tx.prepare_cached("SELECT now()").await?;
                let now: DateTime<Utc> = tx.q1(&now_stmt, &[]).await?.get(0);
                let node_stmt = tx.prepare_cached("SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE").await?;
                let node_row = tx.qopt(&node_stmt, &[&req.node_id]).await?
                    .ok_or_else(|| OrchError::not_found(format!("node '{}' not registered", req.node_id)))?;
                let mut node: NodeRecord = node_row.get::<_, Json<NodeRecord>>(0).0;

                let sbx_stmt = tx.prepare_cached("SELECT spec FROM orch_sandboxes WHERE assigned_node = $1 AND state <> 'terminated' ORDER BY id ASC FOR UPDATE").await?;
                let sbx_rows = tx.q(&sbx_stmt, &[&req.node_id]).await?;

                let (mut in_flight_prov, mut valid_leases, mut state_mutated, mut activity_only) = (0usize, BTreeMap::new(), Vec::new(), Vec::new());
                let busy_set: std::collections::HashSet<&str> = req.busy_sandboxes.iter().map(String::as_str).collect();
                for r in sbx_rows {
                    let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                    if sbx.state == SandboxState::Provisioning { in_flight_prov += 1; }
                    if heartbeat_lease_valid_state(&sbx) {
                        if maybe_reap_missing_heartbeat_lease(&mut sbx, &req, has_store, now) {
                            state_mutated.push(sbx);
                            continue;
                        }
                        valid_leases.insert(sbx.id.clone(), sbx.lease_epoch);
                        let mut new_active = sbx.last_active_at;
                        if let Some(&ts) = req.lease_activity.get(&sbx.id) { new_active = new_active.max(ts.min(now)); }
                        if busy_set.contains(sbx.id.as_str()) { new_active = new_active.max(now); }
                        if new_active > sbx.last_active_at {
                            activity_only.push((sbx.id.clone(), new_active, new_active.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)));
                        }
                    }
                }
                if node.state == NodeState::Draining {
                    node.cordoned = true;
                } else if node.state == NodeState::Offline {
                    node.state = if node.cordoned { NodeState::Draining } else { NodeState::Ready };
                }
                node.active_sandboxes = req.active_sandboxes.saturating_add(in_flight_prov);
                node.cache_used_bytes = req.cache_used_bytes;
                node.images = req.images;
                node.image_digests = req.image_digests;
                node.cached_sandboxes = req.cached_sandboxes;
                node.cached_datasets = req.cached_datasets;
                node.last_heartbeat_at = now;
                let node_state = node.state;
                let (st_str, act_i32, max_i32) = (node_state_to_db_str(node.state), to_pg_i32(node.active_sandboxes), to_pg_i32(node.max_sandboxes));
                let upd_node = tx.prepare_cached("UPDATE orch_nodes SET state = $2, cordoned = $3, active_sandboxes = $4, max_sandboxes = $5, last_heartbeat_at = $6, spec = $7 WHERE node_id = $1").await?;
                tx.exec(&upd_node, &[&node.node_id, &st_str, &node.cordoned, &act_i32, &max_i32, &now, &Json(&node)]).await?;
                for sbx in &state_mutated { upsert_sandbox_in_tx(&tx, sbx, false, None, None).await?; }
                if !activity_only.is_empty() {
                    let ids: Vec<&str> = activity_only.iter().map(|(id, _, _)| id.as_str()).collect();
                    let tss: Vec<DateTime<Utc>> = activity_only.iter().map(|(_, ts, _)| *ts).collect();
                    let strs: Vec<&str> = activity_only.iter().map(|(_, _, s)| s.as_str()).collect();
                    let act_stmt = tx.prepare_cached(
                        "UPDATE orch_sandboxes s SET last_active_at = GREATEST(s.last_active_at, u.ts), \
                           spec = s.spec || CASE WHEN u.ts > s.last_active_at THEN jsonb_build_object('last_active_at', u.ts_str) ELSE '{}'::jsonb END \
                         FROM unnest($1::text[], $2::timestamptz[], $3::text[]) AS u(id, ts, ts_str) WHERE s.id = u.id",
                    ).await?;
                    tx.exec(&act_stmt, &[&ids, &tss, &strs]).await?;
                }
                WorkerHeartbeatResponse { server_time: now, valid_leases, node_state }
            })
        }).await
    }

    pub async fn list_nodes(&self) -> Result<Vec<NodeRecord>> {
        self.list_json_specs("SELECT spec FROM orch_nodes ORDER BY node_id ASC").await
    }

    pub async fn get_node(&self, node_id: &str) -> Result<Option<NodeRecord>> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached("SELECT spec FROM orch_nodes WHERE node_id = $1").await?;
        Ok(client.query_opt(&stmt, &[&node_id]).await.map_err(map_pg_err)?.map(|r| r.get::<_, Json<NodeRecord>>(0).0))
    }

    pub async fn set_node_draining_and_list_evictable(&self, node_id: &str, has_store: bool) -> Result<Vec<DrainTarget>> {
        run_tx_commit!(self.pool, tx, {
            let row = tx.qopt("SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE", &[&node_id]).await?
                .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
            let mut node: NodeRecord = row.get::<_, Json<NodeRecord>>(0).0;
            node.state = NodeState::Draining;
            node.cordoned = true;
            tx.exec("UPDATE orch_nodes SET state = 'draining', cordoned = TRUE, spec = $2 WHERE node_id = $1", &[&node_id, &Json(&node)]).await?;
            let rows = tx.q("SELECT spec FROM orch_sandboxes WHERE assigned_node = $1 AND state <> 'terminated' ORDER BY id ASC FOR UPDATE", &[&node_id]).await?;
            let (mut out, now) = (Vec::new(), tx.now().await?);
            for r in rows {
                let mut s: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                match classify_drain_sandbox(&mut s, has_store, now) {
                    (Some(t), _) => out.push(t),
                    (None, true) => upsert_sandbox_in_tx(&tx, &s, false, None, None).await?,
                    (None, false) => {}
                }
            }
            out
        })
    }

    pub async fn verify_drain_complete(&self, node_id: &str, has_store: bool) -> Result<NodeRecord> {
        let mut client = self.pool.get().await?;
        let sql = if has_store {
            "SELECT COUNT(*) FROM orch_sandboxes WHERE assigned_node = $1 AND state NOT IN ('terminated', 'hibernated')"
        } else {
            "SELECT COUNT(*) FROM orch_sandboxes WHERE assigned_node = $1 AND state NOT IN ('terminated', 'stopped')"
        };
        if client.query_one(sql, &[&node_id]).await.map_err(map_pg_err)?.get::<_, i64>(0) > 0 {
            return Err(OrchError::conflict("drain incomplete: assigned sandboxes still require shutdown acknowledgement"));
        }
        let row = client.query_opt("SELECT spec FROM orch_nodes WHERE node_id = $1", &[&node_id]).await.map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
        Ok(row.get::<_, Json<NodeRecord>>(0).0)
    }

    pub async fn list_nodes_with_live_counts(&self) -> Result<Vec<NodeRecord>> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT n.spec, COALESCE(c.live_cnt, 0) FROM orch_nodes n \
             LEFT JOIN (SELECT assigned_node, COUNT(*) AS live_cnt FROM orch_sandboxes \
                        WHERE state IN ('running', 'provisioning', 'warm_pooled', 'migrating', 'hibernating', 'stopping', 'terminating') \
                           OR (state = 'failed' AND spec->'pending_shutdown' IS NOT NULL AND spec->>'pending_shutdown' <> 'null') \
                        GROUP BY assigned_node) c ON c.assigned_node = n.node_id ORDER BY n.node_id ASC",
        ).await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        Ok(rows.into_iter().map(|r| {
            let mut n: NodeRecord = r.get::<_, Json<NodeRecord>>(0).0;
            n.active_sandboxes = r.get::<_, i64>(1).max(0) as usize;
            n
        }).collect())
    }

    pub async fn uncordon_node(&self, node_id: &str) -> Result<NodeRecord> {
        run_tx_commit!(self.pool, tx, {
            let row = tx.qopt("SELECT spec FROM orch_nodes WHERE node_id = $1 FOR UPDATE", &[&node_id]).await?
                .ok_or_else(|| OrchError::not_found(format!("node '{node_id}' not found")))?;
            let mut node: NodeRecord = row.get::<_, Json<NodeRecord>>(0).0;
            if node.state == NodeState::Offline {
                return Err(OrchError::conflict(format!("cannot uncordon offline node '{node_id}'; wait for worker heartbeat recovery")));
            }
            node.state = NodeState::Ready;
            node.cordoned = false;
            tx.exec("UPDATE orch_nodes SET state = 'ready', cordoned = FALSE, spec = $2 WHERE node_id = $1", &[&node_id, &Json(&node)]).await?;
            node
        })
    }

    // ---------------- Sandboxes & Atomic Scheduling ----------------

    pub async fn get_sandbox(&self, id_or_name: &str) -> Result<SandboxInstance> {
        self.get_json_spec(
            "SELECT spec FROM orch_sandboxes WHERE id = $1 OR (name = $1 AND state <> 'terminated') \
             ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1",
            id_or_name, "sandbox",
        ).await
    }

    pub async fn get_active_target(&self, id_or_name: &str) -> Result<(SandboxInstance, Option<NodeRecord>, Option<SandboxProfile>)> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT s.spec, n.spec, p.spec FROM orch_sandboxes s \
             LEFT JOIN orch_nodes n ON n.node_id = s.assigned_node LEFT JOIN orch_profiles p ON p.name = s.profile \
             WHERE s.id = $1 OR (s.name = $1 AND s.state <> 'terminated') ORDER BY CASE WHEN s.id = $1 THEN 0 ELSE 1 END LIMIT 1",
        ).await?;
        let row = client.query_opt(&stmt, &[&id_or_name]).await.map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        Ok((row.get::<_, Json<SandboxInstance>>(0).0, row.get::<_, Option<Json<NodeRecord>>>(1).map(|j| j.0), row.get::<_, Option<Json<SandboxProfile>>>(2).map(|j| j.0)))
    }

    pub async fn get_mcp_pinned_target(&self, id_or_name: &str) -> Result<(SandboxInstance, Option<SandboxType>, Option<NodeRecord>, Option<SandboxProfile>)> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT s.spec, t.spec, n.spec, p.spec FROM orch_sandboxes s \
             LEFT JOIN orch_types t ON t.name = s.sandbox_type LEFT JOIN orch_nodes n ON n.node_id = s.assigned_node \
             LEFT JOIN orch_profiles p ON p.name = s.profile \
             WHERE s.id = $1 OR (s.name = $1 AND s.state <> 'terminated') ORDER BY CASE WHEN s.id = $1 THEN 0 ELSE 1 END LIMIT 1",
        ).await?;
        let row = client.query_opt(&stmt, &[&id_or_name]).await.map_err(map_pg_err)?
            .ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
        Ok((
            row.get::<_, Json<SandboxInstance>>(0).0, row.get::<_, Option<Json<SandboxType>>>(1).map(|j| j.0),
            row.get::<_, Option<Json<NodeRecord>>>(2).map(|j| j.0), row.get::<_, Option<Json<SandboxProfile>>>(3).map(|j| j.0),
        ))
    }

    pub async fn list_sandboxes(&self) -> Result<Vec<SandboxInstance>> {
        self.list_json_specs("SELECT spec FROM orch_sandboxes WHERE state <> 'warm_pooled' AND NOT is_warm_provisioning ORDER BY created_at ASC, id ASC").await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_claim_sandbox_tx(
        &self, mut candidate: SandboxInstance, auto_start: bool, can_claim_warm: bool,
        require_linux_exec: bool, published_image_digest: Option<String>, profile: &SandboxProfile,
        idempotency_key: Option<&str>, request_hash: &str, max_running_sandboxes: Option<usize>,
    ) -> Result<PgCreateOutcome> {
        let span = tracing::debug_span!("pg.tx", op = "create_or_claim_sandbox", sandbox_id = %candidate.id);
        observe_pg_op("create_or_claim_sandbox", span, async {
            validate_idle_ttl(candidate.idle_ttl_secs)?;
            run_tx!(self.pool, tx, {
                if auto_start || can_claim_warm {
                    tx.lock_advisory(SCHEDULER_ADVISORY_LOCK).await?;
                } else if let Some(ik) = idempotency_key {
                    tx.lock_advisory(idempotency_advisory_lock_key(ik)).await?;
                }
                let now = tx.now().await?;
                if let Some(ik) = idempotency_key && let Some(existing) = lookup_idempotency_in_tx(&tx, ik, request_hash).await? {
                    return Ok(TxAction::Commit(PgCreateOutcome::Existing(existing)));
                }
                let prof_row = tx.qopt("SELECT spec FROM orch_profiles WHERE name = $1 FOR KEY SHARE", &[&profile.name]).await?
                    .ok_or_else(|| OrchError::not_found(format!("profile '{}' not found", profile.name)))?;
                let profile: SandboxProfile = prof_row.get::<_, Json<SandboxProfile>>(0).0;
                crate::controller::validate_mount_security(&candidate.mounts, profile.encrypted)?;
                if let Some(ref tname) = candidate.sandbox_type
                    && tx.qopt("SELECT 1 FROM orch_types WHERE name = $1 FOR KEY SHARE", &[tname]).await?.is_none()
                {
                    return Err(OrchError::not_found(format!("sandbox type '{tname}' not found")));
                }
                if let Some(ref alias) = candidate.name
                    && tx.q1("SELECT COUNT(*) FROM orch_sandboxes WHERE name = $1 AND state <> 'terminated'", &[alias]).await?.get::<_, i64>(0) > 0
                {
                    return Err(OrchError::conflict(format!("sandbox named '{alias}' already exists")));
                }
                if auto_start && let Some(limit) = max_running_sandboxes {
                    let active = count_running_in_tx(&tx, None).await?;
                    if active >= limit {
                        return Err(OrchError::too_many_requests(format!("controller max_running_sandboxes limit reached ({active}/{limit} active; hibernated sandboxes excluded)")));
                    }
                }
                if auto_start { check_rw_volume_conflicts_in_tx(&tx, &candidate.mounts, None).await?; }

                if can_claim_warm {
                    let warm_rows = tx.q(
                        "SELECT s.spec, n.spec FROM orch_sandboxes s JOIN orch_nodes n ON n.node_id = s.assigned_node \
                         WHERE s.state = 'warm_pooled' AND s.profile = $1 AND n.state = 'ready' ORDER BY s.updated_at ASC FOR UPDATE OF s SKIP LOCKED",
                        &[&profile.name],
                    ).await?;
                    for r in warm_rows {
                        let mut warm_sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                        let node: NodeRecord = r.get::<_, Json<NodeRecord>>(1).0;
                        if warm_candidate_matches(&warm_sbx, &node, &profile, published_image_digest.as_deref(), require_linux_exec) {
                            apply_warm_claim(&mut warm_sbx, &candidate, now);
                            if let Some(ik) = idempotency_key && let Some(existing) = claim_idempotency_in_tx(&tx, ik, request_hash, &warm_sbx.id, now).await? {
                                return Ok(TxAction::Commit(PgCreateOutcome::Existing(existing)));
                            }
                            upsert_sandbox_in_tx(&tx, &warm_sbx, false, None, None).await?;
                            return Ok(TxAction::Commit(PgCreateOutcome::ClaimedWarm(warm_sbx)));
                        }
                    }
                }
                candidate.created_at = now;
                candidate.updated_at = now;
                candidate.last_active_at = now;
                if let Some(ik) = idempotency_key && let Some(existing) = claim_idempotency_in_tx(&tx, ik, request_hash, &candidate.id, now).await? {
                    return Ok(TxAction::Commit(PgCreateOutcome::Existing(existing)));
                }
                upsert_sandbox_in_tx(&tx, &candidate, false, None, None).await?;
                Ok(TxAction::Commit(PgCreateOutcome::Inserted(candidate)))
            })
        }).await
    }

    pub async fn rollback_created_sandbox(&self, sandbox_id: &str, idempotency_key: Option<&str>) -> Result<()> {
        run_tx_commit!(self.pool, tx, {
            let deleted = tx.exec(
                "DELETE FROM orch_sandboxes WHERE id = $1 AND state IN ('created', 'failed') AND transition_owner IS NULL AND (spec->>'rsandbox_id') IS NULL",
                &[&sandbox_id],
            ).await?;
            if deleted > 0 && let Some(ik) = idempotency_key {
                tx.exec("DELETE FROM orch_idempotency WHERE idem_key = $1 AND sandbox_id = $2", &[&ik, &sandbox_id]).await?;
            }
        })
    }

    pub async fn insert_warm_placeholder(&self, inst: &SandboxInstance) -> Result<()> {
        run_tx_commit!(self.pool, tx, {
            let now = tx.now().await?;
            refresh_controller_lease_in_tx(&tx, &self.controller_id, self.advertise_url.as_deref(), self.lease_ttl_secs).await?;
            upsert_sandbox_in_tx(&tx, inst, true, Some(&self.controller_id), Some(now)).await?;
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn begin_wake_tx(
        &self, sbx_id: &str, req: &StartSandboxRequest, exclude_node: Option<&str>,
        enforce_running_limit: bool, max_running_sandboxes: Option<usize>,
        allow_migrating: bool, has_store: bool, expected_image_digest: Option<&str>,
    ) -> Result<PgWakeDecision> {
        let span = tracing::debug_span!("pg.tx", op = "begin_wake", sandbox_id = %sbx_id);
        observe_pg_op("begin_wake", span, async {
            run_tx!(self.pool, tx, {
                tx.lock_advisory(SCHEDULER_ADVISORY_LOCK).await?;
                let now = tx.now().await?;
                let row = tx.qopt("SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE", &[&sbx_id]).await?
                    .ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' not found")))?;
                let mut sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
                let owner: Option<String> = row.get(1);
                if sbx.is_warm_provisioning && enforce_running_limit {
                    return Err(OrchError::conflict(format!("sandbox '{sbx_id}' is an internal warm-pool placeholder and cannot be started")));
                }

                let migrating_owned = allow_migrating && sbx.state == SandboxState::Migrating && owner.as_deref() == Some(self.controller_id.as_str());
                if !migrating_owned && matches!(
                    sbx.state,
                    SandboxState::Hibernating | SandboxState::Stopping | SandboxState::Migrating
                        | SandboxState::Terminating | SandboxState::Terminated | SandboxState::WarmPooled
                ) {
                    return Err(OrchError::conflict(format!("sandbox '{sbx_id}' is {:?} and cannot be started", sbx.state)));
                }
                if sbx.pending_shutdown.is_some() { return Err(OrchError::conflict("shutdown pending")); }
                if sbx.state == SandboxState::Running {
                    if req.mounts.is_some() { return Err(OrchError::conflict("cannot modify mounts while sandbox is Running; stop or hibernate it first")); }
                    return Ok(TxAction::Rollback(PgWakeDecision::AlreadyRunning(Box::new(sbx))));
                }
                if sbx.state == SandboxState::Provisioning {
                    if req.mounts.is_some() { return Err(OrchError::conflict("cannot modify mounts while sandbox is Provisioning")); }
                    match owner.as_deref() {
                        Some(o) if o != self.controller_id => {
                            let alive: i64 = tx.q1("SELECT COUNT(*) FROM orch_controllers WHERE controller_id = $1 AND expires_at >= now()", &[&o]).await?.get(0);
                            if alive > 0 { return Ok(TxAction::Rollback(PgWakeDecision::JoinRemoteWake)); }
                            sbx.state = SandboxState::Failed;
                        }
                        Some(_) if enforce_running_limit => sbx.state = SandboxState::Failed,
                        Some(_) => return Err(OrchError::conflict(format!("sandbox '{sbx_id}' is already Provisioning on this controller"))),
                        None => return Err(OrchError::conflict(format!("sandbox '{sbx_id}' is Provisioning without an active transition owner"))),
                    }
                }
                if enforce_running_limit && let Some(limit) = max_running_sandboxes {
                    let active = count_running_in_tx(&tx, Some(sbx_id)).await?;
                    if active >= limit {
                        return Err(OrchError::too_many_requests(format!("controller max_running_sandboxes limit reached ({active}/{limit} active; hibernated sandboxes excluded)")));
                    }
                }
                let profile: SandboxProfile = tx.qopt("SELECT spec FROM orch_profiles WHERE name = $1 FOR KEY SHARE", &[&sbx.profile]).await?
                    .ok_or_else(|| OrchError::not_found(format!("profile '{}' not found", sbx.profile)))?.get::<_, Json<SandboxProfile>>(0).0;

                let node_rows = tx.q(
                    "SELECT n.spec, COALESCE(c.live_cnt, 0) FROM orch_nodes n \
                     LEFT JOIN (SELECT assigned_node, COUNT(*) AS live_cnt FROM orch_sandboxes \
                                WHERE (state IN ('running', 'provisioning', 'warm_pooled', 'migrating', 'hibernating', 'stopping', 'terminating') \
                                       OR (state = 'failed' AND spec->'pending_shutdown' IS NOT NULL AND spec->>'pending_shutdown' <> 'null')) \
                                  AND id <> $2 \
                                GROUP BY assigned_node) c ON c.assigned_node = n.node_id \
                     WHERE n.state = 'ready' OR n.node_id = $1",
                    &[&sbx.assigned_node, &sbx_id],
                ).await?;
                let mut nodes_map = BTreeMap::new();
                for nr in node_rows {
                    let mut n: NodeRecord = nr.get::<_, Json<NodeRecord>>(0).0;
                    n.active_sandboxes = nr.get::<_, i64>(1).max(0) as usize;
                    nodes_map.insert(n.node_id.clone(), n);
                }
                if sbx.assigned_node.as_ref().and_then(|id| nodes_map.get(id)).is_some_and(|n| !n.capabilities.supports_current_protocol()) {
                    return Err(OrchError::conflict("hibernate on the legacy worker before transferring its lease"));
                }
                let mounts = req.mounts.clone().unwrap_or_else(|| sbx.mounts.clone());
                check_rw_volume_conflicts_in_tx(&tx, &mounts, Some(sbx_id)).await?;

                let (preferred, soft_preferred) = resolve_wake_node_preferences(&sbx, req, has_store)?;
                let req_cg = profile.limits.required_controllers();
                let mut require_versioned_blobs = sbx.requires_versioned_blobs
                    || sbx.assigned_node.as_ref().or(sbx.last_node.as_ref())
                        .and_then(|id| nodes_map.get(id))
                        .is_some_and(|n| n.capabilities.versioned_object_blobs);
                if !require_versioned_blobs
                    && let Some(ref pid) = sbx.forked_from
                    && let Some(prow) = tx.qopt("SELECT spec FROM orch_sandboxes WHERE id = $1", &[pid]).await?
                {
                    let parent: SandboxInstance = prow.get::<_, Json<SandboxInstance>>(0).0;
                    if parent.requires_versioned_blobs
                        || parent.assigned_node.as_ref().or(parent.last_node.as_ref())
                            .and_then(|id| nodes_map.get(id))
                            .is_some_and(|n| n.capabilities.versioned_object_blobs)
                    {
                        require_versioned_blobs = true;
                    }
                }
                let picked = Scheduler::select_node(&nodes_map, &PlacementRequest {
                    sandbox_id: &sbx.id, rsandbox_id: sbx.rsandbox_id.as_deref(), image: &profile.image,
                    expected_image_digest: expected_image_digest.or(sbx.image_digest.as_deref()),
                    node_selector: &sbx.node_selector, mounts: &mounts,
                    require_linux_exec: req.require_linux_exec,
                    require_versioned_blobs,
                    require_cgroup_v2: profile.limits.cgroup_mode == rsandbox::config::CgroupMode::Required,
                    required_cgroup_controllers: &req_cg, preferred_node: preferred, soft_preferred_node: soft_preferred, exclude_node,
                })?.clone();

                let new_epoch = sbx.lease_epoch + 1;
                sbx.state = SandboxState::Provisioning;
                sbx.is_warm_provisioning = !enforce_running_limit;
                sbx.mounts = mounts.clone();
                sbx.lease_epoch = new_epoch;
                sbx.assigned_node = Some(picked.node_id.clone());
                sbx.updated_at = now;
                sbx.last_error = None;
                refresh_controller_lease_in_tx(&tx, &self.controller_id, self.advertise_url.as_deref(), self.lease_ttl_secs).await?;
                upsert_sandbox_in_tx(&tx, &sbx, !enforce_running_limit, Some(&self.controller_id), Some(now)).await?;
                Ok(TxAction::Commit(PgWakeDecision::Leader(Box::new(PgWakeLeaderPlan { sbx, profile, chosen_node: picked, new_epoch, mounts }))))
            })
        }).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_wake_tx(
        &self, sbx_id: &str, expected_epoch: u64, chosen_node_id: &str,
        profile_updated_at: DateTime<Utc>,
        wake_ok: std::result::Result<(String, Option<u64>, Option<String>, bool), OrchError>,
        target_warm_pool: bool,
    ) -> Result<SandboxInstance> {
        let span = tracing::debug_span!("pg.tx", op = "complete_wake", sandbox_id = %sbx_id, node_id = %chosen_node_id, lease_epoch = expected_epoch);
        observe_pg_op("complete_wake", span, retry_internal(|| async {
            let (out, bus_ev) = run_tx!(self.pool, tx, {
                let now = tx.now().await?;
                // Lock `orch_nodes` BEFORE `orch_sandboxes` to match `heartbeat_node` & `reconcile_housekeeping_tx`.
                let (node_is_offline, node_uses_versioned) = if wake_ok.is_ok() {
                    match tx.qopt("SELECT state, spec FROM orch_nodes WHERE node_id = $1 FOR KEY SHARE", &[&chosen_node_id]).await? {
                        Some(r) => {
                            let offline = r.get::<_, String>(0) == "offline";
                            let node: NodeRecord = r.get::<_, Json<NodeRecord>>(1).0;
                            (offline, node.capabilities.versioned_object_blobs)
                        }
                        None => (true, false),
                    }
                } else { (false, false) };
                let row = tx.qopt("SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE", &[&sbx_id]).await?
                    .ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' disappeared")))?;
                let mut sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
                let owner: Option<String> = row.get(1);
                let owns = sbx.state == SandboxState::Provisioning && sbx.lease_epoch == expected_epoch
                    && owner.as_deref() == Some(self.controller_id.as_str());

                match &wake_ok {
                    Ok((rsandbox_id, sync_rev, image_digest, has_vault_keychain)) => {
                        if !owns {
                            let expected_state = if target_warm_pool { SandboxState::WarmPooled } else { SandboxState::Running };
                            if sbx.state == expected_state && sbx.lease_epoch == expected_epoch {
                                return Ok(TxAction::Rollback((Ok(sbx), None)));
                            }
                            return Err(OrchError::lease_fenced(format!(
                                "sandbox '{sbx_id}' state/ownership/epoch changed during wake (state={:?}, epoch={}, expected={expected_epoch})", sbx.state, sbx.lease_epoch
                            )));
                        }
                        sbx.rsandbox_id = Some(rsandbox_id.clone());
                        sbx.sync_revision = (*sync_rev).or(sbx.sync_revision);
                        sbx.profile_updated_at = Some(profile_updated_at);
                        if let Some(d) = image_digest { sbx.image_digest = Some(d.clone()); }
                        sbx.has_vault_keychain = *has_vault_keychain;
                        if node_uses_versioned { sbx.requires_versioned_blobs = true; }
                        sbx.is_warm_provisioning = false;
                        sbx.updated_at = now;
                        let (ev, res) = if node_is_offline {
                            let msg = format!("worker node '{chosen_node_id}' went offline before wake completed");
                            sbx.state = if target_warm_pool { SandboxState::Terminated } else { SandboxState::Failed };
                            sbx.assigned_node = None;
                            sbx.last_error = Some(msg.clone());
                            (PgBusEvent::WakeFinished {
                                sandbox_id: sbx_id.to_string(), ok: false, err_code: Some(OrchErrorCode::WorkerUnavailable),
                                err_msg: Some(truncate_utf8(&msg, PG_NOTIFY_MAX_ERR_BYTES)), origin_controller_id: self.controller_id.clone(),
                            }, Err(OrchError::worker_unavailable(msg)))
                        } else {
                            sbx.state = if target_warm_pool { SandboxState::WarmPooled } else { SandboxState::Running };
                            sbx.assigned_node = Some(chosen_node_id.to_string());
                            sbx.last_node = Some(chosen_node_id.to_string());
                            sbx.last_active_at = now;
                            sbx.last_error = None;
                            (PgBusEvent::WakeFinished {
                                sandbox_id: sbx_id.to_string(), ok: true, err_code: None, err_msg: None, origin_controller_id: self.controller_id.clone(),
                            }, Ok(sbx.clone()))
                        };
                        upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                        emit_pg_notify_in_tx(&tx, &ev).await?;
                        Ok(TxAction::Commit((res, Some(ev))))
                    }
                    Err(err) => {
                        if owns {
                            sbx.state = SandboxState::Failed;
                            sbx.is_warm_provisioning = false;
                            sbx.last_error = Some(err.message.clone());
                            sbx.updated_at = now;
                            upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                            let ev = PgBusEvent::WakeFinished {
                                sandbox_id: sbx_id.to_string(), ok: false, err_code: Some(err.code),
                                err_msg: Some(truncate_utf8(&err.message, PG_NOTIFY_MAX_ERR_BYTES)), origin_controller_id: self.controller_id.clone(),
                            };
                            emit_pg_notify_in_tx(&tx, &ev).await?;
                            Ok(TxAction::Commit((Err(err.clone()), Some(ev))))
                        } else {
                            Ok(TxAction::Rollback((Err(err.clone()), None)))
                        }
                    }
                }
            })?;
            if let Some(ev) = bus_ev { let _ = self.bus_tx.send(ev); }
            out
        }, "complete_wake_tx failed")).await
    }

    pub async fn set_sandbox_has_vault_keychain(&self, sbx_id: &str, has_vault_keychain: bool) -> Result<()> {
        run_tx_commit!(self.pool, tx, {
            if let Some(row) = tx
                .qopt("SELECT spec, transition_owner, transition_started_at FROM orch_sandboxes WHERE id = $1 FOR UPDATE", &[&sbx_id])
                .await?
            {
                let mut sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
                if sbx.has_vault_keychain != has_vault_keychain {
                    sbx.has_vault_keychain = has_vault_keychain;
                    let owner: Option<String> = row.get(1);
                    let started: Option<DateTime<Utc>> = row.get(2);
                    upsert_sandbox_in_tx(&tx, &sbx, false, owner.as_deref(), started).await?;
                }
            }
        })
    }

    pub async fn await_remote_wake(&self, sbx_id: &str, timeout: Duration) -> Result<SandboxInstance> {
        let mut rx = self.bus_tx.subscribe();
        let deadline_sleep = tokio::time::sleep(timeout);
        tokio::pin!(deadline_sleep);
        let mut poll_ticker = tokio::time::interval(Duration::from_secs(1));
        poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut deadline_sleep => return Err(OrchError::new(OrchErrorCode::Timeout, format!("timed out awaiting cross-controller wake of sandbox '{sbx_id}'"))),
                msg = rx.recv() => if let Ok(PgBusEvent::WakeFinished { sandbox_id, ok, err_code, err_msg, .. }) = msg && sandbox_id == sbx_id {
                    return if ok { self.get_sandbox(sbx_id).await } else {
                        Err(OrchError::new(err_code.unwrap_or(OrchErrorCode::WorkerUnavailable), err_msg.unwrap_or_else(|| "remote wake failed".to_string())))
                    };
                },
                _ = poll_ticker.tick() => {
                    let mut client = self.pool.get().await?;
                    let row = client.query_opt(
                        "SELECT s.spec, s.transition_owner, EXISTS(SELECT 1 FROM orch_controllers c WHERE c.controller_id = s.transition_owner AND c.expires_at >= now()) \
                         FROM orch_sandboxes s WHERE s.id = $1", &[&sbx_id],
                    ).await.map_err(map_pg_err)?.ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' not found")))?;
                    let (sbx, owner, alive): (SandboxInstance, Option<String>, bool) = (row.get::<_, Json<SandboxInstance>>(0).0, row.get(1), row.get(2));
                    if sbx.state == SandboxState::Running { return Ok(sbx); }
                    if sbx.state != SandboxState::Provisioning {
                        return Err(OrchError::worker_unavailable(sbx.last_error.unwrap_or_else(|| format!("wake ended in state {:?}", sbx.state))));
                    }
                    if owner.is_some() && !alive {
                        return Err(OrchError::worker_unavailable("remote controller crashed mid-wake; retryable"));
                    }
                }
            }
        }
    }

    pub async fn begin_shutdown_tx(
        &self, id_or_name: &str, req: &ShutdownSandboxRequest,
        expected_state: Option<SandboxState>, idle_only: bool,
    ) -> Result<PgShutdownDecision> {
        let span = tracing::debug_span!("pg.tx", op = "begin_shutdown", sandbox_id = %id_or_name);
        observe_pg_op("begin_shutdown", span, async {
            run_tx!(self.pool, tx, {
                let now = tx.now().await?;
                let mut cur = resolve_sandbox_row_in_tx(&tx, id_or_name, true).await?;
                match apply_begin_shutdown(&mut cur, req, expected_state, idle_only, now)? {
                    dec @ PgShutdownDecision::AlreadyDone(_) => Ok(TxAction::Rollback(dec)),
                    dec @ PgShutdownDecision::Proceed(_) => {
                        refresh_controller_lease_in_tx(&tx, &self.controller_id, self.advertise_url.as_deref(), self.lease_ttl_secs).await?;
                        upsert_sandbox_in_tx(&tx, &cur, false, Some(&self.controller_id), Some(now)).await?;
                        Ok(TxAction::Commit(dec))
                    }
                }
            })
        }).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_shutdown_tx(
        &self, sbx_id: &str, mode: ShutdownMode, expected_epoch: u64, expected_shutdown_gen: u64,
        new_rev: Option<u64>, err_opt: Option<&OrchError>, into_migrating: bool,
    ) -> Result<SandboxInstance> {
        let span = tracing::debug_span!("pg.tx", op = "complete_shutdown", sandbox_id = %sbx_id);
        observe_pg_op("complete_shutdown", span, retry_internal(|| async {
            run_tx!(self.pool, tx, {
                let now = tx.now().await?;
                let row = tx.qopt("SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE", &[&sbx_id]).await?
                    .ok_or_else(|| OrchError::not_found(format!("sandbox '{sbx_id}' disappeared")))?;
                let (mut s, owner): (SandboxInstance, Option<String>) = (row.get::<_, Json<SandboxInstance>>(0).0, row.get(1));
                let owns = s.state == shutdown_transitional_state(mode)
                    && s.lease_epoch == expected_epoch
                    && s.shutdown_generation == expected_shutdown_gen
                    && owner.as_deref() == Some(self.controller_id.as_str());
                if !owns {
                    let expected_final = if err_opt.is_some() {
                        SandboxState::Failed
                    } else if mode == ShutdownMode::Hibernate && into_migrating {
                        SandboxState::Migrating
                    } else {
                        match mode {
                            ShutdownMode::Stop => SandboxState::Stopped,
                            ShutdownMode::Hibernate => SandboxState::Hibernated,
                            ShutdownMode::Destroy => SandboxState::Terminated,
                        }
                    };
                    let migration_owner_ok = !(mode == ShutdownMode::Hibernate && into_migrating && err_opt.is_none())
                        || owner.as_deref() == Some(self.controller_id.as_str());
                    if s.state == expected_final
                        && s.lease_epoch == expected_epoch
                        && s.shutdown_generation == expected_shutdown_gen
                        && migration_owner_ok
                    {
                        return Ok(TxAction::Rollback(s));
                    }
                    return Err(OrchError::lease_fenced(format!(
                        "shutdown transition ownership lost for sandbox '{sbx_id}' (state={:?}, epoch={}, expected_epoch={expected_epoch}, gen={}, expected_gen={expected_shutdown_gen}, owner={:?})",
                        s.state, s.lease_epoch, s.shutdown_generation, owner
                    )));
                }
                if let Some(err) = err_opt {
                    s.state = SandboxState::Failed;
                    s.last_error = Some(err.message.clone());
                    s.updated_at = now;
                    upsert_sandbox_in_tx(&tx, &s, false, None, None).await?;
                    return Ok(TxAction::Commit(s));
                }
                apply_complete_shutdown_ok(&mut s, mode, new_rev, into_migrating, now);
                let (next_owner, next_started) = if mode == ShutdownMode::Hibernate && into_migrating {
                    refresh_controller_lease_in_tx(&tx, &self.controller_id, self.advertise_url.as_deref(), self.lease_ttl_secs).await?;
                    (Some(self.controller_id.as_str()), Some(now))
                } else { (None, None) };
                upsert_sandbox_in_tx(&tx, &s, false, next_owner, next_started).await?;
                Ok(TxAction::Commit(s))
            })
        }, "complete_shutdown_tx failed")).await
    }

    pub async fn begin_migrate_tx(&self, sbx_id: &str) -> Result<SandboxState> {
        let span = tracing::debug_span!("pg.tx", op = "begin_migrate", sandbox_id = %sbx_id);
        observe_pg_op("begin_migrate", span, async {
            run_tx_commit!(self.pool, tx, {
                let now = tx.now().await?;
                let mut s = resolve_sandbox_row_in_tx(&tx, sbx_id, true).await?;
                validate_begin_migrate(&s)?;
                let prev = s.state;
                s.state = SandboxState::Migrating;
                s.updated_at = now;
                refresh_controller_lease_in_tx(&tx, &self.controller_id, self.advertise_url.as_deref(), self.lease_ttl_secs).await?;
                upsert_sandbox_in_tx(&tx, &s, false, Some(&self.controller_id), Some(now)).await?;
                prev
            })
        }).await
    }

    pub async fn abort_migrate_tx(&self, sbx_id: &str, revert_state: SandboxState) {
        let _ = retry_internal(|| async {
            run_tx!(self.pool, tx, {
                let now = tx.now().await?;
                let Some(row) = tx.qopt("SELECT spec, transition_owner FROM orch_sandboxes WHERE id = $1 FOR UPDATE", &[&sbx_id]).await? else {
                    return Ok(TxAction::Rollback(()));
                };
                let (mut s, owner): (SandboxInstance, Option<String>) = (row.get::<_, Json<SandboxInstance>>(0).0, row.get(1));
                let can_revert = (s.state == SandboxState::Migrating && owner.as_deref() == Some(self.controller_id.as_str()))
                    || (s.state == SandboxState::Failed
                        && revert_state == SandboxState::Hibernated
                        && s.rsandbox_id.is_some()
                        && s.pending_shutdown.is_none());
                if can_revert {
                    s.state = revert_state;
                    if revert_state == SandboxState::Hibernated { s.assigned_node = None; }
                    s.updated_at = now;
                    upsert_sandbox_in_tx(&tx, &s, false, None, None).await?;
                    Ok(TxAction::Commit(()))
                } else { Ok(TxAction::Rollback(())) }
            })
        }, "abort_migrate_tx failed").await;
    }

    pub async fn mark_stale_for_rewake(&self, sandbox_id: &str, failed_epoch: u64, has_store: bool) {
        let _: Result<()> = run_tx!(self.pool, tx, {
            let now = tx.now().await?;
            let Some(row) = tx.qopt("SELECT spec FROM orch_sandboxes WHERE id = $1 FOR UPDATE", &[&sandbox_id]).await? else {
                return Ok(TxAction::Rollback(()));
            };
            let mut s: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
            if let Some(ref nid) = s.assigned_node
                && let Some(nr) = tx.qopt("SELECT spec FROM orch_nodes WHERE node_id = $1", &[nid]).await?
                && !nr.get::<_, Json<NodeRecord>>(0).0.capabilities.supports_current_protocol()
            {
                return Ok(TxAction::Rollback(()));
            }
            if s.lease_epoch == failed_epoch && s.state == SandboxState::Running {
                if has_store && s.rsandbox_id.is_some() { s.state = SandboxState::Hibernated; s.assigned_node = None; }
                else { s.state = SandboxState::Stopped; }
                s.updated_at = now;
                upsert_sandbox_in_tx(&tx, &s, false, None, None).await?;
                Ok(TxAction::Commit(()))
            } else { Ok(TxAction::Rollback(())) }
        });
    }

    pub async fn update_sandbox_idle_ttl(&self, id_or_name: &str, idle_ttl_secs: u64) -> Result<SandboxInstance> {
        let ttl_i64 = validate_idle_ttl(idle_ttl_secs)?;
        run_tx_commit!(self.pool, tx, {
            let now = tx.now().await?;
            let mut sbx = resolve_sandbox_row_in_tx(&tx, id_or_name, true).await?;
            if sbx.state == SandboxState::Terminated {
                return Err(OrchError::conflict(format!("sandbox '{}' is Terminated and cannot be updated", sbx.id)));
            }
            sbx.idle_ttl_secs = idle_ttl_secs;
            sbx.updated_at = now;
            tx.exec("UPDATE orch_sandboxes SET idle_ttl_secs = $2, updated_at = $3, spec = $4 WHERE id = $1", &[&sbx.id, &ttl_i64, &now, &Json(&sbx)]).await?;
            sbx
        })
    }

    pub async fn purge_terminated_sandbox(&self, sandbox_id: &str) {
        if let Ok(mut c) = self.pool.get().await {
            let _ = c.execute("DELETE FROM orch_sandboxes WHERE id = $1 AND state = 'terminated'", &[&sandbox_id]).await;
        }
    }

    pub async fn delete_sandbox_row(&self, sandbox_id: &str) {
        if let Ok(mut c) = self.pool.get().await {
            let _ = c.execute("DELETE FROM orch_sandboxes WHERE id = $1 AND (is_warm_provisioning OR state IN ('created', 'failed'))", &[&sandbox_id]).await;
        }
    }

    pub async fn queue_touch(&self, sandbox_id: &str, sync_rev: Option<u64>) {
        let now = Instant::now();
        let mut map = self.pending_touches.lock().await;
        let entry = map.entry(sandbox_id.to_string()).or_insert((now, sync_rev));
        entry.0 = entry.0.max(now);
        if let Some(r) = sync_rev { entry.1 = Some(entry.1.map_or(r, |p| p.max(r))); }
    }

    pub async fn flush_touches(&self) -> Result<()> {
        let _guard = self.flush_lock.lock().await;
        let mut batch: Vec<(String, Instant, Option<u64>)> = {
            let mut map = self.pending_touches.lock().await;
            if map.is_empty() { return Ok(()); }
            map.drain().map(|(id, (ts, rev))| (id, ts, rev)).collect()
        };
        batch.sort_by(|a, b| a.0.cmp(&b.0));
        let flush_now = Instant::now();
        let ids: Vec<&str> = batch.iter().map(|(id, _, _)| id.as_str()).collect();
        let ages: Vec<f64> = batch.iter().map(|(_, ts, _)| flush_now.saturating_duration_since(*ts).as_secs_f64()).collect();
        let revs: Vec<Option<i64>> = batch.iter().map(|(_, _, r)| r.map(to_pg_i64)).collect();

        let span = tracing::debug_span!("pg.tx", op = "flush_touches", count = batch.len());
        let exec_res = observe_pg_op("flush_touches", span, async {
            let mut client = self.pool.get().await?;
            let stmt = client.prepare_cached(
                "WITH locked AS MATERIALIZED (SELECT id FROM orch_sandboxes WHERE id = ANY($1) ORDER BY id ASC FOR UPDATE), \
                 updates AS (SELECT u.id, now() - make_interval(secs => u.age_secs) AS eff_ts, \
                   to_char((now() - make_interval(secs => u.age_secs)) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS eff_ts_str, u.rev \
                   FROM unnest($1::text[], $2::double precision[], $3::bigint[]) AS u(id, age_secs, rev) JOIN locked l ON l.id = u.id) \
                 UPDATE orch_sandboxes s SET last_active_at = GREATEST(s.last_active_at, u.eff_ts), \
                   spec = s.spec || CASE WHEN u.eff_ts > s.last_active_at THEN jsonb_build_object('last_active_at', u.eff_ts_str) ELSE '{}'::jsonb END \
                     || CASE WHEN u.rev IS NOT NULL THEN jsonb_build_object('sync_revision', GREATEST(COALESCE((s.spec->>'sync_revision')::bigint, 0), u.rev)) ELSE '{}'::jsonb END \
                 FROM updates u WHERE s.id = u.id AND (u.eff_ts > s.last_active_at OR u.rev IS NOT NULL)",
            ).await?;
            client.execute(&stmt, &[&ids, &ages, &revs]).await.map_err(map_pg_err)?;
            Ok(())
        }).await;
        if let Err(err) = exec_res {
            let mut map = self.pending_touches.lock().await;
            for (id, ts, rev) in batch {
                let entry = map.entry(id).or_insert((ts, rev));
                entry.0 = entry.0.max(ts);
                if let Some(r) = rev { entry.1 = Some(entry.1.map_or(r, |p| p.max(r))); }
            }
            return Err(err);
        }
        Ok(())
    }

    // ---------------- Reconciler, Metrics, Audit, Import ----------------

    pub async fn revoke_oidc_session(&self, sid: &str, exp_unix: i64) -> Result<()> {
        if sid.is_empty() { return Ok(()); }
        let ev = PgBusEvent::OidcSessionRevoked {
            sid: sid.to_string(),
            exp_unix,
            origin_controller_id: self.controller_id.clone(),
        };
        let exp_f64 = exp_unix as f64;
        run_tx_commit!(self.pool, tx, {
            tx.exec(
                "INSERT INTO orch_oidc_revoked_sessions (sid, expires_at) VALUES ($1, to_timestamp($2::double precision)) \
                 ON CONFLICT (sid) DO UPDATE SET expires_at = GREATEST(orch_oidc_revoked_sessions.expires_at, EXCLUDED.expires_at)",
                &[&sid, &exp_f64],
            ).await?;
            emit_pg_notify_in_tx(&tx, &ev).await?;
        })?;
        let _ = self.bus_tx.send(ev);
        Ok(())
    }

    pub async fn is_oidc_session_revoked(&self, sid: &str) -> Result<bool> {
        if sid.is_empty() { return Ok(false); }
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM orch_oidc_revoked_sessions WHERE sid = $1 AND expires_at >= now())",
        ).await?;
        Ok(client.query_one(&stmt, &[&sid]).await.map_err(map_pg_err)?.get(0))
    }

    pub async fn list_revoked_oidc_sessions(&self) -> Result<Vec<(String, i64)>> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT sid, EXTRACT(EPOCH FROM expires_at)::bigint FROM orch_oidc_revoked_sessions \
             WHERE expires_at >= now() ORDER BY expires_at DESC LIMIT 16384",
        ).await?;
        let rows = client.query(&stmt, &[]).await.map_err(map_pg_err)?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    pub async fn reconcile_housekeeping_tx(&self, node_timeout_secs: u64, has_store: bool, embedded_node_id: Option<&str>) -> Result<Vec<(String, u64)>> {
        let span = tracing::debug_span!("pg.tx", op = "reconcile_housekeeping");
        observe_pg_op("reconcile_housekeeping", span, async {
            // Tx 1: Prune expired rows + recover orphaned/stale transitions (separate from node tx to prevent AB-BA deadlocks).
            let (orphan_events, mut fences_to_write) = run_tx_commit!(self.pool, tx, {
                let now = tx.now().await?;
                for sql in [
                    "DELETE FROM orch_idempotency WHERE created_at < now() - interval '24 hours'",
                    "DELETE FROM orch_controllers WHERE expires_at < now() - interval '5 minutes'",
                    "DELETE FROM orch_sandboxes WHERE state = 'terminated' AND updated_at < now() - interval '24 hours'",
                    "DELETE FROM orch_audit_events WHERE ts < now() - interval '30 days'",
                    "DELETE FROM orch_oidc_revoked_sessions WHERE expires_at < now()",
                ] { tx.exec(sql, &[]).await?; }
                let rows = tx.q(
                    "SELECT s.spec, s.is_warm_provisioning FROM orch_sandboxes s \
                     WHERE s.state IN ('created', 'provisioning', 'hibernating', 'stopping', 'terminating', 'migrating') \
                       AND ((s.transition_owner IS NOT NULL AND NOT EXISTS (SELECT 1 FROM orch_controllers c WHERE c.controller_id = s.transition_owner AND c.expires_at >= now())) \
                            OR (s.transition_started_at IS NOT NULL AND s.transition_started_at < now() - interval '5 minutes')) \
                     ORDER BY s.id ASC FOR UPDATE OF s", &[],
                ).await?;
                let mut events = Vec::new();
                let mut fences = Vec::new();
                for r in rows {
                    let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                    if r.get::<_, bool>(1) || sbx.is_warm_provisioning {
                        tx.exec("DELETE FROM orch_sandboxes WHERE id = $1", &[&sbx.id]).await?;
                        continue;
                    }
                    let prev_st = sbx.state;
                    if let Some(ref rid) = sbx.rsandbox_id {
                        sbx.lease_epoch = sbx.lease_epoch.saturating_add(1);
                        fences.push((rid.clone(), sbx.lease_epoch));
                    }
                    sbx.state = SandboxState::Failed;
                    sbx.is_warm_provisioning = false;
                    sbx.last_error = Some(format!("transition timed out or owning controller crashed before {prev_st:?} completed"));
                    sbx.updated_at = now;
                    upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                    if prev_st == SandboxState::Provisioning {
                        let ev = PgBusEvent::WakeFinished {
                            sandbox_id: sbx.id.clone(), ok: false, err_code: Some(OrchErrorCode::WorkerUnavailable),
                            err_msg: Some("remote controller crashed mid-wake; swept by reconciler; retryable".to_string()),
                            origin_controller_id: self.controller_id.clone(),
                        };
                        emit_pg_notify_in_tx(&tx, &ev).await?;
                        events.push(ev);
                    }
                }
                (events, fences)
            })?;
            for ev in orphan_events { let _ = self.bus_tx.send(ev); }

            // Tx 2: Lock `orch_nodes` BEFORE `orch_sandboxes` (matching `heartbeat_node`).
            let offline_fences = run_tx_commit!(self.pool, tx, {
                let now = tx.now().await?;
                let timeout_f64 = to_pg_i64(node_timeout_secs) as f64;
                let rows = tx.q(
                    "SELECT n.spec FROM orch_nodes n \
                     WHERE (n.state <> 'offline' AND n.last_heartbeat_at < now() - make_interval(secs => $1)) \
                        OR (n.state = 'offline' AND EXISTS ( \
                            SELECT 1 FROM orch_sandboxes s \
                            WHERE s.assigned_node = n.node_id \
                              AND (s.state IN ('running', 'stopped', 'warm_pooled') \
                                   OR (s.state = 'failed' AND COALESCE(s.spec->'pending_shutdown'->>'mode', '') <> 'destroy')) \
                        )) \
                     ORDER BY n.node_id ASC FOR UPDATE", &[&timeout_f64],
                ).await?;
                let mut offline_nodes = Vec::new();
                for nr in rows {
                    let mut node: NodeRecord = nr.get::<_, Json<NodeRecord>>(0).0;
                    if embedded_node_id == Some(node.node_id.as_str()) { continue; }
                    if node.state != NodeState::Offline {
                        if node.state == NodeState::Draining {
                            node.cordoned = true;
                        }
                        node.state = NodeState::Offline;
                        node.active_sandboxes = 0;
                        tx.exec("UPDATE orch_nodes SET state = 'offline', cordoned = $3, active_sandboxes = 0, spec = $2 WHERE node_id = $1", &[&node.node_id, &Json(&node), &node.cordoned]).await?;
                    }
                    if node.capabilities.supports_current_protocol() { offline_nodes.push(node.node_id.clone()); }
                }
                let mut fences = Vec::new();
                if !offline_nodes.is_empty() {
                    let affected = tx.q(
                        "SELECT spec FROM orch_sandboxes \
                         WHERE assigned_node = ANY($1) \
                           AND (state IN ('running', 'stopped', 'warm_pooled') \
                                OR (state = 'failed' AND COALESCE(spec->'pending_shutdown'->>'mode', '') <> 'destroy')) \
                         ORDER BY id ASC FOR UPDATE",
                        &[&offline_nodes],
                    ).await?;
                    for r in affected {
                        let mut sbx: SandboxInstance = r.get::<_, Json<SandboxInstance>>(0).0;
                        if is_offline_node_evacuatable(&sbx) {
                            apply_offline_node_sandbox(&mut sbx, has_store, now);
                            if let Some(ref rid) = sbx.rsandbox_id {
                                fences.push((rid.clone(), sbx.lease_epoch));
                            }
                            upsert_sandbox_in_tx(&tx, &sbx, false, None, None).await?;
                        }
                    }
                }
                fences
            })?;
            fences_to_write.extend(offline_fences);
            Ok(fences_to_write)
        }).await
    }

    pub async fn list_pending_shutdowns(&self) -> Result<Vec<(String, ShutdownSandboxRequest)>> {
        let list: Vec<SandboxInstance> = self.list_json_specs(
            "SELECT spec FROM orch_sandboxes WHERE state = 'failed' AND spec->'pending_shutdown' IS NOT NULL AND spec->>'pending_shutdown' <> 'null'",
        ).await?;
        Ok(list.into_iter().filter_map(|s| s.pending_shutdown.map(|req| (s.id, req))).collect())
    }

    pub async fn list_idle_expired_sandboxes(&self) -> Result<Vec<String>> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT id FROM orch_sandboxes WHERE state = 'running' AND idle_ttl_secs > 0 \
             AND last_active_at + make_interval(secs => idle_ttl_secs::double precision) < now()",
        ).await?;
        Ok(client.query(&stmt, &[]).await.map_err(map_pg_err)?.into_iter().map(|r| r.get(0)).collect())
    }

    pub async fn list_warm_pooled_sandboxes(&self) -> Result<Vec<SandboxInstance>> {
        self.list_json_specs("SELECT spec FROM orch_sandboxes WHERE state = 'warm_pooled'").await
    }

    pub async fn compute_warm_deficits(&self) -> Result<Vec<(SandboxProfile, usize)>> {
        let mut client = self.pool.get().await?;
        let ready_stmt = client.prepare_cached("SELECT COUNT(*) FROM orch_nodes WHERE state = 'ready'").await?;
        if client.query_one(&ready_stmt, &[]).await.map_err(map_pg_err)?.get::<_, i64>(0) == 0 { return Ok(Vec::new()); }
        let stmt = client.prepare_cached(
            "SELECT p.spec, COALESCE(c.cnt, 0) FROM orch_profiles p \
             LEFT JOIN (SELECT profile, COUNT(*) AS cnt FROM orch_sandboxes WHERE state = 'warm_pooled' OR is_warm_provisioning GROUP BY profile) c ON c.profile = p.name",
        ).await?;
        Ok(client.query(&stmt, &[]).await.map_err(map_pg_err)?.into_iter().filter_map(|r| {
            let prof: SandboxProfile = r.get::<_, Json<SandboxProfile>>(0).0;
            let cur = r.get::<_, i64>(1).max(0) as usize;
            (prof.min_warm_pool > cur).then(|| (prof.clone(), prof.min_warm_pool - cur))
        }).collect())
    }

    pub async fn metrics_counts(&self) -> Result<PgMetricsCounts> {
        let mut client = self.pool.get().await?;
        let stmt = client.prepare_cached(
            "SELECT n.total, n.ready, s.total, s.running, s.hibernated, s.warm_pooled, t.total, c.active \
             FROM (SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE state = 'ready') AS ready FROM orch_nodes) n \
             CROSS JOIN (SELECT COUNT(*) FILTER (WHERE state NOT IN ('warm_pooled', 'terminated') AND NOT is_warm_provisioning) AS total, \
               COUNT(*) FILTER (WHERE state = 'running') AS running, COUNT(*) FILTER (WHERE state = 'hibernated') AS hibernated, \
               COUNT(*) FILTER (WHERE state = 'warm_pooled') AS warm_pooled FROM orch_sandboxes) s \
             CROSS JOIN (SELECT COUNT(*) AS total FROM orch_types) t \
             CROSS JOIN (SELECT COUNT(*) AS active FROM orch_controllers WHERE expires_at >= now()) c",
        ).await?;
        let row = client.query_one(&stmt, &[]).await.map_err(map_pg_err)?;
        let g = |i| row.get::<_, i64>(i).max(0) as usize;
        Ok(PgMetricsCounts {
            nodes_total: g(0), nodes_ready: g(1), sandboxes_total: g(2), sandboxes_running: g(3),
            sandboxes_hibernated: g(4), sandboxes_warm_pooled: g(5), sandbox_types_total: g(6), active_controllers: g(7).max(1),
        })
    }

    pub fn append_audit_async(self: &Arc<Self>, ev: AuditEvent) { let _ = self.audit_tx.try_send(ev); }

    pub async fn list_audit_events(&self, query: &AuditListQuery) -> Result<AuditListResponse> {
        let limit = query.clamped_limit();
        let span = tracing::info_span!("orch.pg.list_audit_events", controller_id = %self.controller_id, limit);
        observe_pg_op("list_audit_events", span, async move {
            let mut client = self.pool.get().await?;
            let (sbx, node, kind, actor) = (
                query.sandbox_id.as_deref().filter(|s| !s.is_empty()),
                query.node_id.as_deref().filter(|s| !s.is_empty()),
                query.kind.as_deref().filter(|s| !s.is_empty()),
                query.actor.as_deref().filter(|s| !s.is_empty()),
            );
            let result = query.outcome.and_then(AuditOutcome::succeeded);
            let fetch_limit = (limit + 1) as i64;
            let mut clauses: Vec<String> = Vec::new();
            let mut params: Vec<&(dyn ToSql + Sync)> = Vec::new();
            if let Some(ref v) = sbx {
                params.push(v);
                clauses.push(format!("sandbox_id = ${}", params.len()));
            }
            if let Some(ref v) = node {
                params.push(v);
                clauses.push(format!("node_id = ${}", params.len()));
            }
            if let Some(ref v) = kind {
                params.push(v);
                clauses.push(format!("kind = ${}", params.len()));
            }
            if let Some(ref v) = actor {
                params.push(v);
                clauses.push(format!("actor = ${}", params.len()));
            }
            if let Some(ref v) = query.before_ts {
                params.push(v);
                clauses.push(format!("ts < ${}", params.len()));
            }
            if let Some(ref v) = query.since_ts {
                params.push(v);
                clauses.push(format!("ts >= ${}", params.len()));
            }
            if query.outcome.is_some() {
                params.push(&result);
                clauses.push(format!("succeeded IS NOT DISTINCT FROM ${}::BOOLEAN", params.len()));
            }
            params.push(&fetch_limit);
            let where_sql = if clauses.is_empty() {
                String::new()
            } else {
                format!("WHERE {} ", clauses.join(" AND "))
            };
            let sql = format!(
                "SELECT id, ts, controller, kind, sandbox_id, node_id, detail, succeeded, actor FROM orch_audit_events \
                 {where_sql}ORDER BY ts DESC, id DESC LIMIT ${}",
                params.len()
            );
            let rows = client.query(&sql, &params).await.map_err(map_pg_err)?;
            let has_more = rows.len() > limit;
            let events = rows.into_iter().take(limit).map(|r| AuditEventView {
                id: Some(r.get(0)), timestamp: r.get(1), controller: Some(r.get(2)), kind: r.get(3),
                actor: r.get(8), sandbox_id: r.get(4), node_id: r.get(5), detail: r.get(6), outcome: AuditOutcome::from_succeeded(r.get(7)),
            }).collect();
            Ok(AuditListResponse { events, has_more })
        }).await
    }

    pub async fn import_cluster_state(&self, st: &ClusterState) -> Result<(usize, usize, usize)> {
        run_tx_commit!(self.pool, tx, {
            tx.lock_advisory(MIGRATION_ADVISORY_LOCK).await?;
            for prof in st.profiles.values() { upsert_profile_in_tx(&tx, prof).await?; }
            for stype in st.types.values() { upsert_type_in_tx(&tx, stype).await?; }
            for sbx in st.sandboxes.values() { upsert_sandbox_in_tx(&tx, sbx, sbx.is_warm_provisioning, None, None).await?; }
            for (ik, rec) in &st.idempotency {
                tx.exec("INSERT INTO orch_idempotency (idem_key, request_hash, sandbox_id, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (idem_key) DO NOTHING",
                    &[&ik, &rec.request_hash, &rec.sandbox_id, &rec.created_at]).await?;
            }
            (st.profiles.len(), st.types.len(), st.sandboxes.len())
        })
    }
}

// ---------------- Shared Transactional SQL Helpers ----------------

async fn upsert_or_get_kv(tx: &PgTx<'_>, k: &str, v: &str) -> Result<String> {
    tx.exec("INSERT INTO orch_cluster_kv (k, v) VALUES ($1, $2) ON CONFLICT (k) DO NOTHING", &[&k, &v]).await?;
    Ok(tx.q1("SELECT v FROM orch_cluster_kv WHERE k = $1", &[&k]).await?.get(0))
}

async fn check_rw_volume_conflicts_in_tx(tx: &PgTx<'_>, mounts: &[VolumeMountRequest], exclude_id: Option<&str>) -> Result<()> {
    if !mounts.iter().any(|m| m.kind == crate::model::VolumeKind::ObjectStoreRw) { return Ok(()); }
    let rows = match exclude_id {
        Some(ex) => tx.q(
            "SELECT spec FROM orch_sandboxes WHERE id <> $1 \
             AND spec->'mounts' @> '[{\"kind\":\"object_store_rw\"}]'::jsonb \
             AND (state IN ('running', 'provisioning', 'migrating', 'hibernating', 'stopping', 'terminating', 'warm_pooled') \
                  OR (state = 'failed' AND ((spec->'pending_shutdown' IS NOT NULL AND spec->>'pending_shutdown' <> 'null') OR assigned_node IS NOT NULL)))",
            &[&ex],
        ).await?,
        None => tx.q(
            "SELECT spec FROM orch_sandboxes \
             WHERE spec->'mounts' @> '[{\"kind\":\"object_store_rw\"}]'::jsonb \
               AND (state IN ('running', 'provisioning', 'migrating', 'hibernating', 'stopping', 'terminating', 'warm_pooled') \
                    OR (state = 'failed' AND ((spec->'pending_shutdown' IS NOT NULL AND spec->>'pending_shutdown' <> 'null') OR assigned_node IS NOT NULL)))",
            &[],
        ).await?,
    };
    let active: Vec<SandboxInstance> = rows.into_iter().map(|r| r.get::<_, Json<SandboxInstance>>(0).0).collect();
    crate::controller::check_rw_volume_conflicts(mounts, &active, exclude_id)
}

async fn refresh_controller_lease_in_tx(tx: &PgTx<'_>, controller_id: &str, advertise_url: Option<&str>, lease_ttl_secs: i64) -> Result<()> {
    let ttl = lease_ttl_secs.max(2) as f64;
    tx.exec(
        "INSERT INTO orch_controllers (controller_id, advertise_url, started_at, last_heartbeat, expires_at) VALUES ($1, $2, now(), now(), now() + make_interval(secs => $3)) \
         ON CONFLICT (controller_id) DO UPDATE SET advertise_url = EXCLUDED.advertise_url, last_heartbeat = now(), \
           expires_at = GREATEST(orch_controllers.expires_at, now() + make_interval(secs => $3))",
        &[&controller_id, &advertise_url, &ttl],
    ).await?;
    Ok(())
}

async fn emit_pg_notify_in_tx(tx: &PgTx<'_>, ev: &PgBusEvent) -> Result<()> {
    if let Ok(payload) = serde_json::to_string(ev) {
        tx.exec("SELECT pg_notify($1, $2)", &[&PG_EVENT_CHANNEL, &payload]).await?;
    }
    Ok(())
}

async fn upsert_profile_in_tx(tx: &PgTx<'_>, profile: &SandboxProfile) -> Result<()> {
    tx.exec("INSERT INTO orch_profiles (name, spec, updated_at) VALUES ($1, $2, $3) ON CONFLICT (name) DO UPDATE SET spec = EXCLUDED.spec, updated_at = EXCLUDED.updated_at",
        &[&profile.name, &Json(profile), &profile.updated_at]).await?;
    Ok(())
}

async fn upsert_type_in_tx(tx: &PgTx<'_>, stype: &SandboxType) -> Result<()> {
    tx.exec("INSERT INTO orch_types (name, profile, spec, updated_at) VALUES ($1, $2, $3, $4) ON CONFLICT (name) DO UPDATE SET profile = EXCLUDED.profile, spec = EXCLUDED.spec, updated_at = EXCLUDED.updated_at",
        &[&stype.name, &stype.profile, &Json(stype), &stype.updated_at]).await?;
    Ok(())
}

async fn lookup_idempotency_in_tx(tx: &PgTx<'_>, ik: &str, request_hash: &str) -> Result<Option<SandboxInstance>> {
    let Some(row) = tx.qopt("SELECT request_hash, sandbox_id FROM orch_idempotency WHERE idem_key = $1 FOR UPDATE", &[&ik]).await? else { return Ok(None) };
    let (saved_hash, saved_sbx_id): (Option<String>, String) = (row.get(0), row.get(1));
    if saved_hash.as_deref().is_some_and(|h| h != request_hash) {
        return Err(OrchError::conflict("idempotency key already used for a different request"));
    }
    if let Some(sbx_row) = tx.qopt("SELECT spec FROM orch_sandboxes WHERE id = $1", &[&saved_sbx_id]).await? {
        return Ok(Some(sbx_row.get::<_, Json<SandboxInstance>>(0).0));
    }
    tx.exec("DELETE FROM orch_idempotency WHERE idem_key = $1", &[&ik]).await?;
    Ok(None)
}

async fn claim_idempotency_in_tx(tx: &PgTx<'_>, ik: &str, request_hash: &str, sandbox_id: &str, now: DateTime<Utc>) -> Result<Option<SandboxInstance>> {
    const SQL: &str = "INSERT INTO orch_idempotency (idem_key, request_hash, sandbox_id, created_at) VALUES ($1, $2, $3, $4) ON CONFLICT (idem_key) DO NOTHING";
    let h = Some(request_hash);
    if tx.exec(SQL, &[&ik, &h, &sandbox_id, &now]).await? > 0 { return Ok(None); }
    if let Some(existing) = lookup_idempotency_in_tx(tx, ik, request_hash).await? { return Ok(Some(existing)); }
    if tx.exec(SQL, &[&ik, &h, &sandbox_id, &now]).await? == 0 {
        return Err(OrchError::conflict("concurrent idempotency key conflict; retry"));
    }
    Ok(None)
}

async fn resolve_sandbox_row_in_tx(tx: &PgTx<'_>, id_or_name: &str, for_update: bool) -> Result<SandboxInstance> {
    let sql = if for_update {
        "SELECT spec, last_active_at FROM orch_sandboxes WHERE id = $1 OR (name = $1 AND state <> 'terminated') ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1 FOR UPDATE"
    } else {
        "SELECT spec, last_active_at FROM orch_sandboxes WHERE id = $1 OR (name = $1 AND state <> 'terminated') ORDER BY CASE WHEN id = $1 THEN 0 ELSE 1 END LIMIT 1"
    };
    let row = tx.qopt(sql, &[&id_or_name]).await?.ok_or_else(|| OrchError::not_found(format!("sandbox '{id_or_name}' not found")))?;
    let mut sbx: SandboxInstance = row.get::<_, Json<SandboxInstance>>(0).0;
    let col_ts: DateTime<Utc> = row.get(1);
    if col_ts > sbx.last_active_at { sbx.last_active_at = col_ts; }
    Ok(sbx)
}

async fn count_running_in_tx(tx: &PgTx<'_>, exclude_id: Option<&str>) -> Result<usize> {
    let cnt: i64 = match exclude_id {
        Some(ex) => tx.q1("SELECT COUNT(*) FROM orch_sandboxes WHERE state IN ('running', 'provisioning', 'migrating') AND NOT is_warm_provisioning AND id <> $1", &[&ex]).await?.get(0),
        None => tx.q1("SELECT COUNT(*) FROM orch_sandboxes WHERE state IN ('running', 'provisioning', 'migrating') AND NOT is_warm_provisioning", &[]).await?.get(0),
    };
    Ok(cnt.max(0) as usize)
}

async fn upsert_sandbox_in_tx(
    tx: &PgTx<'_>, sbx: &SandboxInstance, is_warm_provisioning: bool,
    transition_owner: Option<&str>, transition_started_at: Option<DateTime<Utc>>,
) -> Result<()> {
    let (st_str, epoch, ttl) = (state_to_db_str(sbx.state), to_pg_i64(sbx.lease_epoch), to_pg_i64(sbx.idle_ttl_secs.min(MAX_IDLE_TTL_SECS)));
    tx.exec(
        "INSERT INTO orch_sandboxes (id, name, profile, sandbox_type, state, assigned_node, lease_epoch, is_warm_provisioning, \
           transition_owner, transition_started_at, idle_ttl_secs, created_at, last_active_at, updated_at, spec) \
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) \
         ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, profile=EXCLUDED.profile, sandbox_type=EXCLUDED.sandbox_type, \
           state=EXCLUDED.state, assigned_node=EXCLUDED.assigned_node, lease_epoch=EXCLUDED.lease_epoch, \
           is_warm_provisioning=EXCLUDED.is_warm_provisioning, transition_owner=EXCLUDED.transition_owner, \
           transition_started_at=EXCLUDED.transition_started_at, idle_ttl_secs=EXCLUDED.idle_ttl_secs, \
           last_active_at=EXCLUDED.last_active_at, updated_at=EXCLUDED.updated_at, spec=EXCLUDED.spec",
        &[&sbx.id, &sbx.name, &sbx.profile, &sbx.sandbox_type, &st_str, &sbx.assigned_node, &epoch,
          &is_warm_provisioning, &transition_owner, &transition_started_at, &ttl, &sbx.created_at,
          &sbx.last_active_at, &sbx.updated_at, &Json(sbx)],
    ).await?;
    Ok(())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes { return s.to_string(); }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    format!("{}...", &s[..end])
}

struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) { if let Some(h) = self.0.take() { h.abort(); } }
}

async fn run_listen_session<S, T>(
    store: &Arc<PgStore>, client: Client, conn: &mut tokio_postgres::Connection<S, T>,
    mcp_notify_tx: &broadcast::Sender<String>, is_reconnect: bool, shutdown_rx: &mut watch::Receiver<bool>,
) -> (bool, std::result::Result<(), tokio_postgres::Error>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::StreamExt;
    let mut msg_stream = stream::poll_fn(|cx| conn.poll_message(cx));
    let (stop, established) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(false)));
    let (stop_bg, est_bg) = (Arc::clone(&stop), Arc::clone(&established));
    let (err_tx, mut err_rx) = tokio::sync::oneshot::channel::<Option<tokio_postgres::Error>>();
    let notify_on_listen = is_reconnect.then(|| (mcp_notify_tx.clone(), store.bus_tx.clone(), store.controller_id.clone()));

    let _driver_guard = AbortOnDrop(Some(tokio::spawn(async move {
        let listen_sql = format!("LISTEN {PG_EVENT_CHANNEL}");
        match tokio::time::timeout(Duration::from_secs(5), client.batch_execute(&listen_sql)).await {
            Ok(Ok(())) => est_bg.store(true, Ordering::Release),
            Ok(Err(e)) => { let _ = err_tx.send(Some(e)); return; }
            Err(_) => { let _ = err_tx.send(None); return; }
        }
        if let Some((tx, bus_tx, origin_controller_id)) = notify_on_listen {
            let _ = tx.send("*".to_string());
            let _ = bus_tx.send(PgBusEvent::ListenReconnected { origin_controller_id });
        }
        let mut ping = tokio::time::interval(Duration::from_secs(25));
        ping.tick().await;
        loop {
            tokio::select! {
                _ = stop_bg.notified() => break,
                _ = ping.tick() => match tokio::time::timeout(Duration::from_secs(5), client.simple_query("SELECT 1")).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => { let _ = err_tx.send(Some(e)); break; }
                    Err(_) => { let _ = err_tx.send(None); break; }
                }
            }
        }
    })));

    let res = loop {
        if *shutdown_rx.borrow() { break Ok(()); }
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => if *shutdown_rx.borrow() { break Ok(()); },
            driver_err = &mut err_rx => break match driver_err { Ok(Some(e)) => Err(e), _ => Ok(()) },
            next_msg = msg_stream.next() => match next_msg {
                Some(Ok(AsyncMessage::Notification(notif))) => {
                    if let Ok(ev) = serde_json::from_str::<PgBusEvent>(notif.payload()) && ev.origin_controller_id() != store.controller_id {
                        if let PgBusEvent::McpTypeChanged { ref type_name, .. } = ev { let _ = mcp_notify_tx.send(type_name.clone()); }
                        let _ = store.bus_tx.send(ev);
                    }
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => break Err(e),
                None => break Ok(()),
            }
        }
    };
    stop.notify_waiters();
    (established.load(Ordering::Acquire), res)
}
