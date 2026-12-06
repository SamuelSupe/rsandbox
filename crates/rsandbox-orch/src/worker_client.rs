use crate::endpoint_pool::{MAX_HTTP_BODY_BYTES, is_io_timeout, read_ureq_body_bounded};
use crate::error::{ApiErrorEnvelope, OrchError, OrchErrorCode, Result};
use crate::model::{
    ActiveExecInfo, ExecResponse, ExecStreamEvent, ServiceInfo, ServiceLogsResponse,
    SessionExecResponse, SessionInfo, SessionStreamEvent, WorkerCheckpointRpcRequest,
    WorkerCheckpointRpcResponse, WorkerDbRpcRequest, WorkerExecRpcRequest, WorkerForkRpcRequest,
    WorkerFsRpcRequest, WorkerKeychainRpcRequest, WorkerKillExecRpcRequest,
    WorkerNetEventsRpcRequest, WorkerServiceListRpcRequest, WorkerServiceLogsRpcRequest,
    WorkerServiceStartRpcRequest, WorkerServiceStopRpcRequest, WorkerSessionControlRpcRequest,
    WorkerSessionCreateRpcRequest, WorkerSessionExecRpcRequest, WorkerSessionListRpcRequest,
    WorkerShutdownRpcRequest, WorkerShutdownRpcResponse, WorkerSnapshotRpcRequest,
    WorkerWakeRequest, WorkerWakeResponse,
};
use crate::worker::WorkerEngine;
use hyper::body::Body as _;
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch};

fn collect_outbound_trace_headers() -> Vec<(String, String)> {
    let mut headers = Vec::with_capacity(3);
    if let Some(req_id) = crate::telemetry::current_request_id() {
        headers.push((rsandbox::telemetry::HEADER_REQUEST_ID.to_string(), req_id));
    }
    rsandbox::telemetry::inject_current_trace_headers(&mut headers);
    headers
}

const MAX_WORKER_RPC_RESPONSE_BYTES: u64 = MAX_HTTP_BODY_BYTES;
const MAX_WORKER_ERR_BODY_BYTES: u64 = 1024 * 1024;
const MAX_STREAM_LINE_BYTES: usize = 4 * 1024 * 1024;
const HTTP1_POOL_MAX_IDLE_PER_HOST: usize = 32;
const HTTP1_POOL_MAX_IDLE_TOTAL: usize = 128;
const HTTP1_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const HTTP1_POOL_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const MAX_EXEC_TIMEOUT_MS: u64 = 86_400_000;
const MAX_RPC_TIMEOUT_SECS: u64 = 86_400 + 60;

struct PooledHttp1Conn {
    sender: hyper::client::conn::http1::SendRequest<axum::body::Body>,
    conn_guard: AbortHandleOnDrop,
    returned_at: Instant,
}

type Http1PoolKey = (tokio::runtime::Id, String, u16);

#[derive(Default)]
struct Http1ConnPool {
    idle: HashMap<Http1PoolKey, Vec<PooledHttp1Conn>>,
    total_idle: usize,
    last_sweep: Option<Instant>,
}

impl Http1ConnPool {
    fn maybe_sweep_expired(&mut self) {
        if self
            .last_sweep
            .is_none_or(|t| t.elapsed() >= HTTP1_POOL_SWEEP_INTERVAL)
        {
            self.sweep_expired();
            self.last_sweep = Some(Instant::now());
        }
    }

    fn purge_key(&mut self, key: &Http1PoolKey) {
        if let Some(bucket) = self.idle.remove(key) {
            self.total_idle = self.total_idle.saturating_sub(bucket.len());
        }
    }

    fn pop(&mut self, key: &Http1PoolKey) -> Option<PooledHttp1Conn> {
        self.maybe_sweep_expired();
        let bucket = self.idle.get_mut(key)?;
        while let Some(conn) = bucket.pop() {
            self.total_idle = self.total_idle.saturating_sub(1);
            let alive = !conn.sender.is_closed()
                && conn
                    .conn_guard
                    .0
                    .as_ref()
                    .is_some_and(|h| !h.is_finished())
                && conn.returned_at.elapsed() < HTTP1_POOL_IDLE_TTL;
            if alive {
                if bucket.is_empty() {
                    self.idle.remove(key);
                }
                return Some(conn);
            }
        }
        self.idle.remove(key);
        None
    }

    fn sweep_expired(&mut self) {
        let mut removed = 0usize;
        self.idle.retain(|_, bucket| {
            let before = bucket.len();
            bucket.retain(|c| {
                !c.sender.is_closed()
                    && c.conn_guard.0.as_ref().is_some_and(|h| !h.is_finished())
                    && c.returned_at.elapsed() < HTTP1_POOL_IDLE_TTL
            });
            removed += before.saturating_sub(bucket.len());
            !bucket.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }

    fn put(&mut self, key: Http1PoolKey, conn: PooledHttp1Conn) {
        if conn.sender.is_closed()
            || conn
                .conn_guard
                .0
                .as_ref()
                .is_none_or(|h| h.is_finished())
        {
            return;
        }
        self.maybe_sweep_expired();
        if self.total_idle >= HTTP1_POOL_MAX_IDLE_TOTAL {
            self.sweep_expired();
        }
        if self.total_idle >= HTTP1_POOL_MAX_IDLE_TOTAL {
            // Evict oldest idle connection across all hosts to enforce strict global cap.
            if let Some(evict_key) = self
                .idle
                .iter()
                .filter_map(|(k, b)| b.first().map(|c| (k.clone(), c.returned_at)))
                .min_by_key(|(_, ts)| *ts)
                .map(|(k, _)| k)
                && let Some(bucket) = self.idle.get_mut(&evict_key)
                && !bucket.is_empty()
            {
                bucket.remove(0);
                self.total_idle = self.total_idle.saturating_sub(1);
                if bucket.is_empty() {
                    self.idle.remove(&evict_key);
                }
            }
        }
        let bucket = self.idle.entry(key).or_default();
        if bucket.len() >= HTTP1_POOL_MAX_IDLE_PER_HOST {
            bucket.remove(0);
            self.total_idle = self.total_idle.saturating_sub(1);
        }
        bucket.push(conn);
        self.total_idle += 1;
    }
}

fn shared_http1_pool() -> &'static StdMutex<Http1ConnPool> {
    static POOL: OnceLock<StdMutex<Http1ConnPool>> = OnceLock::new();
    POOL.get_or_init(|| StdMutex::new(Http1ConnPool::default()))
}

async fn connect_fresh_http1_conn(
    target: &ParsedHttpTarget,
    url: &str,
    deadline: tokio::time::Instant,
    connect_timeout: Duration,
) -> Result<PooledHttp1Conn> {
    let remaining = deadline
        .checked_duration_since(tokio::time::Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| OrchError::timeout(format!("worker RPC timed out before connect to {url}")))?;
    let tcp = tokio::time::timeout(
        connect_timeout.min(remaining),
        tokio::net::TcpStream::connect((target.connect_host.as_str(), target.port)),
    )
    .await
    .map_err(|_| OrchError::timeout(format!("worker RPC connect timed out calling {url}")))?
    .map_err(|e| {
        OrchError::worker_unavailable(format!("worker RPC connect failed for {url}: {e}"))
    })?;
    let _ = tcp.set_nodelay(true);

    let (sender, conn) = tokio::time::timeout_at(
        deadline,
        hyper::client::conn::http1::handshake(TokioIo::new(tcp)),
    )
    .await
    .map_err(|_| OrchError::timeout(format!("worker RPC HTTP handshake timed out calling {url}")))?
    .map_err(|e| {
        OrchError::worker_unavailable(format!("worker RPC HTTP handshake failed for {url}: {e}"))
    })?;
    let conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move {
        let _ = conn.await;
    })));
    Ok(PooledHttp1Conn {
        sender,
        conn_guard,
        returned_at: Instant::now(),
    })
}

async fn acquire_http1_conn(
    pool_key: &Http1PoolKey,
    target: &ParsedHttpTarget,
    url: &str,
    deadline: tokio::time::Instant,
    connect_timeout: Duration,
) -> Result<(PooledHttp1Conn, bool)> {
    loop {
        let cached = shared_http1_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop(pool_key);
        let Some(mut conn) = cached else {
            break;
        };
        if tokio::time::timeout_at(deadline, conn.sender.ready())
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return Ok((conn, true));
        }
    }

    let fresh = connect_fresh_http1_conn(target, url, deadline, connect_timeout).await?;
    Ok((fresh, false))
}

fn response_requests_close(resp: &axum::http::Response<hyper::body::Incoming>) -> bool {
    if resp.version() == axum::http::Version::HTTP_10 {
        return true;
    }
    resp.headers()
        .get_all(axum::http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
}

/// Shared pooled HTTP/1.1 Keep-Alive agent reused across all Controller <-> Worker RPCs.
fn shared_rpc_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .max_idle_connections(128)
            .max_idle_connections_per_host(32)
            .build()
    })
}

/// Unified transport to a Worker node: zero-copy in-process in `standalone` mode,
/// authenticated HTTP/JSON RPC in multi-node cluster mode.
#[derive(Clone)]
pub enum WorkerTransport {
    InProcess(Arc<WorkerEngine>),
    Http {
        rpc_url: String,
        cluster_token: String,
    },
}

impl WorkerTransport {
    pub async fn wake(&self, req: WorkerWakeRequest) -> Result<WorkerWakeResponse> {
        match self {
            Self::InProcess(w) => w.wake(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v2/wake", cluster_token, &req, 120).await,
        }
    }

    pub async fn fork(&self, req: WorkerForkRpcRequest) -> Result<WorkerWakeResponse> {
        match self {
            Self::InProcess(w) => w.fork_sandbox(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/fork", cluster_token, &req, 180).await,
        }
    }

    pub async fn exec(&self, req: WorkerExecRpcRequest) -> Result<ExecResponse> {
        match self {
            Self::InProcess(w) => w.exec(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let timeout_s = req
                    .exec
                    .timeout_ms
                    .map(|ms| (ms.min(MAX_EXEC_TIMEOUT_MS) / 1000).saturating_add(30))
                    .unwrap_or(180);
                http_post_json(rpc_url, "/internal/v1/exec", cluster_token, &req, timeout_s).await
            }
        }
    }

    pub async fn exec_stream(
        &self,
        req: WorkerExecRpcRequest,
    ) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        match self {
            Self::InProcess(w) => w.exec_stream(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let stream_timeout_secs = req
                    .exec
                    .timeout_ms
                    .map(|ms| (ms.min(MAX_EXEC_TIMEOUT_MS) / 1000).saturating_add(60))
                    .unwrap_or(3600);
                let body = serde_json::to_string(&req)?;
                let (tx, rx) = mpsc::channel::<ExecStreamEvent>(64);

                if is_plain_http(rpc_url) {
                    // Pure-async Hyper HTTP/1.1 streaming client: zero blocking threads pinned
                    // for long-running streams, bounded 4 MiB per-line framing, and instant
                    // cancellation on client disconnect or deadline expiry.
                    spawn_async_http_exec_stream(
                        rpc_url.clone(),
                        cluster_token.clone(),
                        req.sandbox_id,
                        req.lease_epoch,
                        body,
                        stream_timeout_secs,
                        tx,
                    );
                } else {
                    spawn_tls_ureq_exec_stream(
                        rpc_url.clone(),
                        cluster_token.clone(),
                        req.sandbox_id,
                        req.lease_epoch,
                        body,
                        stream_timeout_secs,
                        tx,
                    );
                }
                Ok(rx)
            }
        }
    }

    pub async fn list_execs(
        &self,
        sandbox_id: &str,
        lease_epoch: Option<u64>,
    ) -> Result<Vec<ActiveExecInfo>> {
        match self {
            Self::InProcess(w) => match lease_epoch {
                Some(ep) => w.list_active_execs_fenced(sandbox_id, ep).await,
                None => w.list_active_execs(sandbox_id).await,
            },
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let enc_id = crate::endpoint_pool::encode_path_segment(sandbox_id);
                let path = match lease_epoch {
                    Some(ep) => format!("/internal/v1/execs/{enc_id}?lease_epoch={ep}"),
                    None => format!("/internal/v1/execs/{enc_id}"),
                };
                http_get_json(rpc_url, &path, cluster_token, 15).await
            }
        }
    }

    pub async fn kill_exec(&self, req: WorkerKillExecRpcRequest) -> Result<bool> {
        match self {
            Self::InProcess(w) => w.kill_exec(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let v: Value =
                    http_post_json(rpc_url, "/internal/v1/exec/kill", cluster_token, &req, 15)
                        .await?;
                Ok(v.get("killed").and_then(|b| b.as_bool()).unwrap_or(false))
            }
        }
    }

    pub async fn fs_op(&self, req: WorkerFsRpcRequest) -> Result<Value> {
        match self {
            Self::InProcess(w) => w.fs_op(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/fs", cluster_token, &req, 60).await,
        }
    }

    pub async fn db_op(&self, req: WorkerDbRpcRequest) -> Result<Value> {
        match self {
            Self::InProcess(w) => w.db_op(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/db", cluster_token, &req, 75).await,
        }
    }

    pub async fn keychain_op(&self, req: WorkerKeychainRpcRequest) -> Result<Value> {
        match self {
            Self::InProcess(w) => w.keychain_op(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/keychain", cluster_token, &req, 30).await,
        }
    }

    pub async fn snapshot_op(&self, req: WorkerSnapshotRpcRequest) -> Result<Value> {
        match self {
            Self::InProcess(w) => w.snapshot_op(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/snapshot", cluster_token, &req, 120).await,
        }
    }

    pub async fn net_events_list(&self, req: WorkerNetEventsRpcRequest) -> Result<Value> {
        match self {
            Self::InProcess(w) => w.net_events_list(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/net-events", cluster_token, &req, 30).await,
        }
    }

    pub async fn session_create(&self, req: WorkerSessionCreateRpcRequest) -> Result<SessionInfo> {
        match self {
            Self::InProcess(w) => w.session_create(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                http_post_json(
                    rpc_url,
                    "/internal/v1/sessions/create",
                    cluster_token,
                    &req,
                    30,
                )
                .await
            }
        }
    }

    pub async fn session_list(
        &self,
        req: WorkerSessionListRpcRequest,
    ) -> Result<Vec<SessionInfo>> {
        match self {
            Self::InProcess(w) => w.session_list(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                http_post_json(
                    rpc_url,
                    "/internal/v1/sessions/list",
                    cluster_token,
                    &req,
                    15,
                )
                .await
            }
        }
    }

    pub async fn session_exec(
        &self,
        req: WorkerSessionExecRpcRequest,
    ) -> Result<SessionExecResponse> {
        match self {
            Self::InProcess(w) => w.session_exec(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let clamped_ms = req
                    .req
                    .timeout_ms
                    .unwrap_or(crate::session_mgr::DEFAULT_SESSION_EVAL_TIMEOUT_MS)
                    .clamp(100, crate::session_mgr::MAX_SESSION_EVAL_TIMEOUT_MS);
                let timeout_s = (clamped_ms / 1000)
                    .saturating_add(30)
                    .clamp(30, MAX_RPC_TIMEOUT_SECS);
                http_post_json(
                    rpc_url,
                    "/internal/v1/sessions/exec",
                    cluster_token,
                    &req,
                    timeout_s,
                )
                .await
            }
        }
    }

    pub async fn session_exec_stream(
        &self,
        req: WorkerSessionExecRpcRequest,
    ) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        match self {
            Self::InProcess(w) => w.session_exec_stream(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let clamped_ms = req
                    .req
                    .timeout_ms
                    .unwrap_or(crate::session_mgr::DEFAULT_SESSION_EVAL_TIMEOUT_MS)
                    .clamp(100, crate::session_mgr::MAX_SESSION_EVAL_TIMEOUT_MS);
                let timeout_s = (clamped_ms / 1000)
                    .saturating_add(60)
                    .clamp(60, MAX_RPC_TIMEOUT_SECS);
                let body = serde_json::to_string(&req)?;
                let (tx, rx) = mpsc::channel::<SessionStreamEvent>(64);
                let rpc_base = rpc_url.clone();
                let token = cluster_token.clone();
                let sbx_id = req.sandbox_id.clone();
                let sess_id = req.session_id.clone();
                let lease_ep = req.lease_epoch;
                if is_plain_http(&rpc_base) {
                    spawn_async_http_session_stream(
                        rpc_base, token, sbx_id, sess_id, lease_ep, body, timeout_s, tx,
                    );
                } else {
                    spawn_tls_ureq_session_stream(
                        rpc_base, token, sbx_id, sess_id, lease_ep, body, timeout_s, tx,
                    );
                }
                Ok(rx)
            }
        }
    }

    pub async fn session_interrupt(&self, req: WorkerSessionControlRpcRequest) -> Result<bool> {
        match self {
            Self::InProcess(w) => w.session_interrupt(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let v: Value = http_post_json(
                    rpc_url,
                    "/internal/v1/sessions/interrupt",
                    cluster_token,
                    &req,
                    15,
                )
                .await?;
                Ok(v.get("interrupted")
                    .and_then(|b| b.as_bool())
                    .unwrap_or(false))
            }
        }
    }

    pub async fn session_close(&self, req: WorkerSessionControlRpcRequest) -> Result<bool> {
        match self {
            Self::InProcess(w) => w.session_close(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let v: Value = http_post_json(
                    rpc_url,
                    "/internal/v1/sessions/close",
                    cluster_token,
                    &req,
                    30,
                )
                .await?;
                Ok(v.get("closed").and_then(|b| b.as_bool()).unwrap_or(false))
            }
        }
    }

    pub async fn service_start(&self, req: WorkerServiceStartRpcRequest) -> Result<ServiceInfo> {
        match self {
            Self::InProcess(w) => w.service_start(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                http_post_json(
                    rpc_url,
                    "/internal/v1/services/start",
                    cluster_token,
                    &req,
                    45,
                )
                .await
            }
        }
    }

    pub async fn service_list(
        &self,
        req: WorkerServiceListRpcRequest,
    ) -> Result<Vec<ServiceInfo>> {
        match self {
            Self::InProcess(w) => w.service_list(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                http_post_json(
                    rpc_url,
                    "/internal/v1/services/list",
                    cluster_token,
                    &req,
                    15,
                )
                .await
            }
        }
    }

    pub async fn service_logs(
        &self,
        req: WorkerServiceLogsRpcRequest,
    ) -> Result<ServiceLogsResponse> {
        match self {
            Self::InProcess(w) => w.service_logs(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                http_post_json(
                    rpc_url,
                    "/internal/v1/services/logs",
                    cluster_token,
                    &req,
                    15,
                )
                .await
            }
        }
    }

    pub async fn service_stop(&self, req: WorkerServiceStopRpcRequest) -> Result<bool> {
        match self {
            Self::InProcess(w) => w.service_stop(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => {
                let v: Value = http_post_json(
                    rpc_url,
                    "/internal/v1/services/stop",
                    cluster_token,
                    &req,
                    30,
                )
                .await?;
                Ok(v.get("stopped").and_then(|b| b.as_bool()).unwrap_or(false))
            }
        }
    }

    pub async fn checkpoint(
        &self,
        req: WorkerCheckpointRpcRequest,
    ) -> Result<WorkerCheckpointRpcResponse> {
        match self {
            Self::InProcess(w) => w.checkpoint(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/checkpoint", cluster_token, &req, 120).await,
        }
    }

    pub async fn shutdown(
        &self,
        req: WorkerShutdownRpcRequest,
    ) -> Result<WorkerShutdownRpcResponse> {
        match self {
            Self::InProcess(w) => w.shutdown(req).await,
            Self::Http {
                rpc_url,
                cluster_token,
            } => http_post_json(rpc_url, "/internal/v1/shutdown", cluster_token, &req, 120).await,
        }
    }
}

fn is_plain_http(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

struct ParsedHttpTarget {
    connect_host: String,
    port: u16,
    authority: String,
    path_and_query: String,
}

fn parse_http_target(url: &str, default_path: &str) -> Result<ParsedHttpTarget> {
    let uri: axum::http::Uri = url
        .parse()
        .map_err(|e| OrchError::bad_request(format!("invalid worker URL {url}: {e}")))?;
    let raw_host = uri
        .host()
        .ok_or_else(|| OrchError::bad_request(format!("worker URL {url} missing host")))?;
    let port = uri.port_u16().unwrap_or(80);
    // `Uri::host()` keeps brackets around IPv6 literals (e.g. `[::1]`), whereas
    // `TcpStream::connect((host, port))` expects an unbracketed IPv6 address.
    let connect_host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    let authority = uri
        .authority()
        .map(|a| a.as_str().to_string())
        .unwrap_or_else(|| format!("{raw_host}:{port}"));
    let path_and_query = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| default_path.to_string());
    Ok(ParsedHttpTarget {
        connect_host,
        port,
        authority,
        path_and_query,
    })
}

async fn http_json_rpc_async<Resp: DeserializeOwned>(
    method: axum::http::Method,
    url: &str,
    default_path: &str,
    cluster_token: &str,
    payload: Option<String>,
    timeout_secs: u64,
) -> Result<Resp> {
    let target = parse_http_target(url, default_path)?;
    let clamped_timeout_secs = timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(clamped_timeout_secs);
    let connect_timeout = Duration::from_secs(clamped_timeout_secs.min(10));
    let pool_key: Http1PoolKey = (
        tokio::runtime::Handle::current().id(),
        target.connect_host.clone(),
        target.port,
    );
    let trace_headers = collect_outbound_trace_headers();

    let payload_bytes = payload.map(bytes::Bytes::from);
    let build_req =
        |body_opt: Option<&bytes::Bytes>| -> Result<axum::http::Request<axum::body::Body>> {
            let mut req_builder = axum::http::Request::builder()
                .method(method.clone())
                .uri(target.path_and_query.as_str())
                .header(axum::http::header::HOST, target.authority.as_str())
                .header("x-cluster-token", cluster_token);
            for (hk, hv) in &trace_headers {
                req_builder = req_builder.header(hk.as_str(), hv.as_str());
            }
            let req_body = match body_opt {
                Some(body) => {
                    req_builder =
                        req_builder.header(axum::http::header::CONTENT_TYPE, "application/json");
                    axum::body::Body::from(body.clone())
                }
                None => axum::body::Body::empty(),
            };
            req_builder.body(req_body).map_err(|e| {
                OrchError::internal(format!("failed to build worker RPC request: {e}"))
            })
        };

    let (mut conn, from_pool) =
        acquire_http1_conn(&pool_key, &target, url, deadline, connect_timeout).await?;

    let req = build_req(payload_bytes.as_ref())?;
    let resp = if from_pool {
        // Use `try_send_request` on pooled connections so if the remote peer closed the idle
        // socket before any bytes were written, `take_message()` recovers the unsent request
        // and retries safely on a fresh TCP connection (even for non-idempotent POST RPCs!).
        match tokio::time::timeout_at(deadline, conn.sender.try_send_request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(mut try_err)) => {
                if let Some(unsent_req) = try_err.take_message() {
                    // Purge any other stale idle sockets to this worker host and dial a GUARANTEED
                    // fresh TCP connection instead of popping another stale pooled socket!
                    shared_http1_pool()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .purge_key(&pool_key);
                    conn = connect_fresh_http1_conn(&target, url, deadline, connect_timeout).await?;
                    tokio::time::timeout_at(deadline, conn.sender.send_request(unsent_req))
                        .await
                        .map_err(|_| {
                            OrchError::timeout(format!("worker RPC timed out calling {url}"))
                        })?
                        .map_err(|e2| {
                            OrchError::worker_unavailable(format!(
                                "worker RPC transport error calling {url}: {e2}"
                            ))
                        })?
                } else if try_err.error().is_closed() && method == axum::http::Method::GET {
                    shared_http1_pool()
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .purge_key(&pool_key);
                    conn = connect_fresh_http1_conn(&target, url, deadline, connect_timeout).await?;
                    let retry_req = build_req(payload_bytes.as_ref())?;
                    tokio::time::timeout_at(deadline, conn.sender.send_request(retry_req))
                        .await
                        .map_err(|_| {
                            OrchError::timeout(format!("worker RPC timed out calling {url}"))
                        })?
                        .map_err(|e2| {
                            OrchError::worker_unavailable(format!(
                                "worker RPC transport error calling {url}: {e2}"
                            ))
                        })?
                } else {
                    return Err(OrchError::worker_unavailable(format!(
                        "worker RPC transport error calling {url}: {}",
                        try_err.into_error()
                    )));
                }
            }
            Err(_) => {
                return Err(OrchError::timeout(format!(
                    "worker RPC timed out calling {url}"
                )));
            }
        }
    } else {
        tokio::time::timeout_at(deadline, conn.sender.send_request(req))
            .await
            .map_err(|_| OrchError::timeout(format!("worker RPC timed out calling {url}")))?
            .map_err(|e| {
                OrchError::worker_unavailable(format!(
                    "worker RPC transport error calling {url}: {e}"
                ))
            })?
    };

    let should_close = response_requests_close(&resp);
    let status = resp.status();
    let mut resp_body = resp.into_body();
    if !status.is_success() {
        let mut raw = Vec::new();
        let _ = tokio::time::timeout_at(deadline, async {
            while let Some(Ok(frame)) = poll_next_frame(&mut resp_body).await {
                if let Some(chunk) = frame.data_ref() {
                    let remain = (MAX_WORKER_ERR_BODY_BYTES as usize).saturating_sub(raw.len());
                    if remain > 0 {
                        raw.extend_from_slice(&chunk[..chunk.len().min(remain)]);
                    } else {
                        break;
                    }
                }
            }
        })
        .await;
        // Never recycle connections after non-2xx responses: drop `resp_body` and `conn` cleanly.
        drop(resp_body);
        drop(conn);
        return Err(decode_http_status_err(status.as_u16(), &raw, url));
    }

    let mut raw = Vec::new();
    let max_bytes = MAX_WORKER_RPC_RESPONSE_BYTES as usize;
    let sleep_deadline = tokio::time::sleep_until(deadline);
    tokio::pin!(sleep_deadline);
    loop {
        let frame_opt = tokio::select! {
            biased;
            _ = &mut sleep_deadline => {
                return Err(OrchError::timeout(format!(
                    "timed out reading response body from {url}"
                )));
            }
            frame = poll_next_frame(&mut resp_body) => frame,
        };
        match frame_opt {
            Some(Ok(frame)) => {
                if let Some(chunk) = frame.data_ref() {
                    if raw.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(OrchError::internal(format!(
                            "HTTP response from {url} exceeded {MAX_WORKER_RPC_RESPONSE_BYTES}-byte limit"
                        )));
                    }
                    raw.extend_from_slice(chunk);
                }
            }
            Some(Err(e)) => {
                return Err(OrchError::outcome_unknown(format!(
                    "failed reading response body from {url}: {e}"
                )));
            }
            None => break,
        }
    }

    // Drop `resp_body` BEFORE returning `conn` to the pool so Hyper marks the response body
    // completely consumed before any subsequent caller checks `sender.ready()`.
    drop(resp_body);
    if !should_close {
        conn.returned_at = Instant::now();
        shared_http1_pool()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put(pool_key, conn);
    }

    serde_json::from_slice(&raw).map_err(|e| {
        // Worker already returned HTTP 200; treat corrupt JSON as OutcomeUnknown
        // rather than WorkerUnavailable so Write-Back slots are never falsely evicted.
        OrchError::outcome_unknown(format!("invalid worker response JSON from {url}: {e}"))
    })
}

async fn http_json_rpc<Resp: DeserializeOwned + Send + 'static>(
    method: &'static str,
    base_url: &str,
    path: &str,
    cluster_token: &str,
    payload: Option<String>,
    timeout_secs: u64,
) -> Result<Resp> {
    let clamped_timeout_secs = timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    if is_plain_http(base_url) {
        let hyper_method = axum::http::Method::from_bytes(method.as_bytes())
            .map_err(|e| OrchError::internal(format!("invalid HTTP method '{method}': {e}")))?;
        return http_json_rpc_async(
            hyper_method,
            &url,
            path,
            cluster_token,
            payload,
            clamped_timeout_secs,
        )
        .await;
    }

    let token = cluster_token.to_string();
    let trace_headers = collect_outbound_trace_headers();
    tokio::task::spawn_blocking(move || {
        let mut req = shared_rpc_agent()
            .request(method, &url)
            .timeout(Duration::from_secs(clamped_timeout_secs))
            .set("X-Cluster-Token", &token);
        for (hk, hv) in &trace_headers {
            req = req.set(hk, hv);
        }
        let res = match payload {
            Some(body) => req.set("Content-Type", "application/json").send_string(&body),
            None => req.call(),
        };
        decode_ureq_response(res, &url)
    })
    .await
    .map_err(|e| OrchError::internal(format!("worker RPC join error: {e}")))?
}

async fn http_post_json<Req: Serialize, Resp: DeserializeOwned + Send + 'static>(
    base_url: &str,
    path: &str,
    cluster_token: &str,
    body: &Req,
    timeout_secs: u64,
) -> Result<Resp> {
    let payload = serde_json::to_string(body)?;
    http_json_rpc("POST", base_url, path, cluster_token, Some(payload), timeout_secs).await
}

async fn http_get_json<Resp: DeserializeOwned + Send + 'static>(
    base_url: &str,
    path: &str,
    cluster_token: &str,
    timeout_secs: u64,
) -> Result<Resp> {
    http_json_rpc("GET", base_url, path, cluster_token, None, timeout_secs).await
}

struct AbortHandleOnDrop(Option<tokio::task::JoinHandle<()>>);

impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

fn spawn_async_kill(
    rpc_base: String,
    token: String,
    sandbox_id: String,
    exec_id: String,
    lease_epoch: u64,
    trace_headers: Vec<(String, String)>,
) {
    if is_plain_http(&rpc_base) {
        let req = WorkerKillExecRpcRequest {
            sandbox_id,
            exec_id,
            lease_epoch,
        };
        tokio::spawn(async move {
            let _: Result<Value> = http_post_json(
                &rpc_base,
                "/internal/v1/exec/kill",
                &token,
                &req,
                5,
            )
            .await;
        });
        return;
    }
    tokio::task::spawn_blocking(move || {
        dispatch_kill_sync(
            &rpc_base,
            &token,
            &sandbox_id,
            exec_id,
            lease_epoch,
            &trace_headers,
        );
    });
}

fn spawn_async_session_interrupt(
    rpc_base: String,
    token: String,
    sandbox_id: String,
    session_id: String,
    lease_epoch: u64,
) {
    let req = WorkerSessionControlRpcRequest {
        sandbox_id,
        session_id,
        lease_epoch,
    };
    tokio::spawn(async move {
        let _: Result<Value> = http_post_json(
            &rpc_base,
            "/internal/v1/sessions/interrupt",
            &token,
            &req,
            5,
        )
        .await;
    });
}

async fn poll_next_frame(
    body: &mut hyper::body::Incoming,
) -> Option<std::result::Result<hyper::body::Frame<bytes::Bytes>, hyper::Error>> {
    std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
}

/// Shared bounded generic NDJSON framer for both pure-async Hyper and TLS `ureq` streaming clients
/// (reused by both `exec_stream` and `session_exec_stream`).
struct NdjsonStreamFramer<T = ExecStreamEvent> {
    line_buf: Vec<u8>,
    _marker: std::marker::PhantomData<T>,
}

impl<T: DeserializeOwned> NdjsonStreamFramer<T> {
    fn new() -> Self {
        Self {
            line_buf: Vec::with_capacity(4096),
            _marker: std::marker::PhantomData,
        }
    }

    fn parse_line_buf(&mut self) -> Option<T> {
        let parsed = match std::str::from_utf8(&self.line_buf) {
            Ok(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    match serde_json::from_str::<T>(trimmed) {
                        Ok(ev) => Some(ev),
                        Err(e) => {
                            tracing::warn!(error = %e, "dropping malformed NDJSON worker stream frame");
                            None
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "dropping non-UTF-8 NDJSON worker stream frame");
                None
            }
        };
        self.line_buf.clear();
        parsed
    }

    fn push_chunk(&mut self, mut slice: &[u8]) -> std::result::Result<Vec<T>, ()> {
        let mut out = Vec::new();
        while let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            let part = &slice[..nl];
            if self.line_buf.len().saturating_add(part.len()) > MAX_STREAM_LINE_BYTES {
                return Err(());
            }
            self.line_buf.extend_from_slice(part);
            slice = &slice[nl + 1..];
            if let Some(ev) = self.parse_line_buf() {
                out.push(ev);
            }
        }
        if !slice.is_empty() {
            if self.line_buf.len().saturating_add(slice.len()) > MAX_STREAM_LINE_BYTES {
                return Err(());
            }
            self.line_buf.extend_from_slice(slice);
        }
        Ok(out)
    }

    fn finish(&mut self) -> Option<T> {
        if self.line_buf.is_empty() {
            return None;
        }
        self.parse_line_buf()
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_async_http_session_stream(
    rpc_base: String,
    token: String,
    sandbox_id: String,
    session_id: String,
    lease_epoch: u64,
    body: String,
    stream_timeout_secs: u64,
    tx: mpsc::Sender<SessionStreamEvent>,
) {
    let trace_headers = collect_outbound_trace_headers();
    crate::telemetry::spawn_traced(async move {
        let url = format!(
            "{}/internal/v1/sessions/exec/stream",
            rpc_base.trim_end_matches('/')
        );
        let target = match parse_http_target(&url, "/internal/v1/sessions/exec/stream") {
            Ok(t) => t,
            Err(e) => {
                let _ = tx
                    .send(SessionStreamEvent::Error {
                        code: e.code.as_str().to_string(),
                        message: e.message,
                    })
                    .await;
                return;
            }
        };
        let deadline = tokio::time::Instant::now()
            + Duration::from_secs(stream_timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS));
        let sleep_deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep_deadline);

        let tcp = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect((target.connect_host.as_str(), target.port)),
            ) => match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let _ = tx.send(SessionStreamEvent::Error {
                        code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                        message: format!("session stream connect failed for {url}: {e}"),
                    }).await;
                    return;
                }
                Err(_) => {
                    let _ = tx.send(SessionStreamEvent::Error {
                        code: OrchErrorCode::Timeout.as_str().to_string(),
                        message: format!("session stream connect timed out for {url}"),
                    }).await;
                    return;
                }
            }
        };
        let _ = tcp.set_nodelay(true);

        let (mut sender, conn) = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = &mut sleep_deadline => {
                let _ = tx.send(SessionStreamEvent::Error {
                    code: OrchErrorCode::Timeout.as_str().to_string(),
                    message: format!("session stream handshake timed out for {url}"),
                }).await;
                return;
            }
            res = hyper::client::conn::http1::handshake(TokioIo::new(tcp)) => match res {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = tx.send(SessionStreamEvent::Error {
                        code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                        message: format!("session stream handshake failed for {url}: {e}"),
                    }).await;
                    return;
                }
            }
        };
        let _conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move {
            let _ = conn.await;
        })));

        let mut req_builder = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(target.path_and_query)
            .header(axum::http::header::HOST, target.authority)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header("x-cluster-token", token.as_str())
            .header(axum::http::header::CONNECTION, "close");
        for (hk, hv) in &trace_headers {
            req_builder = req_builder.header(hk.as_str(), hv.as_str());
        }
        let req = match req_builder.body(axum::body::Body::from(body)) {
            Ok(r) => r,
            Err(e) => {
                let _ = tx
                    .send(SessionStreamEvent::Error {
                        code: OrchErrorCode::Internal.as_str().to_string(),
                        message: format!("failed to build session stream request: {e}"),
                    })
                    .await;
                return;
            }
        };

        let resp = tokio::select! {
            biased;
            _ = tx.closed() => {
                spawn_async_session_interrupt(rpc_base, token, sandbox_id, session_id, lease_epoch);
                return;
            }
            _ = &mut sleep_deadline => {
                spawn_async_session_interrupt(rpc_base, token, sandbox_id, session_id, lease_epoch);
                let _ = tx.send(SessionStreamEvent::Error {
                    code: OrchErrorCode::Timeout.as_str().to_string(),
                    message: format!("session stream response headers timed out for {url}"),
                }).await;
                return;
            }
            res = sender.send_request(req) => match res {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(SessionStreamEvent::Error {
                        code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                        message: format!("session stream RPC failed for {url}: {e}"),
                    }).await;
                    return;
                }
            }
        };

        let status = resp.status();
        let mut resp_body = resp.into_body();
        if !status.is_success() {
            let mut raw = Vec::new();
            while let Some(Ok(frame)) = poll_next_frame(&mut resp_body).await {
                if let Some(d) = frame.data_ref() {
                    let room = (64 * 1024usize).saturating_sub(raw.len());
                    raw.extend_from_slice(&d[..d.len().min(room)]);
                    if raw.len() >= 64 * 1024 {
                        break;
                    }
                }
            }
            let err = decode_http_status_err(status.as_u16(), &raw, &url);
            let _ = tx
                .send(SessionStreamEvent::Error {
                    code: err.code.as_str().to_string(),
                    message: err.message,
                })
                .await;
            return;
        }

        let mut framer = NdjsonStreamFramer::<SessionStreamEvent>::new();
        let mut saw_terminal = false;
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = tx.closed() => {
                    if !saw_terminal {
                        spawn_async_session_interrupt(rpc_base, token, sandbox_id, session_id, lease_epoch);
                    }
                    return;
                }
                _ = &mut sleep_deadline => {
                    if !saw_terminal {
                        spawn_async_session_interrupt(rpc_base, token, sandbox_id, session_id, lease_epoch);
                        let _ = tx.send(SessionStreamEvent::Error {
                            code: OrchErrorCode::Timeout.as_str().to_string(),
                            message: "session stream exceeded timeout".to_string(),
                        }).await;
                    }
                    return;
                }
                f = poll_next_frame(&mut resp_body) => f,
            };
            match next_frame {
                Some(Ok(frame)) => {
                    let Some(data) = frame.data_ref() else { continue };
                    let events = match framer.push_chunk(data) {
                        Ok(evs) => evs,
                        Err(()) => {
                            let _ = tx
                                .send(SessionStreamEvent::Error {
                                    code: OrchErrorCode::UpstreamError.as_str().to_string(),
                                    message: format!(
                                        "session stream line exceeded {MAX_STREAM_LINE_BYTES} byte limit"
                                    ),
                                })
                                .await;
                            return;
                        }
                    };
                    for ev in events {
                        if matches!(ev, SessionStreamEvent::Exit { .. } | SessionStreamEvent::Error { .. }) {
                            saw_terminal = true;
                        }
                        if tx.send(ev).await.is_err() {
                            if !saw_terminal {
                                spawn_async_session_interrupt(rpc_base, token, sandbox_id, session_id, lease_epoch);
                            }
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    if !saw_terminal {
                        spawn_async_session_interrupt(rpc_base, token, sandbox_id, session_id, lease_epoch);
                        let _ = tx
                            .send(SessionStreamEvent::Error {
                                code: OrchErrorCode::OutcomeUnknown.as_str().to_string(),
                                message: format!("session stream read error: {e}"),
                            })
                            .await;
                    }
                    return;
                }
                None => break,
            }
        }
        if let Some(ev) = framer.finish() {
            if matches!(ev, SessionStreamEvent::Exit { .. } | SessionStreamEvent::Error { .. }) {
                saw_terminal = true;
            }
            let _ = tx.send(ev).await;
        }
        if !saw_terminal {
            let _ = tx
                .send(SessionStreamEvent::Error {
                    code: OrchErrorCode::OutcomeUnknown.as_str().to_string(),
                    message: "session stream ended without terminal exit event".to_string(),
                })
                .await;
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_tls_ureq_session_stream(
    rpc_base: String,
    token: String,
    sandbox_id: String,
    session_id: String,
    lease_epoch: u64,
    body: String,
    stream_timeout_secs: u64,
    tx: mpsc::Sender<SessionStreamEvent>,
) {
    let headers = collect_outbound_trace_headers();
    let url = format!(
        "{}/internal/v1/sessions/exec/stream",
        rpc_base.trim_end_matches('/')
    );
    tokio::task::spawn_blocking(move || {
        let mut req_builder = shared_rpc_agent()
            .post(&url)
            .timeout(Duration::from_secs(stream_timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS)))
            .set("Content-Type", "application/json")
            .set("X-Cluster-Token", &token);
        for (k, v) in headers {
            req_builder = req_builder.set(&k, &v);
        }
        match req_builder.send_string(&body) {
            Ok(resp) => {
                let mut reader = std::io::BufReader::new(resp.into_reader());
                let mut buf = Vec::with_capacity(4096);
                let mut saw_terminal = false;
                loop {
                    match crate::endpoint_pool::read_bounded_line(
                        &mut reader,
                        &mut buf,
                        MAX_STREAM_LINE_BYTES,
                    ) {
                        Ok(None) => break,
                        Ok(Some(true)) => {
                            let _ = tx.blocking_send(SessionStreamEvent::Error {
                                code: OrchErrorCode::UpstreamError.as_str().to_string(),
                                message: format!(
                                    "session stream line exceeded {MAX_STREAM_LINE_BYTES} byte limit"
                                ),
                            });
                            saw_terminal = true;
                            break;
                        }
                        Ok(Some(false)) => {
                            let Ok(s) = std::str::from_utf8(&buf) else { continue };
                            let trimmed = s.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if let Ok(ev) = serde_json::from_str::<SessionStreamEvent>(trimmed) {
                                if matches!(
                                    ev,
                                    SessionStreamEvent::Exit { .. }
                                        | SessionStreamEvent::Error { .. }
                                ) {
                                    saw_terminal = true;
                                }
                                if tx.blocking_send(ev).is_err() {
                                    if !saw_terminal {
                                        let _ = (rpc_base, token, sandbox_id, session_id, lease_epoch);
                                    }
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            let _ = tx.blocking_send(SessionStreamEvent::Error {
                                code: OrchErrorCode::OutcomeUnknown.as_str().to_string(),
                                message: format!("session stream read failed: {e}"),
                            });
                            saw_terminal = true;
                            break;
                        }
                    }
                }
                if !saw_terminal {
                    let _ = tx.blocking_send(SessionStreamEvent::Error {
                        code: OrchErrorCode::OutcomeUnknown.as_str().to_string(),
                        message: "session stream ended without terminal exit event".to_string(),
                    });
                }
            }
            Err(e) => {
                let err = decode_ureq_err(e, &url);
                let _ = tx.blocking_send(SessionStreamEvent::Error {
                    code: err.code.as_str().to_string(),
                    message: err.message,
                });
            }
        }
    });
}

fn spawn_async_http_exec_stream(
    rpc_base: String,
    token: String,
    sandbox_id: String,
    lease_epoch: u64,
    body: String,
    stream_timeout_secs: u64,
    tx: mpsc::Sender<ExecStreamEvent>,
) {
    let trace_headers = collect_outbound_trace_headers();
    crate::telemetry::spawn_traced(async move {
        let url = format!("{}/internal/v1/exec/stream", rpc_base.trim_end_matches('/'));
        let target = match parse_http_target(&url, "/internal/v1/exec/stream") {
            Ok(t) => t,
            Err(e) => {
                let _ = tx
                    .send(ExecStreamEvent::Error {
                        code: e.code.as_str().to_string(),
                        message: e.message,
                    })
                    .await;
                return;
            }
        };

        let clamped_stream_secs = stream_timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(clamped_stream_secs);
        let sleep_deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep_deadline);

        let tcp = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect((target.connect_host.as_str(), target.port)),
            ) => match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let _ = tx.send(ExecStreamEvent::Error {
                        code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                        message: format!("worker stream connect failed for {url}: {e}"),
                    }).await;
                    return;
                }
                Err(_) => {
                    let _ = tx.send(ExecStreamEvent::Error {
                        code: OrchErrorCode::Timeout.as_str().to_string(),
                        message: format!("worker stream connect timed out for {url}"),
                    }).await;
                    return;
                }
            }
        };
        let _ = tcp.set_nodelay(true);

        let (mut sender, conn) = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = &mut sleep_deadline => {
                let _ = tx.send(ExecStreamEvent::Error {
                    code: OrchErrorCode::Timeout.as_str().to_string(),
                    message: format!("worker stream HTTP handshake timed out for {url}"),
                }).await;
                return;
            }
            res = hyper::client::conn::http1::handshake(TokioIo::new(tcp)) => match res {
                Ok(pair) => pair,
                Err(e) => {
                    let _ = tx
                        .send(ExecStreamEvent::Error {
                            code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                            message: format!("worker stream HTTP handshake failed for {url}: {e}"),
                        })
                        .await;
                    return;
                }
            }
        };
        let _conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move {
            let _ = conn.await;
        })));

        let mut stream_req_builder = axum::http::Request::builder()
            .method(axum::http::Method::POST)
            .uri(target.path_and_query)
            .header(axum::http::header::HOST, target.authority)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header("x-cluster-token", token.as_str())
            .header(axum::http::header::CONNECTION, "close");
        for (hk, hv) in &trace_headers {
            stream_req_builder = stream_req_builder.header(hk.as_str(), hv.as_str());
        }
        let req = match stream_req_builder.body(axum::body::Body::from(body))
        {
            Ok(r) => r,
            Err(e) => {
                let _ = tx
                    .send(ExecStreamEvent::Error {
                        code: OrchErrorCode::Internal.as_str().to_string(),
                        message: format!("failed to build worker stream request: {e}"),
                    })
                    .await;
                return;
            }
        };

        let resp = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = &mut sleep_deadline => {
                let _ = tx.send(ExecStreamEvent::Error {
                    code: OrchErrorCode::Timeout.as_str().to_string(),
                    message: format!("worker stream timed out waiting for headers from {url}"),
                }).await;
                return;
            }
            res = sender.send_request(req) => match res {
                Ok(r) => r,
                Err(e) => {
                    let _ = tx.send(ExecStreamEvent::Error {
                        code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                        message: format!("worker stream request error calling {url}: {e}"),
                    }).await;
                    return;
                }
            }
        };

        let status = resp.status();
        let mut resp_body = resp.into_body();
        if !status.is_success() {
            let mut raw = Vec::new();
            loop {
                let next = tokio::select! {
                    biased;
                    _ = tx.closed() => return,
                    _ = &mut sleep_deadline => break,
                    f = poll_next_frame(&mut resp_body) => f,
                };
                match next {
                    Some(Ok(frame)) => {
                        if let Some(chunk) = frame.data_ref() {
                            let remain =
                                (MAX_WORKER_ERR_BODY_BYTES as usize).saturating_sub(raw.len());
                            if remain == 0 {
                                break;
                            }
                            raw.extend_from_slice(&chunk[..chunk.len().min(remain)]);
                        }
                    }
                    _ => break,
                }
            }
            let err = decode_http_status_err(status.as_u16(), &raw, &url);
            let _ = tx
                .send(ExecStreamEvent::Error {
                    code: err.code.as_str().to_string(),
                    message: err.message,
                })
                .await;
            return;
        }

        let mut framer = NdjsonStreamFramer::new();
        let mut saw_terminal = false;
        let mut local_exec_id: Option<String> = None;

        loop {
            let next_frame = tokio::select! {
                biased;
                _ = tx.closed() => {
                    if let Some(eid) = local_exec_id.take() {
                        spawn_async_kill(
                            rpc_base,
                            token,
                            sandbox_id,
                            eid,
                            lease_epoch,
                            trace_headers,
                        );
                    }
                    return;
                }
                _ = &mut sleep_deadline => {
                    if let Some(eid) = local_exec_id.take() {
                        spawn_async_kill(
                            rpc_base,
                            token,
                            sandbox_id,
                            eid,
                            lease_epoch,
                            trace_headers,
                        );
                    }
                    let _ = tx.send(ExecStreamEvent::Error {
                        code: OrchErrorCode::Timeout.as_str().to_string(),
                        message: format!(
                            "worker stream timed out after {stream_timeout_secs}s calling {url}"
                        ),
                    }).await;
                    return;
                }
                frame = poll_next_frame(&mut resp_body) => frame,
            };

            match next_frame {
                Some(Ok(frame)) => {
                    let Some(chunk) = frame.data_ref() else {
                        continue;
                    };
                    let events = match framer.push_chunk(chunk) {
                        Ok(evs) => evs,
                        Err(()) => {
                            if let Some(eid) = local_exec_id.take() {
                                spawn_async_kill(
                                    rpc_base,
                                    token,
                                    sandbox_id,
                                    eid,
                                    lease_epoch,
                                    trace_headers,
                                );
                            }
                            let _ = tx
                                .send(ExecStreamEvent::Error {
                                    code: OrchErrorCode::Internal.as_str().to_string(),
                                    message: format!(
                                        "worker stream line from {url} exceeded {MAX_STREAM_LINE_BYTES}-byte limit"
                                    ),
                                })
                                .await;
                            return;
                        }
                    };
                    for ev in events {
                        if let ExecStreamEvent::Started { ref exec_id, .. } = ev {
                            local_exec_id = Some(exec_id.clone());
                        }
                        if matches!(
                            ev,
                            ExecStreamEvent::Exit { .. } | ExecStreamEvent::Error { .. }
                        ) {
                            saw_terminal = true;
                            // Clear exec_id immediately on terminal event so a client dropping `rx`
                            // right after Exit never dispatches a spurious `/internal/v1/exec/kill`.
                            local_exec_id = None;
                        }
                        let send_res = tokio::select! {
                            biased;
                            _ = &mut sleep_deadline => {
                                if let Some(eid) = local_exec_id.take() {
                                    spawn_async_kill(
                                        rpc_base,
                                        token,
                                        sandbox_id,
                                        eid,
                                        lease_epoch,
                                        trace_headers,
                                    );
                                }
                                return;
                            }
                            r = tx.send(ev) => r,
                        };
                        if send_res.is_err() {
                            if let Some(eid) = local_exec_id.take() {
                                spawn_async_kill(
                                    rpc_base,
                                    token,
                                    sandbox_id,
                                    eid,
                                    lease_epoch,
                                    trace_headers,
                                );
                            }
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    let _ = tx
                        .send(ExecStreamEvent::Error {
                            code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                            message: format!("worker stream read error from {url}: {e}"),
                        })
                        .await;
                    return;
                }
                None => break,
            }
        }

        if let Some(ev) = framer.finish() {
            if matches!(
                ev,
                ExecStreamEvent::Exit { .. } | ExecStreamEvent::Error { .. }
            ) {
                saw_terminal = true;
            }
            let _ = tx.send(ev).await;
        }

        if !saw_terminal {
            let _ = tx
                .send(ExecStreamEvent::Error {
                    code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                    message: format!(
                        "worker stream from {url} ended unexpectedly before Exit event"
                    ),
                })
                .await;
        }
    });
}

fn spawn_tls_ureq_exec_stream(
    rpc_base: String,
    token: String,
    sandbox_id: String,
    lease_epoch: u64,
    body: String,
    stream_timeout_secs: u64,
    tx: mpsc::Sender<ExecStreamEvent>,
) {
    let url = format!("{}/internal/v1/exec/stream", rpc_base.trim_end_matches('/'));
    let (exec_id_tx, mut exec_id_rx) = watch::channel::<Option<String>>(None);
    let (reader_done_tx, mut reader_done_rx) = oneshot::channel::<()>();
    let kill_dispatched = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));

    let trace_headers = collect_outbound_trace_headers();

    {
        let tx_watch = tx.clone();
        let kill_sent_watch = Arc::clone(&kill_dispatched);
        let disc_watch = Arc::clone(&disconnected);
        let tok_watch = token.clone();
        let rpc_watch = rpc_base.clone();
        let sbx_watch = sandbox_id.clone();
        let trace_watch = trace_headers.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = &mut reader_done_rx => return,
                _ = tx_watch.closed() => {}
            }
            disc_watch.store(true, Ordering::Release);
            let mut target_exec_id = exec_id_rx.borrow().clone();
            if target_exec_id.is_none() {
                let _ = tokio::time::timeout(Duration::from_millis(500), async {
                    loop {
                        tokio::select! {
                            _ = &mut reader_done_rx => break,
                            changed = exec_id_rx.changed() => {
                                if changed.is_err() {
                                    break;
                                }
                                if let Some(eid) = exec_id_rx.borrow().clone() {
                                    target_exec_id = Some(eid);
                                    break;
                                }
                            }
                        }
                    }
                })
                .await;
            }
            if let Some(exec_id) = target_exec_id
                && !kill_sent_watch.swap(true, Ordering::AcqRel)
            {
                let _ = tokio::task::spawn_blocking(move || {
                    dispatch_kill_sync(
                        &rpc_watch,
                        &tok_watch,
                        &sbx_watch,
                        exec_id,
                        lease_epoch,
                        &trace_watch,
                    );
                })
                .await;
            }
        });
    }

    let kill_sent_reader = Arc::clone(&kill_dispatched);
    let disc_reader = Arc::clone(&disconnected);
    tokio::task::spawn_blocking(move || {
        let _reader_done_guard = reader_done_tx;
        let mut req = shared_rpc_agent()
            .post(&url)
            .timeout(Duration::from_secs(stream_timeout_secs))
            .set("Content-Type", "application/json")
            .set("X-Cluster-Token", &token);
        for (hk, hv) in &trace_headers {
            req = req.set(hk, hv);
        }
        let resp = req.send_string(&body);

        let maybe_kill_sync = |exec_id: String| {
            if !kill_sent_reader.swap(true, Ordering::AcqRel) {
                dispatch_kill_sync(
                    &rpc_base,
                    &token,
                    &sandbox_id,
                    exec_id,
                    lease_epoch,
                    &trace_headers,
                );
            }
        };

        match resp {
            Ok(r) => {
                let mut reader = r.into_reader();
                let mut buf = [0u8; 8192];
                let mut framer = NdjsonStreamFramer::new();
                let mut saw_terminal = false;
                let mut local_exec_id: Option<String> = None;
                'read_loop: loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let events = match framer.push_chunk(&buf[..n]) {
                                Ok(evs) => evs,
                                Err(()) => {
                                    if let Some(eid) = local_exec_id.take() {
                                        maybe_kill_sync(eid);
                                    }
                                    if !disc_reader.load(Ordering::Acquire) {
                                        let _ = tx.blocking_send(ExecStreamEvent::Error {
                                            code: OrchErrorCode::Internal.as_str().to_string(),
                                            message: format!(
                                                "worker stream line from {url} exceeded {MAX_STREAM_LINE_BYTES}-byte limit"
                                            ),
                                        });
                                    }
                                    saw_terminal = true;
                                    break 'read_loop;
                                }
                            };
                            for ev in events {
                                if let ExecStreamEvent::Started { ref exec_id, .. } = ev {
                                    local_exec_id = Some(exec_id.clone());
                                    let _ = exec_id_tx.send(Some(exec_id.clone()));
                                    if disc_reader.load(Ordering::Acquire) {
                                        maybe_kill_sync(exec_id.clone());
                                        break 'read_loop;
                                    }
                                }
                                if matches!(
                                    ev,
                                    ExecStreamEvent::Exit { .. } | ExecStreamEvent::Error { .. }
                                ) {
                                    saw_terminal = true;
                                    local_exec_id = None;
                                    kill_sent_reader.store(true, Ordering::Release);
                                    let _ = exec_id_tx.send(None);
                                }
                                if tx.blocking_send(ev).is_err() {
                                    if let Some(eid) = local_exec_id.take() {
                                        maybe_kill_sync(eid);
                                    }
                                    break 'read_loop;
                                }
                            }
                        }
                        Err(io_err) => {
                            let timed_out = is_io_timeout(&io_err);
                            if timed_out && let Some(eid) = local_exec_id.take() {
                                maybe_kill_sync(eid);
                            }
                            if !disc_reader.load(Ordering::Acquire) {
                                let code = if timed_out {
                                    OrchErrorCode::Timeout
                                } else {
                                    OrchErrorCode::WorkerUnavailable
                                };
                                let _ = tx.blocking_send(ExecStreamEvent::Error {
                                    code: code.as_str().to_string(),
                                    message: format!(
                                        "worker stream read error from {url}: {io_err}"
                                    ),
                                });
                            }
                            saw_terminal = true;
                            break;
                        }
                    }
                }
                if !disc_reader.load(Ordering::Acquire)
                    && let Some(ev) = framer.finish()
                {
                    if matches!(
                        ev,
                        ExecStreamEvent::Exit { .. } | ExecStreamEvent::Error { .. }
                    ) {
                        saw_terminal = true;
                    }
                    let _ = tx.blocking_send(ev);
                }
                if !saw_terminal && !disc_reader.load(Ordering::Acquire) {
                    let _ = tx.blocking_send(ExecStreamEvent::Error {
                        code: OrchErrorCode::WorkerUnavailable.as_str().to_string(),
                        message: format!(
                            "worker stream from {url} ended unexpectedly before Exit event"
                        ),
                    });
                }
            }
            Err(e) => {
                let decoded = decode_ureq_err(e, &url);
                let _ = tx.blocking_send(ExecStreamEvent::Error {
                    code: decoded.code.as_str().to_string(),
                    message: decoded.message,
                });
            }
        }
    });
}

fn dispatch_kill_sync(
    rpc_base: &str,
    token: &str,
    sandbox_id: &str,
    exec_id: String,
    lease_epoch: u64,
    trace_headers: &[(String, String)],
) {
    let kill_url = format!("{}/internal/v1/exec/kill", rpc_base.trim_end_matches('/'));
    let kill_req = WorkerKillExecRpcRequest {
        sandbox_id: sandbox_id.to_string(),
        exec_id,
        lease_epoch,
    };
    if let Ok(payload) = serde_json::to_string(&kill_req) {
        let mut req = shared_rpc_agent()
            .post(&kill_url)
            .timeout(Duration::from_secs(10))
            .set("Content-Type", "application/json")
            .set("X-Cluster-Token", token);
        for (hk, hv) in trace_headers {
            req = req.set(hk, hv);
        }
        let _ = req.send_string(&payload);
    }
}

fn decode_ureq_response<Resp: DeserializeOwned>(
    res: std::result::Result<ureq::Response, ureq::Error>,
    url: &str,
) -> Result<Resp> {
    match res {
        Ok(resp) => {
            let bytes = read_ureq_body_bounded(resp, MAX_WORKER_RPC_RESPONSE_BYTES, url)?;
            let parsed: Resp = serde_json::from_slice(&bytes).map_err(|e| {
                // Worker already returned HTTP 200; treat corrupt JSON as OutcomeUnknown
                // rather than WorkerUnavailable so Write-Back slots are never falsely evicted.
                OrchError::outcome_unknown(format!("invalid worker response JSON from {url}: {e}"))
            })?;
            Ok(parsed)
        }
        Err(e) => Err(decode_ureq_err(e, url)),
    }
}

fn decode_http_status_err(status: u16, raw_body: &[u8], url: &str) -> OrchError {
    let text = String::from_utf8_lossy(raw_body);
    if let Ok(env) = serde_json::from_str::<ApiErrorEnvelope>(&text) {
        return OrchError::new(env.error.code, env.error.message);
    }
    let code = match status {
        400 => OrchErrorCode::BadRequest,
        401 => OrchErrorCode::Unauthorized,
        403 => OrchErrorCode::Forbidden,
        404 => OrchErrorCode::NotFound,
        409 => OrchErrorCode::Conflict,
        429 => OrchErrorCode::TooManyRequests,
        500 => OrchErrorCode::Internal,
        502 => OrchErrorCode::OutcomeUnknown,
        503 => OrchErrorCode::WorkerUnavailable,
        504 => OrchErrorCode::Timeout,
        _ => OrchErrorCode::Internal,
    };
    OrchError::new(
        code,
        format!("worker RPC {url} returned HTTP {status}: {text}"),
    )
}

fn is_ureq_transport_timeout(t: &ureq::Transport) -> bool {
    if let Some(src) = std::error::Error::source(t)
        && let Some(io_err) = src.downcast_ref::<std::io::Error>()
        && is_io_timeout(io_err)
    {
        return true;
    }
    t.message()
        .is_some_and(|m| m.to_ascii_lowercase().contains("timed out"))
}

fn decode_ureq_err(err: ureq::Error, url: &str) -> OrchError {
    match err {
        ureq::Error::Status(status, resp) => {
            let mut raw = Vec::new();
            let _ = resp
                .into_reader()
                .take(MAX_WORKER_ERR_BODY_BYTES)
                .read_to_end(&mut raw);
            decode_http_status_err(status, &raw, url)
        }
        ureq::Error::Transport(t) => {
            // Distinguish client/RPC timeout from dead worker so slow Write-Back execs or
            // checkpoints never falsely trigger worker-unavailable eviction & data loss.
            if is_ureq_transport_timeout(&t) {
                OrchError::timeout(format!("worker RPC timed out calling {url}: {t}"))
            } else {
                OrchError::worker_unavailable(format!(
                    "worker RPC transport error calling {url}: {t}"
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ExecRequest;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn test_pass3_http_exec_stream_eof_no_deadlock_truncated_err_and_large_rpc() {
        use axum::routing::post;
        use axum::Router;
        use tokio::net::TcpListener;

        let large_text = "A".repeat(12 * 1024 * 1024); // > 10 MiB (old ureq into_string cap)
        let large_clone = large_text.clone();

        let app = Router::new()
            .route(
                "/internal/v1/exec/stream",
                post(|axum::Json(req): axum::Json<WorkerExecRpcRequest>| async move {
                    if req.exec.command.first().map(String::as_str) == Some("truncate") {
                        // Truncated stream without Exit/Error terminal event
                        let line = serde_json::to_string(&ExecStreamEvent::Started {
                            exec_id: "ex-trunc".to_string(),
                            sandbox_id: "sbx_1".to_string(),
                            node_id: "n1".to_string(),
                            lease_epoch: 1,
                        })
                        .unwrap();
                        format!("{line}\n")
                    } else {
                        let e1 = serde_json::to_string(&ExecStreamEvent::Started {
                            exec_id: "ex-ok".to_string(),
                            sandbox_id: "sbx_1".to_string(),
                            node_id: "n1".to_string(),
                            lease_epoch: 1,
                        })
                        .unwrap();
                        let e2 = serde_json::to_string(&ExecStreamEvent::Stdout {
                            data: "hello-stream\n".to_string(),
                        })
                        .unwrap();
                        let e3 = serde_json::to_string(&ExecStreamEvent::Exit {
                            exec_id: "ex-ok".to_string(),
                            exit_code: Some(0),
                            signal: None,
                            duration_ms: 5,
                            timed_out: false,
                            oom_killed: false,
                            sync_revision: Some(3),
                            resource_usage: None,
                        })
                        .unwrap();
                        format!("{e1}\n{e2}\n{e3}\n")
                    }
                }),
            )
            .route(
                "/internal/v1/fs",
                post(move || {
                    let body = large_clone.clone();
                    async move {
                        axum::Json(serde_json::json!({
                            "content": body,
                        }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let transport = WorkerTransport::Http {
            rpc_url: format!("http://{addr}"),
            cluster_token: "test-tok".to_string(),
        };

        // 1) Normal HTTP exec_stream must emit all events and reach EOF promptly (no deadlock!).
        let mut rx = transport
            .exec_stream(WorkerExecRpcRequest {
                sandbox_id: "sbx_1".to_string(),
                rsandbox_id: "rsbx_1".to_string(),
                lease_epoch: 1,
                exec: ExecRequest {
                    command: vec!["ok".to_string()],
                    workdir: "/workspace".to_string(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(5000),
                    max_output_bytes: None,
                    auto_wake: false,
                    extra_mounts: Vec::new(),
                    keychain_keys: None,
                },
                kek_b64: None,
            })
            .await
            .unwrap();
        let events = tokio::time::timeout(Duration::from_secs(5), async move {
            let mut out = Vec::new();
            while let Some(ev) = rx.recv().await {
                out.push(ev);
            }
            out
        })
        .await
        .expect("HTTP exec_stream must terminate with EOF promptly (no deadlock)");
        assert_eq!(events.len(), 3);
        assert!(matches!(
            events.last(),
            Some(ExecStreamEvent::Exit { exit_code: Some(0), .. })
        ));

        // 2) Truncated HTTP exec_stream without Exit/Error must emit synthetic ExecStreamEvent::Error!
        let mut rx_trunc = transport
            .exec_stream(WorkerExecRpcRequest {
                sandbox_id: "sbx_1".to_string(),
                rsandbox_id: "rsbx_1".to_string(),
                lease_epoch: 1,
                exec: ExecRequest {
                    command: vec!["truncate".to_string()],
                    workdir: "/workspace".to_string(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(5000),
                    max_output_bytes: None,
                    auto_wake: false,
                    extra_mounts: Vec::new(),
                    keychain_keys: None,
                },
                kek_b64: None,
            })
            .await
            .unwrap();
        let trunc_events = tokio::time::timeout(Duration::from_secs(5), async move {
            let mut out = Vec::new();
            while let Some(ev) = rx_trunc.recv().await {
                out.push(ev);
            }
            out
        })
        .await
        .expect("truncated exec_stream must also reach EOF promptly");
        assert!(
            matches!(trunc_events.last(), Some(ExecStreamEvent::Error { .. })),
            "expected synthetic Error on truncated stream, got {trunc_events:?}"
        );

        // 3) >10 MiB JSON RPC response (12 MiB) succeeds cleanly via bounded reader (64 MiB cap).
        let fs_val = transport
            .fs_op(WorkerFsRpcRequest {
                sandbox_id: "sbx_1".to_string(),
                rsandbox_id: "rsbx_1".to_string(),
                lease_epoch: 1,
                op: "read".to_string(),
                path: "/workspace/big.txt".to_string(),
                content: None,
                encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                append: false,
                recursive: false,
                max_bytes: 16 * 1024 * 1024,
                patch_spec: None,
                dry_run: false,
                glob_opts: None,
                grep_opts: None,
                kek_b64: None,
            })
            .await
            .unwrap();
        assert_eq!(
            fs_val["content"].as_str().unwrap().len(),
            12 * 1024 * 1024
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_pass4_http_timeout_maps_to_timeout_and_stream_cancel() {
        use axum::Router;
        use axum::body::Body;
        use axum::routing::post;
        use tokio::net::TcpListener;

        let kill_hit = Arc::new(AtomicBool::new(false));
        let kill_hit_srv = Arc::clone(&kill_hit);

        let app = Router::new()
            .route(
                "/internal/v1/slow",
                post(|| async {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    axum::Json(serde_json::json!({ "ok": true }))
                }),
            )
            .route(
                "/internal/v1/exec/stream",
                post(|| async {
                    let (tx, rx) = mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(4);
                    tokio::spawn(async move {
                        let started = serde_json::to_string(&ExecStreamEvent::Started {
                            exec_id: "ex-cancel-p4".to_string(),
                            sandbox_id: "sbx_p4".to_string(),
                            node_id: "n1".to_string(),
                            lease_epoch: 1,
                        })
                        .unwrap();
                        let _ = tx.send(Ok(bytes::Bytes::from(format!("{started}\n")))).await;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    });
                    Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
                }),
            )
            .route(
                "/internal/v1/exec/kill",
                post(move |axum::Json(req): axum::Json<WorkerKillExecRpcRequest>| {
                    let flag = Arc::clone(&kill_hit_srv);
                    async move {
                        if req.exec_id == "ex-cancel-p4" {
                            flag.store(true, Ordering::Release);
                        }
                        axum::Json(serde_json::json!({ "killed": true }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // 1) Transport read timeout MUST decode to `OrchErrorCode::Timeout` (never `WorkerUnavailable`).
        let err = http_post_json::<_, Value>(&base_url, "/internal/v1/slow", "tok", &serde_json::json!({}), 1)
            .await
            .unwrap_err();
        assert_eq!(
            err.code,
            OrchErrorCode::Timeout,
            "RPC read timeout must map to Timeout, got {err:?}"
        );

        // 2) Dropping the async Hyper `exec_stream` receiver must promptly trigger `/internal/v1/exec/kill`.
        let transport = WorkerTransport::Http {
            rpc_url: base_url,
            cluster_token: "tok".to_string(),
        };
        let mut rx = transport
            .exec_stream(WorkerExecRpcRequest {
                sandbox_id: "sbx_p4".to_string(),
                rsandbox_id: "rsbx_p4".to_string(),
                lease_epoch: 1,
                exec: ExecRequest {
                    command: vec!["sleep".to_string(), "30".to_string()],
                    workdir: "/workspace".to_string(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(30_000),
                    max_output_bytes: None,
                    auto_wake: false,
                    extra_mounts: Vec::new(),
                    keychain_keys: None,
                },
                kek_b64: None,
            })
            .await
            .unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(first, ExecStreamEvent::Started { .. }));
        drop(rx);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !kill_hit.load(Ordering::Acquire) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            kill_hit.load(Ordering::Acquire),
            "dropping async Hyper exec_stream receiver must dispatch kill_exec RPC"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_pass6_http1_keepalive_pool_reuses_tcp_and_exit_no_spurious_kill() {
        use axum::Router;
        use axum::routing::{get, post};
        use hyper::server::conn::http1;
        use hyper_util::service::TowerToHyperService;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let kill_hits = Arc::new(AtomicUsize::new(0));
        let kill_hits_srv = Arc::clone(&kill_hits);

        let app = Router::new()
            .route(
                "/internal/v1/execs/{sandbox_id}",
                get(|| async { axum::Json(serde_json::json!([])) }),
            )
            .route(
                "/internal/v1/exec/stream",
                post(|| async {
                    let e1 = serde_json::to_string(&ExecStreamEvent::Started {
                        exec_id: "ex-norm-p6".to_string(),
                        sandbox_id: "sbx_p6".to_string(),
                        node_id: "n1".to_string(),
                        lease_epoch: 1,
                    })
                    .unwrap();
                    let e2 = serde_json::to_string(&ExecStreamEvent::Exit {
                        exec_id: "ex-norm-p6".to_string(),
                        exit_code: Some(0),
                        signal: None,
                        duration_ms: 1,
                        timed_out: false,
                        oom_killed: false,
                        sync_revision: None,
                        resource_usage: None,
                    })
                    .unwrap();
                    format!("{e1}\n{e2}\n")
                }),
            )
            .route(
                "/internal/v1/exec/kill",
                post(move || {
                    let hits = Arc::clone(&kill_hits_srv);
                    async move {
                        hits.fetch_add(1, Ordering::AcqRel);
                        axum::Json(serde_json::json!({ "killed": true }))
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_srv = Arc::clone(&accepted_conns);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted_srv.fetch_add(1, Ordering::AcqRel);
                let svc = TowerToHyperService::new(app.clone());
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let transport = WorkerTransport::Http {
            rpc_url: format!("http://{addr}"),
            cluster_token: "tok".to_string(),
        };

        // 1) 5 sequential unary RPCs MUST reuse a single Keep-Alive TCP connection!
        for _ in 0..5 {
            let active = transport.list_execs("sbx_p6", None).await.unwrap();
            assert!(active.is_empty());
        }
        assert_eq!(
            accepted_conns.load(Ordering::Acquire),
            1,
            "expected HTTP/1.1 Keep-Alive pool to reuse 1 TCP connection across 5 unary RPCs"
        );

        // 2) Dropping receiver right after normal Exit MUST NOT dispatch a spurious kill RPC!
        let mut rx = transport
            .exec_stream(WorkerExecRpcRequest {
                sandbox_id: "sbx_p6".to_string(),
                rsandbox_id: "rsbx_p6".to_string(),
                lease_epoch: 1,
                exec: ExecRequest {
                    command: vec!["true".to_string()],
                    workdir: "/workspace".to_string(),
                    env: BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(5000),
                    max_output_bytes: None,
                    auto_wake: false,
                    extra_mounts: Vec::new(),
                    keychain_keys: None,
                },
                kek_b64: None,
            })
            .await
            .unwrap();
        while let Some(ev) = rx.recv().await {
            if matches!(ev, ExecStreamEvent::Exit { .. }) {
                break;
            }
        }
        drop(rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            kill_hits.load(Ordering::Acquire),
            0,
            "normal Exit must clear local_exec_id and never dispatch a spurious kill_exec RPC"
        );

        srv.abort();
    }

    #[tokio::test]
    async fn test_pass7_http1_pool_stale_retry_dials_fresh_and_timeout_clamp_no_panic() {
        use axum::Router;
        use axum::routing::post;
        use hyper::server::conn::http1;
        use hyper_util::service::TowerToHyperService;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_srv = Arc::clone(&ok_hits);
        let app = Router::new().route(
            "/internal/v1/exec",
            post(move || {
                let hits = Arc::clone(&ok_hits_srv);
                async move {
                    hits.fetch_add(1, Ordering::AcqRel);
                    axum::Json(ExecResponse {
                        sandbox_id: "sbx_p7".to_string(),
                        exec_id: "ex_p7".to_string(),
                        node_id: "n_p7".to_string(),
                        lease_epoch: 1,
                        exit_code: Some(0),
                        signal: None,
                        timed_out: false,
                        oom_killed: false,
                        duration_ms: 1,
                        stdout: "ok".to_string(),
                        stderr: String::new(),
                        stdout_truncated: false,
                        stderr_truncated: false,
                        sync_revision: None,
                        resource_usage: None,
                    })
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let svc = TowerToHyperService::new(app.clone());
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // Pre-populate 2 dead/half-closed pooled connections for `addr` so the retry MUST purge
        // the stale bucket and dial a fresh TCP socket instead of popping the 2nd stale socket!
        let pool_key: Http1PoolKey = (
            tokio::runtime::Handle::current().id(),
            addr.ip().to_string(),
            addr.port(),
        );
        for _ in 0..2 {
            let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead_listener.local_addr().unwrap();
            let accept_and_drop = tokio::spawn(async move {
                let (s, _) = dead_listener.accept().await.unwrap();
                drop(s);
            });
            let tcp = tokio::net::TcpStream::connect(dead_addr).await.unwrap();
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .unwrap();
            let conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move {
                let _ = conn.await;
            })));
            accept_and_drop.await.unwrap();
            shared_http1_pool()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .put(
                    pool_key.clone(),
                    PooledHttp1Conn {
                        sender,
                        conn_guard,
                        returned_at: Instant::now(),
                    },
                );
        }

        // Also test `timeout_ms: Some(u64::MAX)` does NOT overflow `Instant + Duration`!
        let transport = WorkerTransport::Http {
            rpc_url: format!("http://{addr}"),
            cluster_token: "tok".to_string(),
        };
        let resp = transport
            .exec(WorkerExecRpcRequest {
                sandbox_id: "sbx_p7".to_string(),
                rsandbox_id: "rsbx_p7".to_string(),
                lease_epoch: 1,
                exec: crate::model::ExecRequest {
                    command: vec!["true".to_string()],
                    workdir: "/workspace".to_string(),
                    env: std::collections::BTreeMap::new(),
                    stdin: None,
                    timeout_ms: Some(u64::MAX),
                    max_output_bytes: Some(1024 * 1024),
                    auto_wake: false,
                    extra_mounts: Vec::new(),
                    keychain_keys: None,
                },
                kek_b64: None,
            })
            .await
            .expect("stale pooled retry must purge bucket and dial fresh TCP connection");
        assert_eq!(resp.stdout, "ok");
        assert_eq!(ok_hits.load(Ordering::Acquire), 1);

        srv.abort();
    }
}
