use crate::endpoint_pool::{MAX_HTTP_BODY_BYTES, is_io_timeout, read_ureq_body_bounded};
use crate::error::{ApiErrorEnvelope, OrchError, OrchErrorCode, Result};
use crate::model::{
    ActiveExecInfo, ExecResponse, ExecStreamEvent, ServiceInfo, ServiceLogsResponse,
    SessionExecResponse, SessionInfo, SessionStreamEvent, WorkerCheckpointRpcRequest,
    WorkerCheckpointRpcResponse, WorkerDbRpcRequest, WorkerExecRpcRequest, WorkerForkRpcRequest,
    WorkerFsDownloadRpcRequest, WorkerFsRpcRequest, WorkerKeychainRpcRequest, WorkerKillExecRpcRequest,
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

const MAX_WORKER_RPC_RESPONSE_BYTES: u64 = MAX_HTTP_BODY_BYTES;
const MAX_WORKER_ERR_BODY_BYTES: u64 = 1024 * 1024;
const MAX_STREAM_LINE_BYTES: usize = 4 * 1024 * 1024;
const HTTP1_POOL_MAX_IDLE_PER_HOST: usize = 32;
const HTTP1_POOL_MAX_IDLE_TOTAL: usize = 128;
const HTTP1_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
const HTTP1_POOL_SWEEP_INTERVAL: Duration = Duration::from_secs(30);
const MAX_EXEC_TIMEOUT_MS: u64 = 86_400_000;
const MAX_RPC_TIMEOUT_SECS: u64 = 86_400 + 60;

fn collect_outbound_trace_headers() -> Vec<(String, String)> {
    let mut headers = Vec::with_capacity(3);
    if let Some(req_id) = crate::telemetry::current_request_id() {
        headers.push((rsandbox::telemetry::HEADER_REQUEST_ID.to_string(), req_id));
    }
    rsandbox::telemetry::inject_current_trace_headers(&mut headers);
    headers
}

struct AbortHandleOnDrop(Option<tokio::task::JoinHandle<()>>);
impl Drop for AbortHandleOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() { h.abort(); }
    }
}

struct PooledHttp1Conn {
    sender: hyper::client::conn::http1::SendRequest<axum::body::Body>,
    conn_guard: AbortHandleOnDrop,
    returned_at: Instant,
}

impl PooledHttp1Conn {
    fn is_alive(&self) -> bool {
        !self.sender.is_closed()
            && self.conn_guard.0.as_ref().is_some_and(|h| !h.is_finished())
            && self.returned_at.elapsed() < HTTP1_POOL_IDLE_TTL
    }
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
        if self.last_sweep.is_none_or(|t| t.elapsed() >= HTTP1_POOL_SWEEP_INTERVAL) {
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
            if conn.is_alive() {
                if bucket.is_empty() { self.idle.remove(key); }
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
            bucket.retain(PooledHttp1Conn::is_alive);
            removed += before.saturating_sub(bucket.len());
            !bucket.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }

    fn put(&mut self, key: Http1PoolKey, conn: PooledHttp1Conn) {
        if !conn.is_alive() { return; }
        self.maybe_sweep_expired();
        if self.total_idle >= HTTP1_POOL_MAX_IDLE_TOTAL { self.sweep_expired(); }
        if self.total_idle >= HTTP1_POOL_MAX_IDLE_TOTAL
            && let Some(evict_key) = self.idle.iter()
                .filter_map(|(k, b)| b.first().map(|c| (k.clone(), c.returned_at)))
                .min_by_key(|(_, ts)| *ts).map(|(k, _)| k)
            && let Some(bucket) = self.idle.get_mut(&evict_key)
            && !bucket.is_empty()
        {
            bucket.remove(0);
            self.total_idle = self.total_idle.saturating_sub(1);
            if bucket.is_empty() { self.idle.remove(&evict_key); }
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

fn worker_ca_cert_path() -> Option<std::path::PathBuf> {
    std::env::var_os("RSANDBOXD_WORKER_CA_CERT")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
}

fn build_worker_ureq_agent(
    timeout_connect: Duration,
    timeout_read: Option<Duration>,
    max_idle: usize,
    max_idle_per_host: usize,
) -> ureq::Agent {
    let ca_path = worker_ca_cert_path();
    let opts = crate::endpoint_pool::UreqAgentOptions {
        timeout_connect: Some(timeout_connect),
        timeout_read,
        max_idle_connections: Some(max_idle),
        max_idle_connections_per_host: Some(max_idle_per_host),
        ca_cert_path: ca_path.as_deref(),
        ca_label: "RSANDBOXD_WORKER_CA_CERT",
        ..Default::default()
    };
    match crate::endpoint_pool::build_ureq_agent(opts) {
        Ok(agent) => agent,
        Err(e) => {
            tracing::error!(error = %e, "invalid RSANDBOXD_WORKER_CA_CERT; falling back to default root CAs");
            crate::endpoint_pool::build_ureq_agent(crate::endpoint_pool::UreqAgentOptions {
                timeout_connect: Some(timeout_connect),
                timeout_read,
                max_idle_connections: Some(max_idle),
                max_idle_connections_per_host: Some(max_idle_per_host),
                ..Default::default()
            })
            .expect("default worker ureq agent")
        }
    }
}

fn shared_rpc_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| build_worker_ureq_agent(Duration::from_secs(10), None, 128, 32))
}

fn shared_fs_download_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| build_worker_ureq_agent(Duration::from_secs(15), Some(Duration::from_secs(60)), 32, 16))
}

#[derive(Clone)]
pub enum WorkerTransport {
    InProcess(Arc<WorkerEngine>),
    Http { rpc_url: String, cluster_token: String },
}

macro_rules! transport_rpc {
    ($( $fn_name:ident ($req_ty:ty) -> $resp_ty:ty : $worker_fn:ident, $path:literal, $timeout:expr );* $(;)?) => {
        $(
            pub async fn $fn_name(&self, req: $req_ty) -> Result<$resp_ty> {
                match self {
                    Self::InProcess(w) => w.$worker_fn(req).await,
                    Self::Http { rpc_url, cluster_token } => {
                        http_post_json(rpc_url, $path, cluster_token, &req, $timeout).await
                    }
                }
            }
        )*
    };
}

macro_rules! transport_bool_rpc {
    ($( $fn_name:ident ($req_ty:ty) : $path:literal, $key:literal, $timeout:expr );* $(;)?) => {
        $(
            pub async fn $fn_name(&self, req: $req_ty) -> Result<bool> {
                match self {
                    Self::InProcess(w) => w.$fn_name(req).await,
                    Self::Http { rpc_url, cluster_token } => {
                        let v: Value = http_post_json(rpc_url, $path, cluster_token, &req, $timeout).await?;
                        Ok(v.get($key).and_then(Value::as_bool).unwrap_or(false))
                    }
                }
            }
        )*
    };
}

fn session_rpc_timeout(timeout_ms: Option<u64>, pad_secs: u64) -> u64 {
    let clamped_ms = timeout_ms
        .unwrap_or(crate::session_mgr::DEFAULT_SESSION_EVAL_TIMEOUT_MS)
        .clamp(100, crate::session_mgr::MAX_SESSION_EVAL_TIMEOUT_MS);
    (clamped_ms / 1000).saturating_add(pad_secs).clamp(pad_secs, MAX_RPC_TIMEOUT_SECS)
}

impl WorkerTransport {
    transport_rpc! {
        wake(WorkerWakeRequest) -> WorkerWakeResponse : wake, "/internal/v2/wake", 120;
        fork(WorkerForkRpcRequest) -> WorkerWakeResponse : fork_sandbox, "/internal/v1/fork", 180;
        fs_op(WorkerFsRpcRequest) -> Value : fs_op, "/internal/v1/fs", 60;
        db_op(WorkerDbRpcRequest) -> Value : db_op, "/internal/v1/db", 75;
        keychain_op(WorkerKeychainRpcRequest) -> Value : keychain_op, "/internal/v1/keychain", 30;
        snapshot_op(WorkerSnapshotRpcRequest) -> Value : snapshot_op, "/internal/v1/snapshot", 120;
        net_events_list(WorkerNetEventsRpcRequest) -> Value : net_events_list, "/internal/v1/net-events", 30;
        session_create(WorkerSessionCreateRpcRequest) -> SessionInfo : session_create, "/internal/v1/sessions/create", 30;
        session_list(WorkerSessionListRpcRequest) -> Vec<SessionInfo> : session_list, "/internal/v1/sessions/list", 15;
        service_start(WorkerServiceStartRpcRequest) -> ServiceInfo : service_start, "/internal/v1/services/start", 45;
        service_list(WorkerServiceListRpcRequest) -> Vec<ServiceInfo> : service_list, "/internal/v1/services/list", 15;
        service_logs(WorkerServiceLogsRpcRequest) -> ServiceLogsResponse : service_logs, "/internal/v1/services/logs", 15;
        checkpoint(WorkerCheckpointRpcRequest) -> WorkerCheckpointRpcResponse : checkpoint, "/internal/v1/checkpoint", 120;
        shutdown(WorkerShutdownRpcRequest) -> WorkerShutdownRpcResponse : shutdown, "/internal/v1/shutdown", 120;
    }

    transport_bool_rpc! {
        kill_exec(WorkerKillExecRpcRequest) : "/internal/v1/exec/kill", "killed", 15;
        session_interrupt(WorkerSessionControlRpcRequest) : "/internal/v1/sessions/interrupt", "interrupted", 15;
        session_close(WorkerSessionControlRpcRequest) : "/internal/v1/sessions/close", "closed", 120;
        service_stop(WorkerServiceStopRpcRequest) : "/internal/v1/services/stop", "stopped", 120;
    }

    pub async fn exec(&self, req: WorkerExecRpcRequest) -> Result<ExecResponse> {
        match self {
            Self::InProcess(w) => w.exec(req).await,
            Self::Http { rpc_url, cluster_token } => {
                let timeout_s = req.exec.timeout_ms
                    .map(|ms| (ms.min(MAX_EXEC_TIMEOUT_MS) / 1000).saturating_add(30))
                    .unwrap_or(180);
                http_post_json(rpc_url, "/internal/v1/exec", cluster_token, &req, timeout_s).await
            }
        }
    }

    pub async fn session_exec(&self, req: WorkerSessionExecRpcRequest) -> Result<SessionExecResponse> {
        match self {
            Self::InProcess(w) => w.session_exec(req).await,
            Self::Http { rpc_url, cluster_token } => {
                let timeout_s = session_rpc_timeout(req.req.timeout_ms, 30);
                http_post_json(rpc_url, "/internal/v1/sessions/exec", cluster_token, &req, timeout_s).await
            }
        }
    }

    pub async fn list_execs(&self, sandbox_id: &str, lease_epoch: Option<u64>) -> Result<Vec<ActiveExecInfo>> {
        match self {
            Self::InProcess(w) => match lease_epoch {
                Some(ep) => w.list_active_execs_fenced(sandbox_id, ep).await,
                None => w.list_active_execs(sandbox_id).await,
            },
            Self::Http { rpc_url, cluster_token } => {
                let enc_id = crate::endpoint_pool::encode_path_segment(sandbox_id);
                let path = match lease_epoch {
                    Some(ep) => format!("/internal/v1/execs/{enc_id}?lease_epoch={ep}"),
                    None => format!("/internal/v1/execs/{enc_id}"),
                };
                http_get_json(rpc_url, &path, cluster_token, 15).await
            }
        }
    }

    pub async fn exec_stream(&self, req: WorkerExecRpcRequest) -> Result<mpsc::Receiver<ExecStreamEvent>> {
        match self {
            Self::InProcess(w) => w.exec_stream(req).await,
            Self::Http { rpc_url, cluster_token } => {
                let timeout_s = req.exec.timeout_ms
                    .map(|ms| (ms.min(MAX_EXEC_TIMEOUT_MS) / 1000).saturating_add(60))
                    .unwrap_or(3600);
                let body = serde_json::to_string(&req)?;
                let (tx, rx) = mpsc::channel(64);
                let cancel = StreamCancel::Exec { sandbox_id: req.sandbox_id, lease_epoch: req.lease_epoch, exec_id: None };
                spawn_ndjson_stream(rpc_url.clone(), cluster_token.clone(), body, timeout_s, cancel, tx);
                Ok(rx)
            }
        }
    }

    pub async fn session_exec_stream(&self, req: WorkerSessionExecRpcRequest) -> Result<mpsc::Receiver<SessionStreamEvent>> {
        match self {
            Self::InProcess(w) => w.session_exec_stream(req).await,
            Self::Http { rpc_url, cluster_token } => {
                let timeout_s = session_rpc_timeout(req.req.timeout_ms, 60);
                let body = serde_json::to_string(&req)?;
                let (tx, rx) = mpsc::channel(64);
                let cancel = StreamCancel::Session { sandbox_id: req.sandbox_id, session_id: req.session_id, lease_epoch: req.lease_epoch };
                spawn_ndjson_stream(rpc_url.clone(), cluster_token.clone(), body, timeout_s, cancel, tx);
                Ok(rx)
            }
        }
    }

    pub async fn fs_download(&self, req: WorkerFsDownloadRpcRequest) -> Result<crate::worker::WorkerFsDownloadStream> {
        match self {
            Self::InProcess(w) => w.fs_download(req).await,
            Self::Http { rpc_url, cluster_token } => {
                let url = format!("{}/internal/v1/fs/download", rpc_url.trim_end_matches('/'));
                let body = serde_json::to_string(&req)?;
                let fallback_path = req.path.clone();
                let token = cluster_token.clone();
                let trace_headers = collect_outbound_trace_headers();
                let abort_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));

                if is_plain_http(&url) {
                    let target = parse_http_target(&url, "/internal/v1/fs/download")?;
                    let connect_deadline = tokio::time::Instant::now() + Duration::from_secs(30);
                    let mut conn = connect_fresh_http1_conn(&target, &url, connect_deadline, Duration::from_secs(10)).await?;
                    let mut builder = axum::http::Request::builder()
                        .method(axum::http::Method::POST)
                        .uri(&target.path_and_query)
                        .header(axum::http::header::HOST, &target.authority)
                        .header(axum::http::header::CONTENT_TYPE, "application/json")
                        .header("x-cluster-token", &token);
                    for (hk, hv) in &trace_headers { builder = builder.header(hk.as_str(), hv.as_str()); }
                    let http_req = builder.body(axum::body::Body::from(body))
                        .map_err(|e| OrchError::internal(format!("failed building worker fs_download request: {e}")))?;
                    let resp = tokio::time::timeout(Duration::from_secs(60), conn.sender.send_request(http_req))
                        .await
                        .map_err(|_| OrchError::timeout(format!("worker fs_download timed out waiting for headers from {url}")))?
                        .map_err(|e| OrchError::new(OrchErrorCode::WorkerUnavailable, format!("worker fs_download request error calling {url}: {e}")))?;
                    let status = resp.status();
                    if !status.is_success() {
                        let mut resp_body = resp.into_body();
                        let raw = read_err_body_bounded(&mut resp_body, tokio::time::Instant::now() + Duration::from_secs(10), MAX_WORKER_ERR_BODY_BYTES as usize).await;
                        return Err(decode_http_status_err(status.as_u16(), &raw, &url));
                    }
                    let path = resp.headers().get("x-rsandbox-file-path")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                        .unwrap_or(fallback_path);
                    let size = resp.headers().get(axum::http::header::CONTENT_LENGTH)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.parse::<u64>().ok());
                    let mut resp_body = resp.into_body();
                    let (tx, rx) = mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(16);
                    let abort_bg = Arc::clone(&abort_err);
                    tokio::spawn(async move {
                        let _conn_keep = conn;
                        let mut sent: u64 = 0;
                        loop {
                            let next = tokio::select! {
                                biased;
                                _ = tx.closed() => return,
                                f = tokio::time::timeout(Duration::from_secs(60), poll_next_frame(&mut resp_body)) => match f {
                                    Ok(frame) => frame,
                                    Err(_) => {
                                        let msg = "upstream worker fs_download body read timed out".to_string();
                                        *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                        let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(Err(std::io::Error::new(std::io::ErrorKind::TimedOut, msg)))).await;
                                        return;
                                    }
                                }
                            };
                            match next {
                                Some(Ok(frame)) => {
                                    let Some(chunk) = frame.into_data().ok() else { continue };
                                    if chunk.is_empty() { continue; }
                                    sent = sent.saturating_add(chunk.len() as u64);
                                    match tokio::time::timeout(Duration::from_secs(30), tx.send(Ok(chunk))).await {
                                        Ok(Ok(())) => {}
                                        Ok(Err(_)) => return,
                                        Err(_) => {
                                            *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                                                Some("download consumer stalled for >30s".to_string());
                                            return;
                                        }
                                    }
                                }
                                Some(Err(e)) => {
                                    let msg = format!("upstream worker fs_download read error: {e}");
                                    *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                    let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(Err(std::io::Error::other(msg)))).await;
                                    return;
                                }
                                None => {
                                    if let Some(expected) = size && sent < expected {
                                        let msg = format!("upstream worker fs_download truncated ({sent} of {expected} bytes)");
                                        *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                        let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, msg)))).await;
                                    }
                                    return;
                                }
                            }
                        }
                    });
                    return Ok(crate::worker::WorkerFsDownloadStream { path, size, rx, abort_err });
                }

                let (path, size, mut reader) = tokio::task::spawn_blocking(move || -> Result<(String, Option<u64>, Box<dyn Read + Send + Sync>)> {
                    let mut r = shared_fs_download_agent().post(&url)
                        .set("Content-Type", "application/json")
                        .set("X-Cluster-Token", &token);
                    for (hk, hv) in &trace_headers { r = r.set(hk, hv); }
                    let resp = r.send_string(&body).map_err(|e| decode_ureq_err(e, &url))?;
                    if (300..400).contains(&resp.status()) {
                        return Err(OrchError::new(
                            OrchErrorCode::UpstreamError,
                            format!("worker fs_download {url} returned HTTP {} redirect; redirects are disabled", resp.status()),
                        ));
                    }
                    let path = resp.header("x-rsandbox-file-path")
                        .map(|s| s.to_string())
                        .unwrap_or(fallback_path);
                    let size = resp.header("content-length").and_then(|s| s.parse::<u64>().ok());
                    Ok((path, size, resp.into_reader()))
                }).await.map_err(|e| OrchError::internal(format!("worker fs_download join error: {e}")))??;

                let (tx, rx) = mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(16);
                let rt = tokio::runtime::Handle::current();
                let abort_bg = Arc::clone(&abort_err);
                tokio::task::spawn_blocking(move || {
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut sent: u64 = 0;
                    loop {
                        match reader.read(&mut buf) {
                            Ok(0) => {
                                if let Some(expected) = size && sent < expected {
                                    let msg = format!("upstream worker fs_download truncated ({sent} of {expected} bytes)");
                                    *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(msg.clone());
                                    let _ = rt.block_on(tokio::time::timeout(Duration::from_secs(5), tx.send(Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, msg)))));
                                }
                                break;
                            }
                            Ok(n) => {
                                sent = sent.saturating_add(n as u64);
                                let chunk = bytes::Bytes::copy_from_slice(&buf[..n]);
                                match rt.block_on(tokio::time::timeout(Duration::from_secs(30), tx.send(Ok(chunk)))) {
                                    Ok(Ok(())) => {}
                                    Ok(Err(_)) => break,
                                    Err(_) => {
                                        *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) =
                                            Some("download consumer stalled for >30s".to_string());
                                        break;
                                    }
                                }
                            }
                            Err(e) => {
                                *abort_bg.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string());
                                let _ = rt.block_on(tokio::time::timeout(Duration::from_secs(5), tx.send(Err(e))));
                                break;
                            }
                        }
                    }
                });
                Ok(crate::worker::WorkerFsDownloadStream { path, size, rx, abort_err })
            }
        }
    }
}

fn is_plain_http(url: &str) -> bool {
    url.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
}

struct ParsedHttpTarget { connect_host: String, port: u16, authority: String, path_and_query: String }

fn parse_http_target(url: &str, default_path: &str) -> Result<ParsedHttpTarget> {
    let uri: axum::http::Uri = url.parse().map_err(|e| OrchError::bad_request(format!("invalid worker URL {url}: {e}")))?;
    let raw_host = uri.host().ok_or_else(|| OrchError::bad_request(format!("worker URL {url} missing host")))?;
    let port = uri.port_u16().unwrap_or(80);
    let connect_host = raw_host.trim_start_matches('[').trim_end_matches(']').to_string();
    let authority = uri.authority().map(|a| a.as_str().to_string()).unwrap_or_else(|| format!("{raw_host}:{port}"));
    let path_and_query = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| default_path.to_string());
    Ok(ParsedHttpTarget { connect_host, port, authority, path_and_query })
}

async fn connect_fresh_http1_conn(
    target: &ParsedHttpTarget, url: &str, deadline: tokio::time::Instant, connect_timeout: Duration,
) -> Result<PooledHttp1Conn> {
    let remaining = deadline.checked_duration_since(tokio::time::Instant::now()).filter(|d| !d.is_zero())
        .ok_or_else(|| OrchError::timeout(format!("worker RPC timed out before connect to {url}")))?;
    let tcp = tokio::time::timeout(
        connect_timeout.min(remaining),
        tokio::net::TcpStream::connect((target.connect_host.as_str(), target.port)),
    ).await
        .map_err(|_| OrchError::timeout(format!("worker RPC connect timed out calling {url}")))?
        .map_err(|e| OrchError::worker_unavailable(format!("worker RPC connect failed for {url}: {e}")))?;
    let _ = tcp.set_nodelay(true);
    let (sender, conn) = tokio::time::timeout_at(deadline, hyper::client::conn::http1::handshake(TokioIo::new(tcp)))
        .await
        .map_err(|_| OrchError::timeout(format!("worker RPC HTTP handshake timed out calling {url}")))?
        .map_err(|e| OrchError::worker_unavailable(format!("worker RPC HTTP handshake failed for {url}: {e}")))?;
    let conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move { let _ = conn.await; })));
    Ok(PooledHttp1Conn { sender, conn_guard, returned_at: Instant::now() })
}

async fn acquire_http1_conn(
    pool_key: &Http1PoolKey, target: &ParsedHttpTarget, url: &str,
    deadline: tokio::time::Instant, connect_timeout: Duration,
) -> Result<(PooledHttp1Conn, bool)> {
    loop {
        let cached = shared_http1_pool().lock().unwrap_or_else(|e| e.into_inner()).pop(pool_key);
        let Some(mut conn) = cached else { break };
        if tokio::time::timeout_at(deadline, conn.sender.ready()).await.is_ok_and(|r| r.is_ok()) {
            return Ok((conn, true));
        }
    }
    Ok((connect_fresh_http1_conn(target, url, deadline, connect_timeout).await?, false))
}

fn response_requests_close(resp: &axum::http::Response<hyper::body::Incoming>) -> bool {
    resp.version() == axum::http::Version::HTTP_10
        || resp.headers().get_all(axum::http::header::CONNECTION).iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
}

async fn send_http1_req(
    conn: &mut PooledHttp1Conn, req: axum::http::Request<axum::body::Body>,
    deadline: tokio::time::Instant, url: &str,
) -> Result<axum::http::Response<hyper::body::Incoming>> {
    tokio::time::timeout_at(deadline, conn.sender.send_request(req)).await
        .map_err(|_| OrchError::timeout(format!("worker RPC timed out calling {url}")))?
        .map_err(|e| OrchError::worker_unavailable(format!("worker RPC transport error calling {url}: {e}")))
}

async fn http_json_rpc_async<Resp: DeserializeOwned>(
    method: axum::http::Method, url: &str, default_path: &str,
    cluster_token: &str, payload: Option<String>, timeout_secs: u64,
) -> Result<Resp> {
    let target = parse_http_target(url, default_path)?;
    let clamped = timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(clamped);
    let connect_timeout = Duration::from_secs(clamped.min(10));
    let pool_key: Http1PoolKey = (tokio::runtime::Handle::current().id(), target.connect_host.clone(), target.port);
    let trace_headers = collect_outbound_trace_headers();
    let payload_bytes = payload.map(bytes::Bytes::from);

    let build_req = |body_opt: Option<&bytes::Bytes>| -> Result<axum::http::Request<axum::body::Body>> {
        let mut b = axum::http::Request::builder()
            .method(method.clone())
            .uri(target.path_and_query.as_str())
            .header(axum::http::header::HOST, target.authority.as_str())
            .header("x-cluster-token", cluster_token);
        for (hk, hv) in &trace_headers { b = b.header(hk.as_str(), hv.as_str()); }
        let body = match body_opt {
            Some(bytes) => { b = b.header(axum::http::header::CONTENT_TYPE, "application/json"); axum::body::Body::from(bytes.clone()) }
            None => axum::body::Body::empty(),
        };
        b.body(body).map_err(|e| OrchError::internal(format!("failed to build worker RPC request: {e}")))
    };

    let (mut conn, from_pool) = acquire_http1_conn(&pool_key, &target, url, deadline, connect_timeout).await?;
    let req = build_req(payload_bytes.as_ref())?;
    let resp = if from_pool {
        match tokio::time::timeout_at(deadline, conn.sender.try_send_request(req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(mut try_err)) => {
                let retry_req = try_err.take_message().or_else(|| {
                    (try_err.error().is_closed() && method == axum::http::Method::GET)
                        .then(|| build_req(payload_bytes.as_ref()).ok()).flatten()
                });
                if let Some(retry) = retry_req {
                    shared_http1_pool().lock().unwrap_or_else(|e| e.into_inner()).purge_key(&pool_key);
                    conn = connect_fresh_http1_conn(&target, url, deadline, connect_timeout).await?;
                    send_http1_req(&mut conn, retry, deadline, url).await?
                } else {
                    return Err(OrchError::worker_unavailable(format!(
                        "worker RPC transport error calling {url}: {}", try_err.into_error()
                    )));
                }
            }
            Err(_) => return Err(OrchError::timeout(format!("worker RPC timed out calling {url}"))),
        }
    } else {
        send_http1_req(&mut conn, req, deadline, url).await?
    };

    let should_close = response_requests_close(&resp);
    let status = resp.status();
    let mut resp_body = resp.into_body();
    if !status.is_success() {
        let raw = read_err_body_bounded(&mut resp_body, deadline, MAX_WORKER_ERR_BODY_BYTES as usize).await;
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
            _ = &mut sleep_deadline => return Err(OrchError::timeout(format!("timed out reading response body from {url}"))),
            frame = poll_next_frame(&mut resp_body) => frame,
        };
        match frame_opt {
            Some(Ok(frame)) => if let Some(chunk) = frame.data_ref() {
                if raw.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(OrchError::internal(format!("HTTP response from {url} exceeded {MAX_WORKER_RPC_RESPONSE_BYTES}-byte limit")));
                }
                raw.extend_from_slice(chunk);
            },
            Some(Err(e)) => return Err(OrchError::outcome_unknown(format!("failed reading response body from {url}: {e}"))),
            None => break,
        }
    }

    drop(resp_body);
    if !should_close {
        conn.returned_at = Instant::now();
        shared_http1_pool().lock().unwrap_or_else(|e| e.into_inner()).put(pool_key, conn);
    }

    decode_json_body_bytes(&raw, url)
}

async fn read_err_body_bounded(
    resp_body: &mut hyper::body::Incoming, deadline: tokio::time::Instant, cap: usize,
) -> Vec<u8> {
    let mut raw = Vec::new();
    let _ = tokio::time::timeout_at(deadline, async {
        while let Some(Ok(frame)) = poll_next_frame(resp_body).await {
            if let Some(chunk) = frame.data_ref() {
                let remain = cap.saturating_sub(raw.len());
                if remain == 0 { break; }
                raw.extend_from_slice(&chunk[..chunk.len().min(remain)]);
            }
        }
    }).await;
    raw
}

async fn http_json_rpc<Resp: DeserializeOwned + Send + 'static>(
    method: &'static str, base_url: &str, path: &str,
    cluster_token: &str, payload: Option<String>, timeout_secs: u64,
) -> Result<Resp> {
    let clamped = timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    if is_plain_http(base_url) {
        let hyper_method = axum::http::Method::from_bytes(method.as_bytes())
            .map_err(|e| OrchError::internal(format!("invalid HTTP method '{method}': {e}")))?;
        return http_json_rpc_async(hyper_method, &url, path, cluster_token, payload, clamped).await;
    }
    let token = cluster_token.to_string();
    let trace_headers = collect_outbound_trace_headers();
    tokio::task::spawn_blocking(move || {
        let mut req = shared_rpc_agent().request(method, &url)
            .timeout(Duration::from_secs(clamped))
            .set("X-Cluster-Token", &token);
        for (hk, hv) in &trace_headers { req = req.set(hk, hv); }
        let res = match payload {
            Some(body) => req.set("Content-Type", "application/json").send_string(&body),
            None => req.call(),
        };
        decode_ureq_response(res, &url)
    }).await.map_err(|e| OrchError::internal(format!("worker RPC join error: {e}")))?
}

async fn http_post_json<Req: Serialize, Resp: DeserializeOwned + Send + 'static>(
    base_url: &str, path: &str, cluster_token: &str, body: &Req, timeout_secs: u64,
) -> Result<Resp> {
    http_json_rpc("POST", base_url, path, cluster_token, Some(serde_json::to_string(body)?), timeout_secs).await
}

async fn http_get_json<Resp: DeserializeOwned + Send + 'static>(
    base_url: &str, path: &str, cluster_token: &str, timeout_secs: u64,
) -> Result<Resp> {
    http_json_rpc("GET", base_url, path, cluster_token, None, timeout_secs).await
}

async fn poll_next_frame(
    body: &mut hyper::body::Incoming,
) -> Option<std::result::Result<hyper::body::Frame<bytes::Bytes>, hyper::Error>> {
    std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
}

// ---------------- Unified NDJSON Streaming (Exec & Session, HTTP/1.1 & HTTPS/TLS) ----------------

trait NdjsonStreamEvent: DeserializeOwned + Send + 'static {
    const PATH: &'static str;
    const LABEL: &'static str;
    const LINE_LIMIT_CODE: OrchErrorCode;
    const READ_ERR_CODE: OrchErrorCode;
    const CANCEL_ON_HEADER_WAIT: bool;

    fn err_event(code: OrchErrorCode, message: String) -> Self;
    fn is_terminal(&self) -> bool;
    fn started_exec_id(&self) -> Option<&str> { None }
}

impl NdjsonStreamEvent for ExecStreamEvent {
    const PATH: &'static str = "/internal/v1/exec/stream";
    const LABEL: &'static str = "worker stream";
    const LINE_LIMIT_CODE: OrchErrorCode = OrchErrorCode::Internal;
    const READ_ERR_CODE: OrchErrorCode = OrchErrorCode::WorkerUnavailable;
    const CANCEL_ON_HEADER_WAIT: bool = false;

    fn err_event(code: OrchErrorCode, message: String) -> Self {
        Self::Error { code: code.as_str().to_string(), message }
    }
    fn is_terminal(&self) -> bool { matches!(self, Self::Exit { .. } | Self::Error { .. }) }
    fn started_exec_id(&self) -> Option<&str> {
        if let Self::Started { exec_id, .. } = self { Some(exec_id.as_str()) } else { None }
    }
}

impl NdjsonStreamEvent for SessionStreamEvent {
    const PATH: &'static str = "/internal/v1/sessions/exec/stream";
    const LABEL: &'static str = "session stream";
    const LINE_LIMIT_CODE: OrchErrorCode = OrchErrorCode::UpstreamError;
    const READ_ERR_CODE: OrchErrorCode = OrchErrorCode::OutcomeUnknown;
    const CANCEL_ON_HEADER_WAIT: bool = true;

    fn err_event(code: OrchErrorCode, message: String) -> Self {
        Self::Error { code: code.as_str().to_string(), message }
    }
    fn is_terminal(&self) -> bool { matches!(self, Self::Exit { .. } | Self::Error { .. }) }
}

#[derive(Clone)]
enum StreamCancel {
    Exec { sandbox_id: String, lease_epoch: u64, exec_id: Option<String> },
    Session { sandbox_id: String, session_id: String, lease_epoch: u64 },
}

impl StreamCancel {
    fn set_exec_id(&mut self, id: Option<String>) {
        if let Self::Exec { exec_id, .. } = self { *exec_id = id; }
    }

    fn dispatch_payload(&self) -> Option<(&'static str, String)> {
        match self {
            Self::Exec { sandbox_id, lease_epoch, exec_id: Some(eid) } => {
                let req = WorkerKillExecRpcRequest { sandbox_id: sandbox_id.clone(), exec_id: eid.clone(), lease_epoch: *lease_epoch };
                serde_json::to_string(&req).ok().map(|b| ("/internal/v1/exec/kill", b))
            }
            Self::Exec { exec_id: None, .. } => None,
            Self::Session { sandbox_id, session_id, lease_epoch } => {
                let req = WorkerSessionControlRpcRequest { sandbox_id: sandbox_id.clone(), session_id: session_id.clone(), lease_epoch: *lease_epoch, require_keychain_isolated: false };
                serde_json::to_string(&req).ok().map(|b| ("/internal/v1/sessions/interrupt", b))
            }
        }
    }

    fn fire_sync(&self, rpc_base: &str, token: &str, trace_headers: &[(String, String)]) {
        if let Some((path, payload)) = self.dispatch_payload() {
            let url = format!("{}{}", rpc_base.trim_end_matches('/'), path);
            let mut req = shared_rpc_agent().post(&url)
                .timeout(Duration::from_secs(10))
                .set("Content-Type", "application/json")
                .set("X-Cluster-Token", token);
            for (hk, hv) in trace_headers { req = req.set(hk, hv); }
            let _ = req.send_string(&payload);
        }
    }

    fn fire_async(&mut self, rpc_base: &str, token: &str, trace_headers: &[(String, String)]) {
        let Some((path, payload)) = self.dispatch_payload() else { return };
        if let Self::Exec { exec_id, .. } = self { *exec_id = None; }
        let (base, tok, th) = (rpc_base.to_string(), token.to_string(), trace_headers.to_vec());
        if is_plain_http(&base) {
            tokio::spawn(async move {
                let _: Result<Value> = http_json_rpc("POST", &base, path, &tok, Some(payload), 5).await;
            });
        } else {
            tokio::task::spawn_blocking(move || {
                let url = format!("{}{}", base.trim_end_matches('/'), path);
                let mut req = shared_rpc_agent().post(&url)
                    .timeout(Duration::from_secs(10))
                    .set("Content-Type", "application/json")
                    .set("X-Cluster-Token", &tok);
                for (hk, hv) in &th { req = req.set(hk, hv); }
                let _ = req.send_string(&payload);
            });
        }
    }
}

struct NdjsonStreamFramer<T> {
    line_buf: Vec<u8>,
    _marker: std::marker::PhantomData<T>,
}

impl<T: DeserializeOwned> NdjsonStreamFramer<T> {
    fn new() -> Self { Self { line_buf: Vec::with_capacity(4096), _marker: std::marker::PhantomData } }

    fn parse_line_buf(&mut self) -> Option<T> {
        let parsed = std::str::from_utf8(&self.line_buf).ok().and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() { return None; }
            serde_json::from_str::<T>(trimmed)
                .inspect_err(|e| tracing::warn!(error = %e, "dropping malformed NDJSON worker stream frame"))
                .ok()
        });
        self.line_buf.clear();
        parsed
    }

    fn push_chunk(&mut self, mut slice: &[u8]) -> std::result::Result<Vec<T>, ()> {
        let mut out = Vec::new();
        while let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            if self.line_buf.len().saturating_add(nl) > MAX_STREAM_LINE_BYTES { return Err(()); }
            self.line_buf.extend_from_slice(&slice[..nl]);
            slice = &slice[nl + 1..];
            if let Some(ev) = self.parse_line_buf() { out.push(ev); }
        }
        if !slice.is_empty() {
            if self.line_buf.len().saturating_add(slice.len()) > MAX_STREAM_LINE_BYTES { return Err(()); }
            self.line_buf.extend_from_slice(slice);
        }
        Ok(out)
    }

    fn finish(&mut self) -> Option<T> { (!self.line_buf.is_empty()).then(|| self.parse_line_buf()).flatten() }
}

fn spawn_ndjson_stream<E: NdjsonStreamEvent>(
    rpc_base: String, token: String, body: String, stream_timeout_secs: u64,
    cancel: StreamCancel, tx: mpsc::Sender<E>,
) {
    if is_plain_http(&rpc_base) {
        spawn_async_http_ndjson_stream(rpc_base, token, body, stream_timeout_secs, cancel, tx);
    } else {
        spawn_tls_ureq_ndjson_stream(rpc_base, token, body, stream_timeout_secs, cancel, tx);
    }
}

fn spawn_async_http_ndjson_stream<E: NdjsonStreamEvent>(
    rpc_base: String, token: String, body: String, stream_timeout_secs: u64,
    mut cancel: StreamCancel, tx: mpsc::Sender<E>,
) {
    let trace_headers = collect_outbound_trace_headers();
    crate::telemetry::spawn_traced(async move {
        let url = format!("{}{}", rpc_base.trim_end_matches('/'), E::PATH);
        let target = match parse_http_target(&url, E::PATH) {
            Ok(t) => t,
            Err(e) => { let _ = tx.send(E::err_event(e.code, e.message)).await; return; }
        };
        let clamped_secs = stream_timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(clamped_secs);
        let sleep_deadline = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep_deadline);

        let tcp = tokio::select! {
            biased;
            _ = tx.closed() => return,
            res = tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect((target.connect_host.as_str(), target.port))) => match res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => { let _ = tx.send(E::err_event(OrchErrorCode::WorkerUnavailable, format!("{} connect failed for {url}: {e}", E::LABEL))).await; return; }
                Err(_) => { let _ = tx.send(E::err_event(OrchErrorCode::Timeout, format!("{} connect timed out for {url}", E::LABEL))).await; return; }
            }
        };
        let _ = tcp.set_nodelay(true);

        let (mut sender, conn) = tokio::select! {
            biased;
            _ = tx.closed() => return,
            _ = &mut sleep_deadline => { let _ = tx.send(E::err_event(OrchErrorCode::Timeout, format!("{} HTTP handshake timed out for {url}", E::LABEL))).await; return; }
            res = hyper::client::conn::http1::handshake(TokioIo::new(tcp)) => match res {
                Ok(pair) => pair,
                Err(e) => { let _ = tx.send(E::err_event(OrchErrorCode::WorkerUnavailable, format!("{} HTTP handshake failed for {url}: {e}", E::LABEL))).await; return; }
            }
        };
        let _conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move { let _ = conn.await; })));

        let mut b = axum::http::Request::builder()
            .method(axum::http::Method::POST).uri(target.path_and_query)
            .header(axum::http::header::HOST, target.authority)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header("x-cluster-token", token.as_str())
            .header(axum::http::header::CONNECTION, "close");
        for (hk, hv) in &trace_headers { b = b.header(hk.as_str(), hv.as_str()); }
        let req = match b.body(axum::body::Body::from(body)) {
            Ok(r) => r,
            Err(e) => { let _ = tx.send(E::err_event(OrchErrorCode::Internal, format!("failed to build {} request: {e}", E::LABEL))).await; return; }
        };

        let resp = tokio::select! {
            biased;
            _ = tx.closed() => {
                if E::CANCEL_ON_HEADER_WAIT { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                return;
            }
            _ = &mut sleep_deadline => {
                if E::CANCEL_ON_HEADER_WAIT { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(OrchErrorCode::Timeout, format!("{} timed out waiting for headers from {url}", E::LABEL)))).await;
                return;
            }
            res = sender.send_request(req) => match res {
                Ok(r) => r,
                Err(e) => {
                    let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(OrchErrorCode::WorkerUnavailable, format!("{} request error calling {url}: {e}", E::LABEL)))).await;
                    return;
                }
            }
        };

        let status = resp.status();
        let mut resp_body = resp.into_body();
        if !status.is_success() {
            let raw = read_err_body_bounded(&mut resp_body, deadline, MAX_WORKER_ERR_BODY_BYTES as usize).await;
            let err = decode_http_status_err(status.as_u16(), &raw, &url);
            let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(err.code, err.message))).await;
            return;
        }

        let mut framer = NdjsonStreamFramer::<E>::new();
        let mut saw_terminal = false;
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = tx.closed() => {
                    if !saw_terminal { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                    return;
                }
                _ = &mut sleep_deadline => {
                    if !saw_terminal {
                        cancel.fire_async(&rpc_base, &token, &trace_headers);
                        let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(OrchErrorCode::Timeout, format!("{} timed out after {stream_timeout_secs}s calling {url}", E::LABEL)))).await;
                    }
                    return;
                }
                frame = poll_next_frame(&mut resp_body) => frame,
            };
            match next_frame {
                Some(Ok(frame)) => {
                    let Some(chunk) = frame.data_ref() else { continue };
                    let events = match framer.push_chunk(chunk) {
                        Ok(evs) => evs,
                        Err(()) => {
                            if !saw_terminal { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                            let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(E::LINE_LIMIT_CODE, format!("{} line from {url} exceeded {MAX_STREAM_LINE_BYTES}-byte limit", E::LABEL)))).await;
                            return;
                        }
                    };
                    for ev in events {
                        if let Some(eid) = ev.started_exec_id() { cancel.set_exec_id(Some(eid.to_string())); }
                        if ev.is_terminal() { saw_terminal = true; cancel.set_exec_id(None); }
                        let send_res = tokio::select! {
                            biased;
                            _ = &mut sleep_deadline => {
                                if !saw_terminal { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                                return;
                            }
                            r = tx.send(ev) => r,
                        };
                        if send_res.is_err() {
                            if !saw_terminal { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    if !saw_terminal {
                        if E::CANCEL_ON_HEADER_WAIT { cancel.fire_async(&rpc_base, &token, &trace_headers); }
                        let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(E::READ_ERR_CODE, format!("{} read error from {url}: {e}", E::LABEL)))).await;
                    }
                    return;
                }
                None => break,
            }
        }
        if let Some(ev) = framer.finish() {
            if ev.is_terminal() { saw_terminal = true; }
            let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(ev)).await;
        }
        if !saw_terminal {
            let _ = tokio::time::timeout(Duration::from_secs(5), tx.send(E::err_event(E::READ_ERR_CODE, format!("{} from {url} ended unexpectedly before Exit event", E::LABEL)))).await;
        }
    });
}

fn spawn_tls_ureq_ndjson_stream<E: NdjsonStreamEvent>(
    rpc_base: String, token: String, body: String, stream_timeout_secs: u64,
    mut cancel: StreamCancel, tx: mpsc::Sender<E>,
) {
    let url = format!("{}{}", rpc_base.trim_end_matches('/'), E::PATH);
    let (exec_id_tx, mut exec_id_rx) = watch::channel::<Option<String>>(None);
    let (reader_done_tx, mut reader_done_rx) = oneshot::channel::<()>();
    let cancel_sent = Arc::new(AtomicBool::new(false));
    let disconnected = Arc::new(AtomicBool::new(false));
    let trace_headers = collect_outbound_trace_headers();

    // Watcher task fires cancel/interrupt immediately on receiver drop, even if TLS read() is blocked.
    {
        let (tx_w, sent_w, disc_w) = (tx.clone(), Arc::clone(&cancel_sent), Arc::clone(&disconnected));
        let (rpc_w, tok_w, trace_w, mut cancel_w) = (rpc_base.clone(), token.clone(), trace_headers.clone(), cancel.clone());
        tokio::spawn(async move {
            tokio::select! {
                _ = &mut reader_done_rx => return,
                _ = tx_w.closed() => {}
            }
            disc_w.store(true, Ordering::Release);
            if matches!(cancel_w, StreamCancel::Exec { .. }) {
                let mut target = exec_id_rx.borrow().clone();
                if target.is_none() {
                    let _ = tokio::time::timeout(Duration::from_secs(5), async {
                        loop {
                            tokio::select! {
                                _ = &mut reader_done_rx => break,
                                changed = exec_id_rx.changed() => {
                                    if changed.is_err() { break; }
                                    if let Some(eid) = exec_id_rx.borrow().clone() { target = Some(eid); break; }
                                }
                            }
                        }
                    }).await;
                }
                cancel_w.set_exec_id(target);
            }
            if cancel_w.dispatch_payload().is_some() && !sent_w.swap(true, Ordering::AcqRel) {
                let _ = tokio::task::spawn_blocking(move || cancel_w.fire_sync(&rpc_w, &tok_w, &trace_w)).await;
            }
        });
    }

    let rt = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let _reader_done_guard = reader_done_tx;
        let clamped_secs = stream_timeout_secs.clamp(1, MAX_RPC_TIMEOUT_SECS);
        let mut req = shared_rpc_agent().post(&url)
            .timeout(Duration::from_secs(clamped_secs))
            .set("Content-Type", "application/json")
            .set("X-Cluster-Token", &token);
        for (hk, hv) in &trace_headers { req = req.set(hk, hv); }

        let fire_once = |c: &StreamCancel| {
            if !cancel_sent.swap(true, Ordering::AcqRel) { c.fire_sync(&rpc_base, &token, &trace_headers); }
        };
        let send_bounded = |ev: E, wait: Duration| -> bool {
            matches!(rt.block_on(tokio::time::timeout(wait, tx.send(ev))), Ok(Ok(())))
        };

        match req.send_string(&body) {
            Ok(r) if (300..400).contains(&r.status()) => {
                if !disconnected.load(Ordering::Acquire) {
                    let _ = send_bounded(
                        E::err_event(
                            OrchErrorCode::UpstreamError,
                            format!("{} {url} returned HTTP {} redirect; redirects are disabled", E::LABEL, r.status()),
                        ),
                        Duration::from_secs(5),
                    );
                }
            }
            Ok(r) => {
                let mut reader = r.into_reader();
                let mut buf = [0u8; 8192];
                let mut framer = NdjsonStreamFramer::<E>::new();
                let mut saw_terminal = false;
                'read: loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let events = match framer.push_chunk(&buf[..n]) {
                                Ok(evs) => evs,
                                Err(()) => {
                                    if !saw_terminal { fire_once(&cancel); }
                                    if !disconnected.load(Ordering::Acquire) {
                                        let _ = send_bounded(E::err_event(E::LINE_LIMIT_CODE, format!("{} line from {url} exceeded {MAX_STREAM_LINE_BYTES}-byte limit", E::LABEL)), Duration::from_secs(5));
                                    }
                                    saw_terminal = true;
                                    break 'read;
                                }
                            };
                            for ev in events {
                                if let Some(eid) = ev.started_exec_id() {
                                    cancel.set_exec_id(Some(eid.to_string()));
                                    let _ = exec_id_tx.send(Some(eid.to_string()));
                                    if disconnected.load(Ordering::Acquire) { fire_once(&cancel); break 'read; }
                                }
                                if ev.is_terminal() {
                                    saw_terminal = true;
                                    cancel.set_exec_id(None);
                                    cancel_sent.store(true, Ordering::Release);
                                    let _ = exec_id_tx.send(None);
                                }
                                if !send_bounded(ev, Duration::from_secs(30)) {
                                    if !saw_terminal { fire_once(&cancel); }
                                    break 'read;
                                }
                            }
                        }
                        Err(io_err) => {
                            let timed_out = is_io_timeout(&io_err);
                            if (timed_out || E::CANCEL_ON_HEADER_WAIT) && !saw_terminal { fire_once(&cancel); }
                            if !disconnected.load(Ordering::Acquire) {
                                let code = if timed_out { OrchErrorCode::Timeout } else { E::READ_ERR_CODE };
                                let _ = send_bounded(E::err_event(code, format!("{} read error from {url}: {io_err}", E::LABEL)), Duration::from_secs(5));
                            }
                            saw_terminal = true;
                            break 'read;
                        }
                    }
                }
                if !disconnected.load(Ordering::Acquire) && let Some(ev) = framer.finish() {
                    if ev.is_terminal() { saw_terminal = true; }
                    let _ = send_bounded(ev, Duration::from_secs(5));
                }
                if !saw_terminal && !disconnected.load(Ordering::Acquire) {
                    let _ = send_bounded(E::err_event(E::READ_ERR_CODE, format!("{} from {url} ended unexpectedly before Exit event", E::LABEL)), Duration::from_secs(5));
                }
            }
            Err(e) => {
                let d = decode_ureq_err(e, &url);
                let _ = send_bounded(E::err_event(d.code, d.message), Duration::from_secs(5));
            }
        }
    });
}

fn decode_json_body_bytes<Resp: DeserializeOwned>(raw: &[u8], url: &str) -> Result<Resp> {
    serde_json::from_slice(raw).map_err(|e| {
        OrchError::outcome_unknown(format!("invalid worker response JSON from {url}: {e}"))
    })
}

fn decode_ureq_response<Resp: DeserializeOwned>(
    res: std::result::Result<ureq::Response, ureq::Error>, url: &str,
) -> Result<Resp> {
    match res {
        Ok(resp) => {
            if (300..400).contains(&resp.status()) {
                return Err(OrchError::new(
                    OrchErrorCode::UpstreamError,
                    format!("worker RPC {url} returned HTTP {} redirect; redirects are disabled", resp.status()),
                ));
            }
            let bytes = read_ureq_body_bounded(resp, MAX_WORKER_RPC_RESPONSE_BYTES, url)?;
            decode_json_body_bytes(&bytes, url)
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
        400 => OrchErrorCode::BadRequest, 401 => OrchErrorCode::Unauthorized,
        403 => OrchErrorCode::Forbidden, 404 => OrchErrorCode::NotFound,
        409 => OrchErrorCode::Conflict, 429 => OrchErrorCode::TooManyRequests,
        502 => OrchErrorCode::OutcomeUnknown, 503 => OrchErrorCode::WorkerUnavailable,
        504 => OrchErrorCode::Timeout, _ => OrchErrorCode::Internal,
    };
    OrchError::new(code, format!("worker RPC {url} returned HTTP {status}: {text}"))
}

fn is_ureq_transport_timeout(t: &ureq::Transport) -> bool {
    std::error::Error::source(t)
        .and_then(|s| s.downcast_ref::<std::io::Error>())
        .is_some_and(is_io_timeout)
        || t.message().is_some_and(|m| m.to_ascii_lowercase().contains("timed out"))
}

fn decode_ureq_err(err: ureq::Error, url: &str) -> OrchError {
    match err {
        ureq::Error::Status(status, resp) => {
            let mut raw = Vec::new();
            let _ = resp.into_reader().take(MAX_WORKER_ERR_BODY_BYTES).read_to_end(&mut raw);
            decode_http_status_err(status, &raw, url)
        }
        ureq::Error::Transport(t) => if is_ureq_transport_timeout(&t) {
            OrchError::timeout(format!("worker RPC timed out calling {url}: {t}"))
        } else {
            OrchError::worker_unavailable(format!("worker RPC transport error calling {url}: {t}"))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ExecRequest;
    use std::collections::BTreeMap;

    fn sample_exec_req(sbx: &str, rsbx: &str, cmd: &[&str], timeout_ms: u64) -> WorkerExecRpcRequest {
        WorkerExecRpcRequest {
            sandbox_id: sbx.to_string(), rsandbox_id: rsbx.to_string(), lease_epoch: 1,
            exec: ExecRequest {
                command: cmd.iter().map(|s| s.to_string()).collect(), workdir: "/workspace".to_string(),
                env: BTreeMap::new(), stdin: None, timeout_ms: Some(timeout_ms),
                max_output_bytes: None, auto_wake: false, extra_mounts: Vec::new(), keychain_keys: None,
            },
            kek_b64: None, display_command: None, resolved_keychain_values: None,
        }
    }

    #[tokio::test]
    async fn test_pass3_http_exec_stream_eof_no_deadlock_truncated_err_and_large_rpc() {
        use axum::{Router, routing::post};
        use tokio::net::TcpListener;

        let large_text = "A".repeat(12 * 1024 * 1024);
        let large_clone = large_text.clone();
        let app = Router::new()
            .route("/internal/v1/exec/stream", post(|axum::Json(req): axum::Json<WorkerExecRpcRequest>| async move {
                if req.exec.command.first().map(String::as_str) == Some("truncate") {
                    let line = serde_json::to_string(&ExecStreamEvent::Started {
                        exec_id: "ex-trunc".into(), sandbox_id: "sbx_1".into(), node_id: "n1".into(), lease_epoch: 1,
                    }).unwrap();
                    format!("{line}\n")
                } else {
                    let e1 = serde_json::to_string(&ExecStreamEvent::Started { exec_id: "ex-ok".into(), sandbox_id: "sbx_1".into(), node_id: "n1".into(), lease_epoch: 1 }).unwrap();
                    let e2 = serde_json::to_string(&ExecStreamEvent::Stdout { data: "hello-stream\n".into() }).unwrap();
                    let e3 = serde_json::to_string(&ExecStreamEvent::Exit {
                        exec_id: "ex-ok".into(), exit_code: Some(0), signal: None, duration_ms: 5,
                        timed_out: false, oom_killed: false, sync_revision: Some(3), resource_usage: None,
                    }).unwrap();
                    format!("{e1}\n{e2}\n{e3}\n")
                }
            }))
            .route("/internal/v1/fs", post(move || {
                let body = large_clone.clone();
                async move { axum::Json(serde_json::json!({ "content": body })) }
            }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });
        let transport = WorkerTransport::Http { rpc_url: format!("http://{addr}"), cluster_token: "test-tok".into() };

        let mut rx = transport.exec_stream(sample_exec_req("sbx_1", "rsbx_1", &["ok"], 5000)).await.unwrap();
        let events = tokio::time::timeout(Duration::from_secs(5), async move {
            let mut out = Vec::new();
            while let Some(ev) = rx.recv().await { out.push(ev); }
            out
        }).await.expect("HTTP exec_stream must terminate with EOF promptly (no deadlock)");
        assert_eq!(events.len(), 3);
        assert!(matches!(events.last(), Some(ExecStreamEvent::Exit { exit_code: Some(0), .. })));

        let mut rx_trunc = transport.exec_stream(sample_exec_req("sbx_1", "rsbx_1", &["truncate"], 5000)).await.unwrap();
        let trunc_events = tokio::time::timeout(Duration::from_secs(5), async move {
            let mut out = Vec::new();
            while let Some(ev) = rx_trunc.recv().await { out.push(ev); }
            out
        }).await.expect("truncated exec_stream must also reach EOF promptly");
        assert!(matches!(trunc_events.last(), Some(ExecStreamEvent::Error { .. })), "expected synthetic Error on truncated stream, got {trunc_events:?}");

        let fs_val = transport.fs_op(WorkerFsRpcRequest {
            sandbox_id: "sbx_1".into(), rsandbox_id: "rsbx_1".into(), lease_epoch: 1,
            op: "read".into(), path: "/workspace/big.txt".into(), max_bytes: 16 * 1024 * 1024,
            ..Default::default()
        }).await.unwrap();
        assert_eq!(fs_val["content"].as_str().unwrap().len(), 12 * 1024 * 1024);
        srv.abort();
    }

    #[tokio::test]
    async fn test_pass4_http_timeout_maps_to_timeout_and_stream_cancel() {
        use axum::{Router, body::Body, routing::post};
        use tokio::net::TcpListener;

        let kill_hit = Arc::new(AtomicBool::new(false));
        let kill_hit_srv = Arc::clone(&kill_hit);
        let app = Router::new()
            .route("/internal/v1/slow", post(|| async {
                tokio::time::sleep(Duration::from_secs(3)).await;
                axum::Json(serde_json::json!({ "ok": true }))
            }))
            .route("/internal/v1/exec/stream", post(|| async {
                let (tx, rx) = mpsc::channel::<std::result::Result<bytes::Bytes, std::io::Error>>(4);
                tokio::spawn(async move {
                    let started = serde_json::to_string(&ExecStreamEvent::Started {
                        exec_id: "ex-cancel-p4".into(), sandbox_id: "sbx_p4".into(), node_id: "n1".into(), lease_epoch: 1,
                    }).unwrap();
                    let _ = tx.send(Ok(bytes::Bytes::from(format!("{started}\n")))).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                });
                Body::from_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            }))
            .route("/internal/v1/exec/kill", post(move |axum::Json(req): axum::Json<WorkerKillExecRpcRequest>| {
                let flag = Arc::clone(&kill_hit_srv);
                async move {
                    if req.exec_id == "ex-cancel-p4" { flag.store(true, Ordering::Release); }
                    axum::Json(serde_json::json!({ "killed": true }))
                }
            }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let err = http_post_json::<_, Value>(&base_url, "/internal/v1/slow", "tok", &serde_json::json!({}), 1).await.unwrap_err();
        assert_eq!(err.code, OrchErrorCode::Timeout, "RPC read timeout must map to Timeout, got {err:?}");

        let transport = WorkerTransport::Http { rpc_url: base_url, cluster_token: "tok".into() };
        let mut rx = transport.exec_stream(sample_exec_req("sbx_p4", "rsbx_p4", &["sleep", "30"], 30_000)).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await.unwrap().unwrap();
        assert!(matches!(first, ExecStreamEvent::Started { .. }));
        drop(rx);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !kill_hit.load(Ordering::Acquire) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(kill_hit.load(Ordering::Acquire), "dropping async Hyper exec_stream receiver must dispatch kill_exec RPC");
        srv.abort();
    }

    #[tokio::test]
    async fn test_pass6_http1_keepalive_pool_reuses_tcp_and_exit_no_spurious_kill() {
        use axum::{Router, routing::{get, post}};
        use hyper::server::conn::http1;
        use hyper_util::service::TowerToHyperService;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let accepted_conns = Arc::new(AtomicUsize::new(0));
        let kill_hits = Arc::new(AtomicUsize::new(0));
        let kill_hits_srv = Arc::clone(&kill_hits);
        let app = Router::new()
            .route("/internal/v1/execs/{sandbox_id}", get(|| async { axum::Json(serde_json::json!([])) }))
            .route("/internal/v1/exec/stream", post(|| async {
                let e1 = serde_json::to_string(&ExecStreamEvent::Started { exec_id: "ex-norm-p6".into(), sandbox_id: "sbx_p6".into(), node_id: "n1".into(), lease_epoch: 1 }).unwrap();
                let e2 = serde_json::to_string(&ExecStreamEvent::Exit {
                    exec_id: "ex-norm-p6".into(), exit_code: Some(0), signal: None, duration_ms: 1,
                    timed_out: false, oom_killed: false, sync_revision: None, resource_usage: None,
                }).unwrap();
                format!("{e1}\n{e2}\n")
            }))
            .route("/internal/v1/exec/kill", post(move || {
                let hits = Arc::clone(&kill_hits_srv);
                async move { hits.fetch_add(1, Ordering::AcqRel); axum::Json(serde_json::json!({ "killed": true })) }
            }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted_srv = Arc::clone(&accepted_conns);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                accepted_srv.fetch_add(1, Ordering::AcqRel);
                let svc = TowerToHyperService::new(app.clone());
                tokio::spawn(async move { let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await; });
            }
        });

        let transport = WorkerTransport::Http { rpc_url: format!("http://{addr}"), cluster_token: "tok".into() };
        for _ in 0..5 { assert!(transport.list_execs("sbx_p6", None).await.unwrap().is_empty()); }
        assert_eq!(accepted_conns.load(Ordering::Acquire), 1, "expected HTTP/1.1 Keep-Alive pool to reuse 1 TCP connection across 5 unary RPCs");

        let mut rx = transport.exec_stream(sample_exec_req("sbx_p6", "rsbx_p6", &["true"], 5000)).await.unwrap();
        while let Some(ev) = rx.recv().await {
            if matches!(ev, ExecStreamEvent::Exit { .. }) { break; }
        }
        drop(rx);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(kill_hits.load(Ordering::Acquire), 0, "normal Exit must clear local_exec_id and never dispatch a spurious kill_exec RPC");
        srv.abort();
    }

    #[tokio::test]
    async fn test_pass7_http1_pool_stale_retry_dials_fresh_and_timeout_clamp_no_panic() {
        use axum::{Router, routing::post};
        use hyper::server::conn::http1;
        use hyper_util::service::TowerToHyperService;
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let ok_hits = Arc::new(AtomicUsize::new(0));
        let ok_hits_srv = Arc::clone(&ok_hits);
        let app = Router::new().route("/internal/v1/exec", post(move || {
            let hits = Arc::clone(&ok_hits_srv);
            async move {
                hits.fetch_add(1, Ordering::AcqRel);
                axum::Json(ExecResponse {
                    sandbox_id: "sbx_p7".into(), exec_id: "ex_p7".into(), node_id: "n_p7".into(), lease_epoch: 1,
                    exit_code: Some(0), signal: None, timed_out: false, oom_killed: false, duration_ms: 1,
                    stdout: "ok".into(), stderr: String::new(), stdout_truncated: false, stderr_truncated: false,
                    sync_revision: None, resource_usage: None,
                })
            }
        }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let svc = TowerToHyperService::new(app.clone());
                tokio::spawn(async move { let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), svc).await; });
            }
        });

        let pool_key: Http1PoolKey = (tokio::runtime::Handle::current().id(), addr.ip().to_string(), addr.port());
        for _ in 0..2 {
            let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead_listener.local_addr().unwrap();
            let accept_and_drop = tokio::spawn(async move { let (s, _) = dead_listener.accept().await.unwrap(); drop(s); });
            let tcp = tokio::net::TcpStream::connect(dead_addr).await.unwrap();
            let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
            let conn_guard = AbortHandleOnDrop(Some(tokio::spawn(async move { let _ = conn.await; })));
            accept_and_drop.await.unwrap();
            shared_http1_pool().lock().unwrap_or_else(|e| e.into_inner()).put(
                pool_key.clone(), PooledHttp1Conn { sender, conn_guard, returned_at: Instant::now() },
            );
        }

        let transport = WorkerTransport::Http { rpc_url: format!("http://{addr}"), cluster_token: "tok".into() };
        let mut req = sample_exec_req("sbx_p7", "rsbx_p7", &["true"], u64::MAX);
        req.exec.max_output_bytes = Some(1024 * 1024);
        let resp = transport.exec(req).await.expect("stale pooled retry must purge bucket and dial fresh TCP connection");
        assert_eq!(resp.stdout, "ok");
        assert_eq!(ok_hits.load(Ordering::Acquire), 1);
        srv.abort();
    }
}
