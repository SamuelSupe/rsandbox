use crate::controller::ControllerEngine;
use crate::error::{FALLBACK_SAFE_PRE_EXEC, HEADER_FALLBACK_SAFE, OrchError, PreExecFallbackSafe, Result};
use crate::mcp;
use crate::model::{
    AuditListQuery, AuditOutcome, AuthMeResponse, AuthMethod, AuthUserInfo, ConsoleRole,
    CreateSandboxRequest, CreateSessionRequest, DbExecRequest, DbQueryRequest,
    DbSchemaRequest, ExecRequest, ForkSandboxRequest, FsDownloadRequest, FsGlobRequest, FsGrepRequest, FsMkdirRequest,
    FsPatchRequest, FsPathRequest, FsReadRequest, FsWriteRequest, KeychainSetRequest,
    LeaseTicketRequest, LogoutResponse, MigrateSandboxRequest, NetEventsQuery, PtyTicketRequest, PtyWsQuery,
    PullImageRequest, SandboxProfile, SandboxType, ServiceLogsQuery, SessionExecRequest,
    ShutdownSandboxRequest, SnapshotCreateRequest, SnapshotOpQuery, StartSandboxRequest,
    StartServiceRequest, UiBootstrapResponse, UpdateSandboxRequest, WorkerCheckpointRpcRequest,
    WorkerDbRpcRequest, WorkerExecRpcRequest, WorkerForkRpcRequest, WorkerFsDownloadRpcRequest, WorkerFsRpcRequest,
    WorkerHeartbeatRequest, WorkerKeychainRpcRequest, WorkerKillExecRpcRequest,
    WorkerNetEventsRpcRequest, WorkerRegisterRequest, WorkerServiceListRpcRequest,
    WorkerServiceLogsRpcRequest, WorkerServiceStartRpcRequest, WorkerServiceStopRpcRequest,
    WorkerSessionControlRpcRequest, WorkerSessionCreateRpcRequest, WorkerSessionExecRpcRequest,
    WorkerSessionListRpcRequest, WorkerShutdownRpcRequest, WorkerSnapshotRpcRequest,
    WorkerWakeRequest, validate_fs_path, validate_fs_read_max_bytes,
};
use crate::oidc::{
    OIDC_CALLBACK_PATH, OIDC_LOGIN_PATH, OidcCallbackErrorCode, extract_origin_authority,
    is_loopback_authority, validate_same_origin_headers,
};
use crate::pty;
use crate::telemetry::RequestAuthContext;
use crate::ticket::{LeaseTicketClaims, TicketSigner};
use crate::ui;
use crate::worker::WorkerEngine;
use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{DefaultBodyLimit, FromRequestParts, MatchedPath, Path as AxumPath, Query, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use hyper::body::Body as _;
use rsandbox::storage::sqlite::{DEFAULT_SQLITE_DB_PATH, SqlitePayload};
use rsandbox::telemetry::{HEADER_REQUEST_ID, sanitize_or_generate_request_id, set_span_parent_from_http};
use serde::Deserialize;
use serde_json::{Value, json};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tracing::Instrument;

const CTRL_BODY_LIMIT: usize = 2 * 1024 * 1024;
const FS_WRITE_BODY_LIMIT: usize = 24 * 1024 * 1024;
const KEYCHAIN_BODY_LIMIT: usize = 512 * 1024;
const CTRL_BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const LARGE_BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_IDEMPOTENCY_KEY_BYTES: usize = 256;

#[derive(Clone)]
pub struct WorkerAppState {
    pub worker: Arc<WorkerEngine>,
    pub cluster_token: String,
    pub ticket_signer: TicketSigner,
    pub shutdown_rx: watch::Receiver<bool>,
}

#[derive(Debug, Clone)]
pub struct ControllerRouterOptions {
    pub expose_mcp: bool,
    pub ui_enabled: bool,
    pub ui_dir: Option<PathBuf>,
}

impl Default for ControllerRouterOptions {
    fn default() -> Self { Self { expose_mcp: true, ui_enabled: true, ui_dir: None } }
}

#[derive(Clone)]
struct UiBootstrapState { ctrl: Arc<ControllerEngine>, expose_mcp: bool }

pub fn build_controller_router(ctrl: Arc<ControllerEngine>) -> Router {
    build_controller_router_with_options(ctrl, ControllerRouterOptions::default())
}

pub fn build_controller_router_with_mcp(ctrl: Arc<ControllerEngine>, expose_mcp: bool) -> Router {
    build_controller_router_with_options(ctrl, ControllerRouterOptions { expose_mcp, ..Default::default() })
}

pub fn build_controller_router_with_options(ctrl: Arc<ControllerEngine>, opts: ControllerRouterOptions) -> Router {
    let public = Router::new()
        .route("/v1/healthz", get(ctrl_healthz))
        .route("/v1/readyz", get(ctrl_readyz))
        .route(OIDC_LOGIN_PATH, get(ctrl_oidc_login))
        .route(OIDC_CALLBACK_PATH, get(ctrl_oidc_callback))
        .route("/v1/auth/me", get(ctrl_auth_me))
        .route("/v1/auth/logout", post(ctrl_auth_logout))
        .with_state(Arc::clone(&ctrl));

    let ui_bootstrap = Router::new()
        .route("/v1/ui/bootstrap", get(ctrl_ui_bootstrap))
        .with_state(UiBootstrapState { ctrl: Arc::clone(&ctrl), expose_mcp: opts.expose_mcp });

    let api_routes = Router::new()
        .route("/v1/metrics", get(ctrl_metrics))
        .route("/metrics", get(ctrl_prometheus_metrics))
        .route("/v1/audit", get(ctrl_list_audit))
        .route("/v1/images", get(ctrl_list_images))
        .route("/v1/images/pull", post(ctrl_pull_image))
        .route("/v1/images/pull/stream", post(ctrl_pull_image_stream))
        .route("/v1/images/{name}", delete(ctrl_delete_image))
        .route("/v1/profiles", post(ctrl_upsert_profile).get(ctrl_list_profiles))
        .route("/v1/profiles/{name}", get(ctrl_get_profile).delete(ctrl_delete_profile))
        .route("/v1/types", post(ctrl_upsert_type).get(ctrl_list_types))
        .route("/v1/types/presets", get(ctrl_list_type_presets))
        .route("/v1/types/{name}", get(ctrl_get_type).delete(ctrl_delete_type))
        .route("/v1/sandboxes", post(ctrl_create_sandbox).get(ctrl_list_sandboxes))
        .route("/v1/sandboxes/{id}", get(ctrl_get_sandbox).patch(ctrl_update_sandbox).delete(ctrl_delete_sandbox))
        .route("/v1/sandboxes/{id}/start", post(ctrl_start_sandbox))
        .route("/v1/sandboxes/{id}/wake", post(ctrl_start_sandbox))
        .route("/v1/sandboxes/{id}/exec", post(ctrl_exec_sandbox))
        .route("/v1/sandboxes/{id}/exec/stream", post(ctrl_exec_stream))
        .route("/v1/sandboxes/{id}/execs", get(ctrl_list_execs))
        .route("/v1/sandboxes/{id}/execs/{exec_id}/kill", post(ctrl_kill_exec))
        .route("/v1/sandboxes/{id}/fs/read", post(ctrl_fs_read))
        .route("/v1/sandboxes/{id}/fs/download", post(ctrl_fs_download))
        .route("/v1/sandboxes/{id}/fs/write", post(ctrl_fs_write).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)))
        .route("/v1/sandboxes/{id}/fs/list", post(ctrl_fs_list))
        .route("/v1/sandboxes/{id}/fs/delete", post(ctrl_fs_delete))
        .route("/v1/sandboxes/{id}/fs/mkdir", post(ctrl_fs_mkdir))
        .route("/v1/sandboxes/{id}/fs/patch", post(ctrl_fs_patch).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)))
        .route("/v1/sandboxes/{id}/fs/glob", post(ctrl_fs_glob))
        .route("/v1/sandboxes/{id}/fs/grep", post(ctrl_fs_grep))
        .route("/v1/sandboxes/{id}/fork", post(ctrl_fork_sandbox))
        .route("/v1/sandboxes/{id}/sessions", post(ctrl_session_create).get(ctrl_session_list))
        .route("/v1/sandboxes/{id}/sessions/{session_id}/exec", post(ctrl_session_exec))
        .route("/v1/sandboxes/{id}/sessions/{session_id}/exec/stream", post(ctrl_session_exec_stream))
        .route("/v1/sandboxes/{id}/sessions/{session_id}/interrupt", post(ctrl_session_interrupt))
        .route("/v1/sandboxes/{id}/sessions/{session_id}", delete(ctrl_session_close))
        .route("/v1/sandboxes/{id}/services", post(ctrl_service_start).get(ctrl_service_list))
        .route("/v1/sandboxes/{id}/services/{name}/logs", get(ctrl_service_logs))
        .route("/v1/sandboxes/{id}/services/{name}", delete(ctrl_service_stop))
        .route("/v1/sandboxes/{id}/snapshots", get(ctrl_snapshot_list).post(ctrl_snapshot_create))
        .route("/v1/sandboxes/{id}/snapshots/{snap_name}/restore", post(ctrl_snapshot_restore))
        .route("/v1/sandboxes/{id}/snapshots/{snap_name}", delete(ctrl_snapshot_delete))
        .route("/v1/sandboxes/{id}/net-events", get(ctrl_net_events_list))
        .route("/v1/sandboxes/{id}/pty/ticket", post(ctrl_pty_ticket))
        .route("/v1/sandboxes/{id}/db/query", post(ctrl_db_query))
        .route("/v1/sandboxes/{id}/db/exec", post(ctrl_db_exec))
        .route("/v1/sandboxes/{id}/db/schema", post(ctrl_db_schema))
        .route("/v1/sandboxes/{id}/keychain", get(ctrl_keychain_list))
        .route("/v1/sandboxes/{id}/keychain/{*key}", get(ctrl_keychain_get).put(ctrl_keychain_set).delete(ctrl_keychain_delete).layer(DefaultBodyLimit::max(KEYCHAIN_BODY_LIMIT)))
        .route("/v1/sandboxes/{id}/checkpoint", post(ctrl_checkpoint))
        .route("/v1/sandboxes/{id}/lease-ticket", post(ctrl_lease_ticket))
        .route("/v1/sandboxes/{id}/shutdown", post(ctrl_shutdown))
        .route("/v1/sandboxes/{id}/migrate", post(ctrl_migrate))
        .route("/v1/nodes", get(ctrl_list_nodes))
        .route("/v1/nodes/{id}/drain", post(ctrl_drain_node))
        .route("/v1/nodes/{id}/uncordon", post(ctrl_uncordon_node))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn_with_state(Arc::clone(&ctrl), require_api_auth))
        .with_state(Arc::clone(&ctrl));

    let cluster_routes = Router::new()
        .route("/internal/v1/nodes/register", post(ctrl_register_node))
        .route("/internal/v2/nodes/register", post(ctrl_register_node))
        .route("/internal/v1/nodes/heartbeat", post(ctrl_heartbeat_node))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn_with_state(ctrl.cfg.cluster_token.clone(), require_cluster_auth))
        .with_state(Arc::clone(&ctrl));

    let pty_ws_routes = Router::new()
        .route("/v1/sandboxes/{id}/pty", get(ctrl_pty_ws))
        .with_state(Arc::clone(&ctrl));

    let mut router = public.merge(ui_bootstrap).merge(api_routes).merge(pty_ws_routes).merge(cluster_routes);

    if opts.expose_mcp {
        let mcp_routes = Router::new()
            .route("/mcp", post(ctrl_mcp_post).get(ctrl_mcp_sse).delete(ctrl_mcp_delete))
            .route("/mcp/sandboxes/{sandbox_id}", post(ctrl_mcp_sandbox_post).get(ctrl_mcp_sandbox_sse).delete(ctrl_mcp_sandbox_delete))
            .layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT))
            .route_layer(middleware::from_fn_with_state(Arc::clone(&ctrl), require_mcp_auth))
            .with_state(Arc::clone(&ctrl));
        router = router.merge(mcp_routes);
    }

    if let Some(lw) = ctrl.local_worker() {
        let ws = WorkerAppState {
            worker: Arc::clone(lw),
            cluster_token: ctrl.cfg.cluster_token.clone(),
            ticket_signer: ctrl.ticket_signer.clone(),
            shutdown_rx: ctrl.subscribe_shutdown(),
        };
        router = router.merge(build_direct_worker_data_routes(ws));
    }

    if opts.ui_enabled { router = router.merge(ui::build_ui_router(opts.ui_dir)); }

    router
        .route_layer(middleware::from_fn_with_state(ctrl, audit_access_denial))
        .route_layer(middleware::from_fn(capture_matched_route))
        .layer(middleware::from_fn(|req, next| observe_http_inner("controller", req, next)))
        .layer(middleware::from_fn(apply_request_body_timeout))
}

pub fn build_worker_router(worker: Arc<WorkerEngine>, cluster_token: String, ticket_signer: TicketSigner) -> Router {
    static NEVER_SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
    let shutdown_rx = NEVER_SHUTDOWN_TX.get_or_init(|| watch::channel(false).0).subscribe();
    build_worker_router_with_shutdown(worker, cluster_token, ticket_signer, shutdown_rx)
}

pub fn build_worker_router_with_shutdown(
    worker: Arc<WorkerEngine>, cluster_token: String, ticket_signer: TicketSigner, shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let st = WorkerAppState { worker, cluster_token, ticket_signer, shutdown_rx };
    let public = Router::new().route("/internal/v1/healthz", get(wk_healthz)).with_state(st.clone());

    let internal = Router::new()
        .route("/metrics", get(wk_prometheus_metrics))
        .route("/internal/v2/wake", post(wk_internal_wake))
        .route("/internal/v1/fork", post(wk_internal_fork))
        .route("/internal/v1/exec", post(wk_internal_exec))
        .route("/internal/v1/exec/stream", post(wk_internal_exec_stream))
        .route("/internal/v1/execs/{sandbox_id}", get(wk_internal_list_execs))
        .route("/internal/v1/exec/kill", post(wk_internal_kill_exec))
        .route("/internal/v1/fs", post(wk_internal_fs).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)))
        .route("/internal/v1/fs/download", post(wk_internal_fs_download))
        .route("/internal/v1/db", post(wk_internal_db))
        .route("/internal/v1/keychain", post(wk_internal_keychain).layer(DefaultBodyLimit::max(KEYCHAIN_BODY_LIMIT)))
        .route("/internal/v1/snapshot", post(wk_internal_snapshot))
        .route("/internal/v1/net-events", post(wk_internal_net_events))
        .route("/internal/v1/sessions/create", post(wk_internal_session_create))
        .route("/internal/v1/sessions/list", post(wk_internal_session_list))
        .route("/internal/v1/sessions/exec", post(wk_internal_session_exec))
        .route("/internal/v1/sessions/exec/stream", post(wk_internal_session_exec_stream))
        .route("/internal/v1/sessions/interrupt", post(wk_internal_session_interrupt))
        .route("/internal/v1/sessions/close", post(wk_internal_session_close))
        .route("/internal/v1/services/start", post(wk_internal_service_start))
        .route("/internal/v1/services/list", post(wk_internal_service_list))
        .route("/internal/v1/services/logs", post(wk_internal_service_logs))
        .route("/internal/v1/services/stop", post(wk_internal_service_stop))
        .route("/internal/v1/checkpoint", post(wk_internal_checkpoint))
        .route("/internal/v1/shutdown", post(wk_internal_shutdown))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn_with_state(st.cluster_token.clone(), require_cluster_auth))
        .with_state(st.clone());

    public.merge(internal).merge(build_direct_worker_data_routes(st))
        .route_layer(middleware::from_fn(capture_matched_route))
        .layer(middleware::from_fn(|req, next| observe_http_inner("worker", req, next)))
        .layer(middleware::from_fn(apply_request_body_timeout))
}

fn build_direct_worker_data_routes(st: WorkerAppState) -> Router {
    Router::new()
        .route("/worker/v1/sandboxes/{id}/exec", post(wk_direct_exec))
        .route("/worker/v1/sandboxes/{id}/exec/stream", post(wk_direct_exec_stream))
        .route("/worker/v1/sandboxes/{id}/execs", get(wk_direct_list_execs))
        .route("/worker/v1/sandboxes/{id}/execs/{exec_id}/kill", post(wk_direct_kill_exec))
        .route("/worker/v1/sandboxes/{id}/fs/read", post(wk_direct_fs_read))
        .route("/worker/v1/sandboxes/{id}/fs/download", post(wk_direct_fs_download))
        .route("/worker/v1/sandboxes/{id}/fs/write", post(wk_direct_fs_write).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)))
        .route("/worker/v1/sandboxes/{id}/fs/list", post(wk_direct_fs_list))
        .route("/worker/v1/sandboxes/{id}/fs/delete", post(wk_direct_fs_delete))
        .route("/worker/v1/sandboxes/{id}/fs/mkdir", post(wk_direct_fs_mkdir))
        .route("/worker/v1/sandboxes/{id}/fs/patch", post(wk_direct_fs_patch).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)))
        .route("/worker/v1/sandboxes/{id}/fs/glob", post(wk_direct_fs_glob))
        .route("/worker/v1/sandboxes/{id}/fs/grep", post(wk_direct_fs_grep))
        .route("/worker/v1/sandboxes/{id}/sessions", post(wk_direct_session_create).get(wk_direct_session_list))
        .route("/worker/v1/sandboxes/{id}/sessions/{session_id}/exec", post(wk_direct_session_exec))
        .route("/worker/v1/sandboxes/{id}/sessions/{session_id}/exec/stream", post(wk_direct_session_exec_stream))
        .route("/worker/v1/sandboxes/{id}/sessions/{session_id}/interrupt", post(wk_direct_session_interrupt))
        .route("/worker/v1/sandboxes/{id}/sessions/{session_id}", delete(wk_direct_session_close))
        .route("/worker/v1/sandboxes/{id}/services", post(wk_direct_service_start).get(wk_direct_service_list))
        .route("/worker/v1/sandboxes/{id}/services/{name}/logs", get(wk_direct_service_logs))
        .route("/worker/v1/sandboxes/{id}/services/{name}", delete(wk_direct_service_stop))
        .route("/worker/v1/sandboxes/{id}/pty", get(wk_direct_pty_ws))
        .route("/worker/v1/sandboxes/{id}/db/query", post(wk_direct_db_query))
        .route("/worker/v1/sandboxes/{id}/db/exec", post(wk_direct_db_exec))
        .route("/worker/v1/sandboxes/{id}/db/schema", post(wk_direct_db_schema))
        .route("/worker/v1/sandboxes/{id}/keychain", get(wk_direct_keychain_list))
        .route("/worker/v1/sandboxes/{id}/keychain/{*key}", get(wk_direct_keychain_get).put(wk_direct_keychain_set).delete(wk_direct_keychain_delete).layer(DefaultBodyLimit::max(KEYCHAIN_BODY_LIMIT)))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn(attach_direct_worker_fallback_header))
        .with_state(st)
}

/// Converts internal `PreExecFallbackSafe` markers into `X-Rsandbox-Fallback-Safe: pre-exec`
/// exclusively on `/worker/v1/...` direct worker endpoints so SDKs can safely fall back to the
/// Controller without brittle error-string matching.
async fn attach_direct_worker_fallback_header(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    if resp.extensions_mut().remove::<PreExecFallbackSafe>().is_some() {
        resp.headers_mut().insert(
            HeaderName::from_static(HEADER_FALLBACK_SAFE),
            HeaderValue::from_static(FALLBACK_SAFE_PRE_EXEC),
        );
    }
    resp
}

// ---------------- Observability Middleware ----------------

#[derive(Clone)]
struct MatchedRoute(Arc<str>);

#[derive(Clone)]
struct AuditActor(Arc<str>);

async fn audit_access_denial(State(ctrl): State<Arc<ControllerEngine>>, req: Request, next: Next) -> Response {
    let route = req.extensions().get::<MatchedPath>().cloned();
    let method = crate::telemetry::normalize_http_method(req.method().as_str());
    let mut response = next.run(req).await;
    if matches!(response.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        // A template omits untrusted path parameters, query strings and credentials.
        let path = route.as_ref().map(MatchedPath::as_str).unwrap_or("unmatched");
        let actor = response.extensions_mut().remove::<AuditActor>().map(|a| a.0.to_string());
        ctrl.audit_result_with_actor("auth.denied", AuditOutcome::Failure, actor, None, None,
            format!("{method} {path} status={}", response.status().as_u16()));
    }
    response
}

async fn capture_matched_route(req: Request, next: Next) -> Response {
    let matched: Option<Arc<str>> = req.extensions().get::<MatchedPath>().map(|m| Arc::from(m.as_str()));
    if let Some(ref route) = matched { tracing::Span::current().record("http.route", route.as_ref()); }
    let mut resp = next.run(req).await;
    if let Some(route) = matched { resp.extensions_mut().insert(MatchedRoute(route)); }
    resp
}

struct InFlightGuard(Option<&'static str>);
impl InFlightGuard {
    fn enter(role: &'static str) -> Self {
        if crate::telemetry::is_metrics_enabled() {
            metrics::gauge!("rsandboxd_http_requests_in_flight", "role" => role).increment(1.0);
            Self(Some(role))
        } else { Self(None) }
    }
}
impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(role) = self.0 { metrics::gauge!("rsandboxd_http_requests_in_flight", "role" => role).decrement(1.0); }
    }
}

async fn observe_http_inner(role: &'static str, req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = crate::telemetry::normalize_http_method(req.method().as_str());
    let (path_sid, path_nid) = crate::telemetry::extract_ids_from_path(req.uri().path());
    let req_id = sanitize_or_generate_request_id(req.headers().get(HEADER_REQUEST_ID).and_then(|v| v.to_str().ok()));

    let span = tracing::info_span!(
        "http.request", role = role, request_id = %req_id,
        sandbox_id = tracing::field::Empty, node_id = tracing::field::Empty,
        lease_epoch = tracing::field::Empty, http.method = method,
        http.route = tracing::field::Empty, http.status_code = tracing::field::Empty,
        auth.actor = tracing::field::Empty, auth.role = tracing::field::Empty
    );
    if let Some(ref sid) = path_sid { span.record("sandbox_id", sid.as_str()); }
    if let Some(ref nid) = path_nid { span.record("node_id", nid.as_str()); }
    if req.headers().contains_key("traceparent") { set_span_parent_from_http(&span, req.headers()); }

    let _in_flight = InFlightGuard::enter(role);
    let mut resp = crate::telemetry::CURRENT_REQUEST_ID
        .scope(req_id.clone(), next.run(req))
        .instrument(span.clone())
        .await;

    let route = resp.extensions_mut().remove::<MatchedRoute>().map(|r| r.0).unwrap_or_else(|| {
        span.record("http.route", "unmatched");
        Arc::from("unmatched")
    });
    let status = resp.status().as_u16();
    let elapsed = started.elapsed();
    span.record("http.status_code", status);
    if let Ok(hv) = HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert(HeaderName::from_static(HEADER_REQUEST_ID), hv);
    }
    crate::telemetry::record_http_request(role, method, &route, status, elapsed.as_secs_f64());

    let is_probe = matches!(
        route.as_ref(),
        "/v1/healthz" | "/v1/readyz" | "/v1/ui/bootstrap" | "/v1/auth/me" | "/internal/v1/healthz" | "/metrics" | "/" | "/ui" | "/ui/" | "/ui/{*path}"
    );
    let duration_ms = elapsed.as_millis() as u64;
    let _enter = span.enter();
    if status >= 500 { tracing::error!(status, duration_ms, "http request failed"); }
    else if status >= 400 { tracing::warn!(status, duration_ms, "http request client error"); }
    else if is_probe { tracing::debug!(status, duration_ms, "http probe request completed"); }
    else { tracing::info!(status, duration_ms, "http request completed"); }
    resp
}

// ---------------- Body Timeout, CSRF/DNS-Rebinding, & Auth Middleware ----------------

struct TimeoutBody { inner: Body, deadline: Pin<Box<tokio::time::Sleep>> }

impl hyper::body::Body for TimeoutBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Poll::Ready(res) = Pin::new(&mut self.inner).poll_frame(cx) { return Poll::Ready(res); }
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(std::io::ErrorKind::TimedOut, "request body read timed out")))));
        }
        Poll::Pending
    }
    fn is_end_stream(&self) -> bool { self.inner.is_end_stream() }
    fn size_hint(&self) -> hyper::body::SizeHint { self.inner.size_hint() }
}

async fn apply_request_body_timeout(req: Request, next: Next) -> Response {
    if req.body().is_end_stream() { return next.run(req).await; }
    let p = req.uri().path();
    let timeout = if p.ends_with("/fs/write") || p.ends_with("/fs/patch") || p == "/internal/v1/fs"
        || p == "/mcp" || p.starts_with("/mcp/") || p.contains("/keychain/") || p == "/internal/v1/keychain"
    { LARGE_BODY_READ_TIMEOUT } else { CTRL_BODY_READ_TIMEOUT };
    let (parts, body) = req.into_parts();
    next.run(Request::from_parts(parts, Body::new(TimeoutBody { inner: body, deadline: Box::pin(tokio::time::sleep(timeout)) }))).await
}

pub fn check_origin_and_dns_rebinding(headers: &HeaderMap, enforce_origin: bool, unauthenticated: bool) -> Result<()> {
    if enforce_origin || unauthenticated {
        for origin_val in headers.get_all(header::ORIGIN) {
            let s = origin_val.to_str().map_err(|_| OrchError::forbidden("invalid Origin header"))?;
            if !extract_origin_authority(s).is_some_and(is_loopback_authority) {
                return Err(OrchError::forbidden(format!("cross-origin request from '{s}' is forbidden")));
            }
        }
    }
    if unauthenticated {
        let mut host_count = 0usize;
        for host_val in headers.get_all(header::HOST) {
            host_count += 1;
            if host_count > 1 { return Err(OrchError::forbidden("multiple Host headers rejected on unauthenticated endpoint")); }
            let host_str = host_val.to_str().map_err(|_| OrchError::forbidden("invalid Host header"))?;
            if !is_loopback_authority(host_str) {
                return Err(OrchError::forbidden(format!("non-loopback Host header '{host_str}' rejected on unauthenticated endpoint (DNS rebinding protection)")));
            }
        }
        if host_count == 0 {
            return Err(OrchError::forbidden("missing Host header rejected on unauthenticated endpoint (DNS rebinding protection)"));
        }
    }
    Ok(())
}

/// Fail-closed RBAC route policy: any route not explicitly listed as read-only
/// requires `ConsoleRole::Admin`.
pub fn required_role_for_route(method: &Method, route: &str) -> ConsoleRole {
    match (method, route) {
        (
            &Method::GET,
            "/v1/metrics"
            | "/metrics"
            | "/v1/audit"
            | "/v1/images"
            | "/v1/profiles"
            | "/v1/profiles/{name}"
            | "/v1/types"
            | "/v1/types/presets"
            | "/v1/types/{name}"
            | "/v1/sandboxes"
            | "/v1/sandboxes/{id}"
            | "/v1/sandboxes/{id}/execs"
            | "/v1/sandboxes/{id}/sessions"
            | "/v1/sandboxes/{id}/services"
            | "/v1/sandboxes/{id}/services/{name}/logs"
            | "/v1/sandboxes/{id}/snapshots"
            | "/v1/sandboxes/{id}/net-events"
            | "/v1/nodes",
        )
        | (
            &Method::POST,
            "/v1/sandboxes/{id}/fs/read"
            | "/v1/sandboxes/{id}/fs/download"
            | "/v1/sandboxes/{id}/fs/list"
            | "/v1/sandboxes/{id}/fs/glob"
            | "/v1/sandboxes/{id}/fs/grep"
            | "/v1/sandboxes/{id}/db/query"
            | "/v1/sandboxes/{id}/db/schema",
        ) => ConsoleRole::Viewer,
        _ => ConsoleRole::Admin,
    }
}

enum AuthorizationHeader<'a> {
    Missing,
    Bearer(&'a str),
    Invalid(&'static str),
}

fn parse_authorization_header(headers: &HeaderMap) -> AuthorizationHeader<'_> {
    let mut iter = headers.get_all(header::AUTHORIZATION).iter();
    let Some(first) = iter.next() else {
        return AuthorizationHeader::Missing;
    };
    if iter.next().is_some() {
        return AuthorizationHeader::Invalid("multiple Authorization headers are not allowed");
    }
    let Ok(raw) = first.to_str() else {
        return AuthorizationHeader::Invalid("invalid Authorization header encoding");
    };
    if let Some((sch, tok)) = raw.trim().split_once(char::is_whitespace)
        && sch.eq_ignore_ascii_case("bearer")
    {
        let tok = tok.trim();
        if !tok.is_empty() {
            return AuthorizationHeader::Bearer(tok);
        }
    }
    AuthorizationHeader::Invalid("missing or invalid Bearer API token")
}

fn verify_bearer_token(expected: &str, supplied: &str) -> Result<()> {
    if expected.is_empty() {
        return Err(OrchError::unauthorized("API token is misconfigured (empty expected token)"));
    }
    if rsandbox::crypto::constant_time_eq(supplied.as_bytes(), expected.as_bytes()) {
        Ok(())
    } else {
        Err(OrchError::unauthorized("missing or invalid Bearer API token"))
    }
}

fn error_response_with_actor(err: OrchError, actor: Option<Arc<str>>) -> Response {
    let mut resp = err.into_response();
    if let Some(a) = actor {
        resp.extensions_mut().insert(AuditActor(a));
    }
    resp
}

struct AuthPolicy<'a> {
    expected_bearer: Option<&'a str>,
    bearer_actor: &'static str,
    bearer_method: AuthMethod,
    enforce_origin: bool,
    require_admin_cookie: bool,
    no_bearer_msg: &'static str,
    missing_auth_msg: &'static str,
}

#[allow(clippy::result_large_err)]
async fn authenticate_request(
    ctrl: &ControllerEngine,
    method: &Method,
    headers: &HeaderMap,
    policy: AuthPolicy<'_>,
) -> std::result::Result<RequestAuthContext, Response> {
    if policy.expected_bearer.is_none() && ctrl.oidc.is_none() {
        if let Err(e) = check_origin_and_dns_rebinding(headers, policy.enforce_origin, true) {
            return Err(e.into_response());
        }
        return Ok(RequestAuthContext {
            actor: Arc::from("local-dev"),
            role: ConsoleRole::Admin,
            auth_method: AuthMethod::None,
        });
    }

    if policy.enforce_origin {
        let expected_origin = ctrl.oidc.as_deref().and_then(|o| o.expected_redirect_origin());
        if let Err(e) = validate_same_origin_headers(headers, expected_origin, expected_origin.is_none()) {
            return Err(e.into_response());
        }
    }

    match parse_authorization_header(headers) {
        AuthorizationHeader::Bearer(supplied) => {
            let Some(expected) = policy.expected_bearer else {
                return Err(OrchError::unauthorized(policy.no_bearer_msg).into_response());
            };
            if let Err(e) = verify_bearer_token(expected, supplied) {
                return Err(e.into_response());
            }
            Ok(RequestAuthContext {
                actor: Arc::from(policy.bearer_actor),
                role: ConsoleRole::Admin,
                auth_method: policy.bearer_method,
            })
        }
        AuthorizationHeader::Invalid(msg) => Err(OrchError::unauthorized(msg).into_response()),
        AuthorizationHeader::Missing => {
            let Some(ref oidc) = ctrl.oidc else {
                return Err(OrchError::unauthorized("missing or invalid Bearer API token").into_response());
            };
            match oidc.verify_session_cookie(headers) {
                Ok(Some(session)) => {
                    match ctrl.is_oidc_session_revoked(&session.sid, session.exp).await {
                        Ok(true) => return Err(OrchError::unauthorized("console session has been revoked").into_response()),
                        Ok(false) => {}
                        Err(e) => return Err(e.into_response()),
                    }
                    let actor: Arc<str> = Arc::from(session.actor_id());
                    if let Err(e) = oidc.validate_cookie_csrf(method, headers) {
                        return Err(error_response_with_actor(e, Some(actor)));
                    }
                    if policy.require_admin_cookie && session.role != ConsoleRole::Admin {
                        return Err(error_response_with_actor(
                            OrchError::forbidden("MCP access requires admin role"),
                            Some(actor),
                        ));
                    }
                    Ok(RequestAuthContext { actor, role: session.role, auth_method: AuthMethod::Oidc })
                }
                Ok(None) => Err(OrchError::unauthorized(policy.missing_auth_msg).into_response()),
                Err(e) => Err(e.into_response()),
            }
        }
    }
}

async fn run_with_auth_context(auth_ctx: RequestAuthContext, req: Request, next: Next) -> Response {
    let actor_for_audit = Arc::clone(&auth_ctx.actor);
    let span = tracing::Span::current();
    span.record("auth.actor", auth_ctx.actor.as_ref());
    span.record("auth.role", auth_ctx.role.as_str());
    let mut resp = crate::telemetry::CURRENT_AUTH_CONTEXT
        .scope(auth_ctx, next.run(req))
        .await;
    if matches!(resp.status(), StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
        && resp.extensions().get::<AuditActor>().is_none()
    {
        resp.extensions_mut().insert(AuditActor(actor_for_audit));
    }
    resp
}

async fn require_api_auth(State(ctrl): State<Arc<ControllerEngine>>, req: Request, next: Next) -> Response {
    let auth = ctrl.live_auth.snapshot();
    let auth_ctx = match authenticate_request(
        &ctrl,
        req.method(),
        req.headers(),
        AuthPolicy {
            expected_bearer: auth.api_token.as_deref().map(String::as_str),
            bearer_actor: "api-token",
            bearer_method: AuthMethod::ApiToken,
            enforce_origin: false,
            require_admin_cookie: false,
            no_bearer_msg: "API Bearer token authentication is not configured; sign in via OIDC",
            missing_auth_msg: "missing Bearer API token or valid OIDC session",
        },
    ).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    let route = req.extensions().get::<MatchedPath>().map(MatchedPath::as_str).unwrap_or("");
    if required_role_for_route(req.method(), route) == ConsoleRole::Admin && auth_ctx.role != ConsoleRole::Admin {
        return error_response_with_actor(
            OrchError::forbidden(format!(
                "insufficient role: '{}' requires admin role (current role: {})",
                route,
                auth_ctx.role.as_str()
            )),
            Some(auth_ctx.actor),
        );
    }
    run_with_auth_context(auth_ctx, req, next).await
}

async fn require_mcp_auth(State(ctrl): State<Arc<ControllerEngine>>, req: Request, next: Next) -> Response {
    let auth = ctrl.live_auth.snapshot();
    let (expected_bearer, bearer_actor, bearer_method) = match auth.mcp_token.as_deref() {
        Some(t) => (Some(t.as_str()), "mcp-token", AuthMethod::McpToken),
        None => (auth.api_token.as_deref().map(String::as_str), "api-token", AuthMethod::ApiToken),
    };
    let auth_ctx = match authenticate_request(
        &ctrl,
        req.method(),
        req.headers(),
        AuthPolicy {
            expected_bearer,
            bearer_actor,
            bearer_method,
            enforce_origin: true,
            require_admin_cookie: true,
            no_bearer_msg: "MCP Bearer token authentication is not configured",
            missing_auth_msg: "missing Bearer MCP token or admin OIDC session",
        },
    ).await {
        Ok(ctx) => ctx,
        Err(resp) => return resp,
    };

    if *req.method() == Method::POST {
        let is_json = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
            .and_then(|ct| ct.split(';').next()).map(str::trim)
            .is_some_and(|m| m.eq_ignore_ascii_case("application/json"));
        if !is_json {
            return (StatusCode::UNSUPPORTED_MEDIA_TYPE, Json(json!({
                "ok": false, "error": { "code": "BAD_REQUEST", "message": "POST /mcp requires Content-Type: application/json" }
            }))).into_response();
        }
    }
    run_with_auth_context(auth_ctx, req, next).await
}

async fn require_cluster_auth(State(expected): State<String>, req: Request, next: Next) -> Result<Response> {
    if expected.is_empty() { return Err(OrchError::unauthorized("cluster token is misconfigured (empty expected token)")); }
    let supplied = req.headers().get("X-Cluster-Token").and_then(|v| v.to_str().ok());
    if supplied.is_some_and(|s| rsandbox::crypto::constant_time_eq(s.as_bytes(), expected.as_bytes())) {
        Ok(next.run(req).await)
    } else {
        Err(OrchError::unauthorized("missing or invalid X-Cluster-Token"))
    }
}

struct DirectTicket(LeaseTicketClaims);
#[derive(Deserialize)]
struct SandboxIdPath { id: String }

impl FromRequestParts<WorkerAppState> for DirectTicket {
    type Rejection = OrchError;
    async fn from_request_parts(parts: &mut Parts, st: &WorkerAppState) -> std::result::Result<Self, Self::Rejection> {
        let AxumPath(SandboxIdPath { id }) = AxumPath::<SandboxIdPath>::from_request_parts(parts, st).await
            .map_err(|e| OrchError::bad_request(format!("invalid sandbox path: {e}")))?;
        let tok = parts.headers.get("X-Lease-Ticket").and_then(|v| v.to_str().ok())
            .ok_or_else(|| OrchError::unauthorized("missing X-Lease-Ticket header").with_pre_exec_fallback_safe())?;
        let claims = st.ticket_signer.verify(tok).map_err(OrchError::with_pre_exec_fallback_safe)?;
        if claims.node_id != st.worker.cfg.node_id {
            return Err(OrchError::forbidden(format!(
                "lease ticket is scoped to node '{}', not '{}'",
                claims.node_id, st.worker.cfg.node_id
            )).with_pre_exec_fallback_safe());
        }
        if claims.sandbox_id != id {
            return Err(OrchError::forbidden(format!(
                "lease ticket is scoped to sandbox '{}', not '{id}'",
                claims.sandbox_id
            )).with_pre_exec_fallback_safe());
        }
        crate::telemetry::record_span_context(Some(&claims.sandbox_id), Some(&claims.node_id), Some(claims.lease_epoch));
        Ok(Self(claims))
    }
}

// ---------------- Boundary Validation & Response Helpers ----------------

fn validate_keychain_path_key(raw: &str) -> Result<String> {
    let key = raw.trim_start_matches('/');
    rsandbox::config::validate_keychain_key(key).map_err(|e| OrchError::bad_request(e.message))?;
    Ok(key.to_string())
}

fn ndjson_stream_response<T: serde::Serialize + Send + 'static>(
    rx: mpsc::Receiver<T>, shutdown_rx: watch::Receiver<bool>, stream_kind: &'static str,
) -> Response {
    let guard = crate::telemetry::track_active_stream(stream_kind);
    let stream = stream::unfold((rx, shutdown_rx, guard), |(mut rx, mut sd, guard)| async move {
        let ev = loop {
            if *sd.borrow() { return None; }
            tokio::select! {
                biased;
                changed = sd.changed() => if changed.is_err() || *sd.borrow() { return None; },
                maybe_ev = rx.recv() => break maybe_ev?,
            }
        };
        let mut line = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
        line.push('\n');
        Some((Ok::<Bytes, std::io::Error>(Bytes::from(line)), (rx, sd, guard)))
    });
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson"));
    resp
}

fn render_prometheus_response(enabled: bool) -> Result<Response> {
    if !enabled { return Err(OrchError::not_found("prometheus metrics endpoint is disabled")); }
    let body = crate::telemetry::render_prometheus_metrics()
        .ok_or_else(|| OrchError::internal("prometheus metrics recorder unavailable"))?;
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(crate::telemetry::PROMETHEUS_CONTENT_TYPE));
    Ok(resp)
}

fn parse_idempotency_key(headers: &HeaderMap) -> Result<Option<String>> {
    let Some(v) = headers.get("Idempotency-Key") else { return Ok(None) };
    let s = v.to_str().map_err(|_| OrchError::bad_request("Idempotency-Key must be valid ASCII/UTF-8"))?.trim();
    if s.is_empty() || s.len() > MAX_IDEMPOTENCY_KEY_BYTES || s.chars().any(char::is_control) {
        return Err(OrchError::bad_request(format!("Idempotency-Key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} printable characters")));
    }
    Ok(Some(s.to_string()))
}

fn extract_mcp_session_id(headers: &HeaderMap) -> Option<String> {
    headers.get("mcp-session-id").and_then(|v| v.to_str().ok()).map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_string)
}

// ---------------- Controller Handlers ----------------

macro_rules! ctrl_handlers {
    (get: $( $h:ident => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> { Ok(Json(c.$m().await?)) } )*
    };
    (json: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, Json(req): Json<$req>) -> Result<impl IntoResponse> { Ok(Json(c.$m(req).await?)) } )*
    };
    // Some clients POST {} even for actions with no arguments. Consume the bounded body
    // before replying so HTTP/1.1 can safely reuse the connection for the next request.
    (path: $( $h:ident $(($body:ty))? => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String> $(, _: $body)?) -> Result<impl IntoResponse> { Ok(Json(c.$m(&id).await?)) } )*
    };
    (path_json: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(req): Json<$req>) -> Result<impl IntoResponse> { Ok(Json(c.$m(&id, req).await?)) } )*
    };
    (path_json_created: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(req): Json<$req>) -> Result<impl IntoResponse> { Ok((StatusCode::CREATED, Json(c.$m(&id, req).await?))) } )*
    };
    (path_opt_json: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, body: Option<Json<$req>>) -> Result<impl IntoResponse> { Ok(Json(c.$m(&id, body.map(|b| b.0).unwrap_or_default()).await?)) } )*
    };
    (path_fs: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(mut req): Json<$req>) -> Result<impl IntoResponse> { req.path = validate_fs_path(&req.path)?; Ok(Json(c.$m(&id, req).await?)) } )*
    };
    (path_fs_base: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(mut req): Json<$req>) -> Result<impl IntoResponse> { if let Some(ref bp) = req.base_path { req.base_path = Some(validate_fs_path(bp)?); } Ok(Json(c.$m(&id, req).await?)) } )*
    };
    (path2_bool: $( $h:ident $(($body:ty))? => $m:ident, $id_key:literal, $res_key:literal ),* $(,)?) => {
        $( async fn $h(State(c): State<Arc<ControllerEngine>>, AxumPath((id, sub)): AxumPath<(String, String)> $(, _: $body)?) -> Result<impl IntoResponse> { let v = c.$m(&id, &sub).await?; Ok(Json(json!({ "ok": true, $id_key: sub, $res_key: v }))) } )*
    };
}

ctrl_handlers!(get:
    ctrl_readyz => readiness,
    ctrl_metrics => try_metrics,
    ctrl_list_images => list_images,
    ctrl_list_profiles => try_list_profiles,
    ctrl_list_types => try_list_types,
    ctrl_list_sandboxes => try_list_sandboxes,
    ctrl_list_nodes => try_list_nodes,
);
ctrl_handlers!(json:
    ctrl_pull_image(PullImageRequest) => pull_image,
    ctrl_upsert_type(SandboxType) => upsert_type,
    ctrl_register_node(WorkerRegisterRequest) => register_node,
    ctrl_heartbeat_node(WorkerHeartbeatRequest) => heartbeat_node,
);
ctrl_handlers!(path:
    ctrl_get_profile => get_profile,
    ctrl_get_type => get_type,
    ctrl_get_sandbox => get_sandbox,
    ctrl_list_execs => list_execs,
    ctrl_checkpoint(Bytes) => checkpoint_sandbox,
    ctrl_drain_node(Bytes) => drain_node,
    ctrl_uncordon_node(Bytes) => uncordon_node,
);
ctrl_handlers!(path_json:
    ctrl_update_sandbox(UpdateSandboxRequest) => update_sandbox,
    ctrl_exec_sandbox(ExecRequest) => exec_sandbox,
    ctrl_db_query(DbQueryRequest) => db_query,
    ctrl_db_exec(DbExecRequest) => db_exec,
    ctrl_db_schema(DbSchemaRequest) => db_schema,
    ctrl_shutdown(ShutdownSandboxRequest) => shutdown_sandbox,
);
ctrl_handlers!(path_json_created:
    ctrl_session_create(CreateSessionRequest) => session_create,
    ctrl_service_start(StartServiceRequest) => service_start,
    ctrl_snapshot_create(SnapshotCreateRequest) => snapshot_create,
);
ctrl_handlers!(path_opt_json:
    ctrl_start_sandbox(StartSandboxRequest) => start_sandbox,
    ctrl_lease_ticket(LeaseTicketRequest) => issue_lease_ticket,
    ctrl_migrate(MigrateSandboxRequest) => migrate_sandbox,
);

async fn ctrl_pty_ticket(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    req: Option<Json<PtyTicketRequest>>,
) -> Result<impl IntoResponse> {
    let expected_origin = ctrl.oidc.as_deref().and_then(|o| o.expected_redirect_origin());
    validate_same_origin_headers(&headers, expected_origin, expected_origin.is_none())?;
    let allowed_origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| url::Url::parse(raw.trim()).ok())
        .map(|u| match u.port() {
            Some(p) => format!("{}://{}:{p}", u.scheme(), u.host_str().unwrap_or("")),
            None => format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")),
        })
        .or_else(|| expected_origin.map(str::to_string));
    Ok(Json(ctrl.issue_pty_ticket_with_origin(&id, req.map(|Json(r)| r).unwrap_or_default(), allowed_origin).await?))
}
ctrl_handlers!(path_fs:
    ctrl_fs_write(FsWriteRequest) => fs_write,
    ctrl_fs_list(FsPathRequest) => fs_list,
    ctrl_fs_delete(FsPathRequest) => fs_delete,
    ctrl_fs_mkdir(FsMkdirRequest) => fs_mkdir,
    ctrl_fs_patch(FsPatchRequest) => fs_patch,
);
ctrl_handlers!(path_fs_base:
    ctrl_fs_glob(FsGlobRequest) => fs_glob,
    ctrl_fs_grep(FsGrepRequest) => fs_grep,
);
ctrl_handlers!(path2_bool:
    ctrl_kill_exec(Bytes) => kill_exec, "exec_id", "killed",
    ctrl_session_interrupt(Bytes) => session_interrupt, "session_id", "interrupted",
    ctrl_session_close => session_close, "session_id", "closed",
    ctrl_service_stop => service_stop, "name", "stopped",
);

async fn ctrl_healthz() -> impl IntoResponse { Json(json!({ "ok": true, "status": "healthy" })) }

async fn ctrl_ui_bootstrap(State(st): State<UiBootstrapState>, headers: HeaderMap) -> Result<Response> {
    let has_api_token = st.ctrl.live_auth.snapshot().api_token.is_some();
    let auth_required = has_api_token || st.ctrl.oidc.is_some();
    check_origin_and_dns_rebinding(&headers, false, !auth_required)?;
    let token_login_enabled = has_api_token && !st.ctrl.oidc.as_deref().is_some_and(|o| o.disable_token_login());
    let oidc = st.ctrl.oidc.as_deref().map(|o| o.bootstrap_info());
    let mut resp = Json(UiBootstrapResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        auth_required,
        token_login_enabled,
        oidc,
        ha_mode: st.ctrl.ha_mode_str().to_string(),
        store_configured: st.ctrl.store_configured(),
        metrics_enabled: st.ctrl.metrics_enabled(),
        mcp_exposed: st.expose_mcp,
    }).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Debug, Default, Deserialize)]
struct OidcLoginQuery {
    #[serde(default)] return_to: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OidcCallbackQuery {
    #[serde(default)] code: Option<String>,
    #[serde(default)] state: Option<String>,
    #[serde(default)] error: Option<String>,
}

fn redirect_response(location: &str, set_cookies: &[String]) -> Response {
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(loc) = HeaderValue::from_str(location) {
        h.insert(header::LOCATION, loc);
    }
    for c in set_cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            h.append(header::SET_COOKIE, v);
        }
    }
    resp
}

async fn ctrl_oidc_login(
    State(ctrl): State<Arc<ControllerEngine>>,
    Query(q): Query<OidcLoginQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = ctrl.oidc.clone() else {
        return redirect_response(&format!("/ui/?auth_error={}", OidcCallbackErrorCode::OidcDisabled.as_str()), &[]);
    };
    let return_to = q.return_to.clone();
    let res = tokio::task::spawn_blocking(move || oidc.begin_login(&headers, return_to.as_deref())).await;
    match res {
        Ok(Ok((auth_url, tx_cookie))) => redirect_response(&auth_url, &[tx_cookie]),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "failed to initiate OIDC login flow");
            ctrl.audit_result_with_actor("auth.oidc.login", AuditOutcome::Failure, None, None, None, e.message);
            redirect_response(&format!("/ui/?auth_error={}", OidcCallbackErrorCode::ProviderError.as_str()), &[])
        }
        Err(e) => {
            tracing::error!(error = %e, "OIDC login task panicked");
            redirect_response(&format!("/ui/?auth_error={}", OidcCallbackErrorCode::ProviderError.as_str()), &[])
        }
    }
}

async fn ctrl_oidc_callback(
    State(ctrl): State<Arc<ControllerEngine>>,
    Query(q): Query<OidcCallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(oidc) = ctrl.oidc.clone() else {
        return redirect_response(&format!("/ui/?auth_error={}", OidcCallbackErrorCode::OidcDisabled.as_str()), &[]);
    };
    let (code, state, provider_err) = (q.code, q.state, q.error);
    let headers_for_clear = headers.clone();
    let oidc_for_clear = Arc::clone(&oidc);
    let res = tokio::task::spawn_blocking(move || {
        oidc.complete_callback(&headers, code.as_deref(), state.as_deref(), provider_err.as_deref())
    }).await;
    match res {
        Ok(Ok((session, return_to, session_cookie, clear_tx_cookie))) => {
            ctrl.audit_result_with_actor(
                "auth.oidc.login",
                AuditOutcome::Success,
                Some(session.actor_id()),
                None,
                None,
                format!("role={} sid={}", session.role.as_str(), session.sid),
            );
            redirect_response(&return_to, &[clear_tx_cookie, session_cookie])
        }
        Ok(Err(fail)) => {
            let kind = if fail.code == OidcCallbackErrorCode::RoleDenied {
                "auth.oidc.denied"
            } else {
                "auth.oidc.login"
            };
            ctrl.audit_result_with_actor(kind, AuditOutcome::Failure, fail.actor, None, None, fail.detail);
            redirect_response(&format!("/ui/?auth_error={}", fail.code.as_str()), &[fail.clear_tx_cookie])
        }
        Err(e) => {
            tracing::error!(error = %e, "OIDC callback task panicked");
            let clear_tx = oidc_for_clear.clear_tx_cookie(&headers_for_clear);
            redirect_response(&format!("/ui/?auth_error={}", OidcCallbackErrorCode::ProviderError.as_str()), &[clear_tx])
        }
    }
}

async fn ctrl_auth_me(State(ctrl): State<Arc<ControllerEngine>>, headers: HeaderMap) -> Result<Response> {
    let auth = ctrl.live_auth.snapshot();
    let expected_api = auth.api_token.as_deref().map(String::as_str);
    let auth_required = expected_api.is_some() || ctrl.oidc.is_some();

    let payload = if !auth_required {
        check_origin_and_dns_rebinding(&headers, false, true)?;
        AuthMeResponse {
            authenticated: true,
            user: Some(AuthUserInfo {
                subject: "local-dev".to_string(),
                email: None,
                name: Some("Local Dev".to_string()),
                role: ConsoleRole::Admin,
                auth_method: AuthMethod::None,
            }),
        }
    } else {
        match parse_authorization_header(&headers) {
            AuthorizationHeader::Bearer(supplied) => {
                if expected_api.is_some_and(|exp| verify_bearer_token(exp, supplied).is_ok()) {
                    AuthMeResponse {
                        authenticated: true,
                        user: Some(AuthUserInfo {
                            subject: "api-token".to_string(),
                            email: None,
                            name: Some("Admin API Token".to_string()),
                            role: ConsoleRole::Admin,
                            auth_method: AuthMethod::ApiToken,
                        }),
                    }
                } else {
                    AuthMeResponse { authenticated: false, user: None }
                }
            }
            AuthorizationHeader::Invalid(_) => AuthMeResponse { authenticated: false, user: None },
            AuthorizationHeader::Missing => {
                if let Some(ref oidc) = ctrl.oidc
                    && let Ok(Some(session)) = oidc.verify_session_cookie(&headers)
                    && !ctrl.is_oidc_session_revoked(&session.sid, session.exp).await?
                {
                    oidc.validate_cookie_csrf(&Method::GET, &headers)?;
                    AuthMeResponse { authenticated: true, user: Some(session.to_user_info()) }
                } else {
                    AuthMeResponse { authenticated: false, user: None }
                }
            }
        }
    };

    let mut resp = Json(payload).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

async fn ctrl_auth_logout(State(ctrl): State<Arc<ControllerEngine>>, headers: HeaderMap) -> Result<Response> {
    let Some(oidc) = ctrl.oidc.clone() else {
        let mut resp = Json(LogoutResponse { ok: true, logout_redirect_url: None }).into_response();
        resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return Ok(resp);
    };
    oidc.validate_cookie_csrf(&Method::POST, &headers)?;
    if let Ok(Some(session)) = oidc.verify_session_cookie(&headers) {
        ctrl.revoke_oidc_session(&session.sid, session.exp).await;
        ctrl.audit_result_with_actor(
            "auth.oidc.logout",
            AuditOutcome::Success,
            Some(session.actor_id()),
            None,
            None,
            format!("sid={}", session.sid),
        );
    }
    let (clear_cookie, logout_redirect_url) = tokio::task::spawn_blocking(move || oidc.build_logout(&headers))
        .await
        .map_err(|e| OrchError::internal(format!("OIDC logout task error: {e}")))?;
    let mut resp = Json(LogoutResponse { ok: true, logout_redirect_url }).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(v) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
    Ok(resp)
}

async fn ctrl_list_audit(State(ctrl): State<Arc<ControllerEngine>>, Query(q): Query<AuditListQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.list_audit_events(q).await?))
}

async fn ctrl_prometheus_metrics(State(ctrl): State<Arc<ControllerEngine>>) -> Result<Response> {
    if !ctrl.metrics_enabled() { return render_prometheus_response(false); }
    if let Ok(snap) = ctrl.try_metrics().await { crate::telemetry::refresh_controller_gauges(&snap, ctrl.pg_pool_stats()); }
    if let Some(lw) = ctrl.local_worker() { lw.refresh_prometheus_gauges().await; }
    render_prometheus_response(true)
}

async fn ctrl_pull_image_stream(State(ctrl): State<Arc<ControllerEngine>>, Json(req): Json<PullImageRequest>) -> Result<Response> {
    Ok(ndjson_stream_response(ctrl.pull_image_stream(req).await?, ctrl.subscribe_shutdown(), "image_pull_ndjson"))
}

#[derive(Debug, Default, Deserialize)]
struct ForceQuery { #[serde(default)] force: bool }
#[derive(Debug, Default, Deserialize)]
struct TypePresetsQuery { #[serde(default)] profile: Option<String> }
#[derive(Debug, Default, Deserialize)]
struct DeleteQuery { #[serde(default)] keep_remote: bool }
#[derive(Debug, Deserialize)]
struct KeychainQuery {
    #[serde(default)] db_path: Option<String>,
    #[serde(default = "default_kc_auto_wake")] auto_wake: bool,
    #[serde(default)] raw_ref: bool,
}
fn default_kc_auto_wake() -> bool { true }

async fn ctrl_delete_image(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(name): AxumPath<String>, Query(q): Query<ForceQuery>) -> Result<impl IntoResponse> {
    ctrl.delete_image(&name, q.force).await?;
    Ok(Json(json!({ "ok": true, "deleted": name })))
}

async fn ctrl_upsert_profile(State(ctrl): State<Arc<ControllerEngine>>, Json(mut raw): Json<Value>) -> Result<impl IntoResponse> {
    if let Some(default_ttl) = ctrl.cfg.default_idle_ttl_secs
        && let Some(obj) = raw.as_object_mut()
        && !obj.contains_key("idle_ttl_secs")
    {
        obj.insert("idle_ttl_secs".to_string(), json!(default_ttl));
    }
    let profile: SandboxProfile = serde_json::from_value(raw).map_err(|e| OrchError::bad_request(format!("invalid sandbox profile: {e}")))?;
    Ok(Json(ctrl.upsert_profile(profile).await?))
}

async fn ctrl_delete_profile(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(name): AxumPath<String>) -> Result<impl IntoResponse> {
    ctrl.delete_profile(&name).await?;
    Ok(Json(json!({ "ok": true, "deleted": name })))
}

async fn ctrl_list_type_presets(State(ctrl): State<Arc<ControllerEngine>>, Query(q): Query<TypePresetsQuery>) -> Result<impl IntoResponse> {
    let profile = match q.profile.filter(|s| !s.trim().is_empty()) {
        Some(p) => p,
        None => ctrl.try_list_profiles().await.ok().and_then(|l| l.into_iter().next().map(|p| p.name)).unwrap_or_else(|| "default".to_string()),
    };
    Ok(Json(SandboxType::builtin_presets(profile)))
}

async fn ctrl_delete_type(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(name): AxumPath<String>, Query(q): Query<ForceQuery>) -> Result<impl IntoResponse> {
    ctrl.delete_type(&name, q.force).await?;
    Ok(Json(json!({ "ok": true, "deleted": name })))
}

async fn ctrl_mcp_post(State(ctrl): State<Arc<ControllerEngine>>, headers: HeaderMap, body: Bytes) -> Response {
    mcp::handle_mcp_post(ctrl, None, extract_mcp_session_id(&headers), body).await
}
async fn ctrl_mcp_sse(State(ctrl): State<Arc<ControllerEngine>>, headers: HeaderMap) -> Result<Response> {
    mcp::handle_mcp_sse(ctrl, None, extract_mcp_session_id(&headers)).await
}
async fn ctrl_mcp_delete() -> Response { mcp::handle_mcp_delete().await }
async fn ctrl_mcp_sandbox_post(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(sid): AxumPath<String>, headers: HeaderMap, body: Bytes) -> Response {
    mcp::handle_mcp_post(ctrl, Some(sid), extract_mcp_session_id(&headers), body).await
}
async fn ctrl_mcp_sandbox_sse(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(sid): AxumPath<String>, headers: HeaderMap) -> Result<Response> {
    mcp::handle_mcp_sse(ctrl, Some(sid), extract_mcp_session_id(&headers)).await
}
async fn ctrl_mcp_sandbox_delete(AxumPath(_sid): AxumPath<String>) -> Response { mcp::handle_mcp_delete().await }

async fn ctrl_create_sandbox(State(ctrl): State<Arc<ControllerEngine>>, headers: HeaderMap, Json(req): Json<CreateSandboxRequest>) -> Result<impl IntoResponse> {
    let idem = parse_idempotency_key(&headers)?;
    Ok((StatusCode::CREATED, Json(ctrl.create_sandbox(req, idem.as_deref()).await?)))
}

async fn ctrl_fork_sandbox(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, headers: HeaderMap, body: Option<Json<ForkSandboxRequest>>) -> Result<impl IntoResponse> {
    let idem = parse_idempotency_key(&headers)?;
    Ok((StatusCode::CREATED, Json(ctrl.fork_sandbox(&id, body.map(|b| b.0).unwrap_or_default(), idem.as_deref()).await?)))
}

async fn ctrl_delete_sandbox(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Query(q): Query<DeleteQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.delete_sandbox(&id, q.keep_remote).await?))
}

async fn ctrl_exec_stream(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(req): Json<ExecRequest>) -> Result<Response> {
    Ok(ndjson_stream_response(ctrl.exec_sandbox_stream(&id, req).await?, ctrl.subscribe_shutdown(), "exec_ndjson"))
}

fn fs_download_response(stream: crate::worker::WorkerFsDownloadStream, shutdown_rx: watch::Receiver<bool>) -> Response {
    let crate::worker::WorkerFsDownloadStream { path, size, rx, abort_err } = stream;
    let guard = crate::telemetry::track_active_stream("fs_download");
    let body_stream = stream::unfold((rx, shutdown_rx, abort_err, guard, false), |(mut rx, mut sd, abort_err, guard, done)| async move {
        if done { return None; }
        let item = loop {
            if *sd.borrow() {
                return Some((
                    Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "server shutting down during download")),
                    (rx, sd, abort_err, guard, true),
                ));
            }
            tokio::select! {
                biased;
                changed = sd.changed() => if changed.is_err() || *sd.borrow() {
                    return Some((
                        Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "server shutting down during download")),
                        (rx, sd, abort_err, guard, true),
                    ));
                },
                maybe_chunk = rx.recv() => match maybe_chunk {
                    Some(c) => break c,
                    None => {
                        let err_msg = abort_err.lock().unwrap_or_else(|e| e.into_inner()).take();
                        if let Some(msg) = err_msg {
                            return Some((
                                Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, msg)),
                                (rx, sd, abort_err, guard, true),
                            ));
                        }
                        return None;
                    }
                },
            }
        };
        let is_err = item.is_err();
        Some((item, (rx, sd, abort_err, guard, is_err)))
    });
    let mut resp = Response::new(Body::from_stream(body_stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(len) = size && let Ok(v) = HeaderValue::from_str(&len.to_string()) {
        resp.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    let raw_name = path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("file");
    let safe_name: String = raw_name.chars().map(|c| if c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';') { c } else { '_' }).collect();
    let cd = format!("attachment; filename=\"{}\"", if safe_name.is_empty() { "file" } else { &safe_name });
    if let Ok(v) = HeaderValue::from_str(&cd) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    if let Ok(v) = HeaderValue::from_str(&path) {
        resp.headers_mut().insert(header::HeaderName::from_static("x-rsandbox-file-path"), v);
    }
    resp
}

async fn ctrl_fs_read(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(mut req): Json<FsReadRequest>) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    req.max_bytes = validate_fs_read_max_bytes(req.max_bytes)?;
    Ok(Json(ctrl.fs_read(&id, req).await?))
}

async fn ctrl_fs_download(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Json(mut req): Json<FsDownloadRequest>) -> Result<Response> {
    req.path = validate_fs_path(&req.path)?;
    let stream = ctrl.fs_download(&id, req).await?;
    Ok(fs_download_response(stream, ctrl.subscribe_shutdown()))
}

async fn ctrl_session_list(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>) -> Result<impl IntoResponse> {
    Ok(Json(json!({ "sessions": ctrl.session_list(&id).await? })))
}
async fn ctrl_session_exec(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, sid)): AxumPath<(String, String)>, Json(req): Json<SessionExecRequest>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.session_exec(&id, &sid, req).await?))
}
async fn ctrl_session_exec_stream(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, sid)): AxumPath<(String, String)>, Json(req): Json<SessionExecRequest>) -> Result<Response> {
    Ok(ndjson_stream_response(ctrl.session_exec_stream(&id, &sid, req).await?, ctrl.subscribe_shutdown(), "session_ndjson"))
}
async fn ctrl_service_list(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>) -> Result<impl IntoResponse> {
    Ok(Json(json!({ "services": ctrl.service_list(&id).await? })))
}
async fn ctrl_service_logs(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, name)): AxumPath<(String, String)>, Query(q): Query<ServiceLogsQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.service_logs(&id, &name, q).await?))
}
async fn ctrl_snapshot_list(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Query(q): Query<SnapshotOpQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.snapshot_list(&id, q.auto_wake).await?))
}
async fn ctrl_snapshot_restore(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, name)): AxumPath<(String, String)>, Query(q): Query<SnapshotOpQuery>, _: Bytes) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.snapshot_restore(&id, &name, q.auto_wake).await?))
}
async fn ctrl_snapshot_delete(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, name)): AxumPath<(String, String)>, Query(q): Query<SnapshotOpQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.snapshot_delete(&id, &name, q.auto_wake).await?))
}
async fn ctrl_net_events_list(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Query(q): Query<NetEventsQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.net_events_list(&id, q).await?))
}
async fn ctrl_keychain_list(State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>, Query(q): Query<KeychainQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.keychain_list(&id, q.db_path, q.auto_wake).await?))
}
async fn ctrl_keychain_set(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, key)): AxumPath<(String, String)>, Json(req): Json<KeychainSetRequest>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.keychain_set(&id, &validate_keychain_path_key(&key)?, req).await?))
}
async fn ctrl_keychain_get(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, key)): AxumPath<(String, String)>, Query(q): Query<KeychainQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.keychain_get_with_options(&id, &validate_keychain_path_key(&key)?, q.db_path, q.auto_wake, q.raw_ref).await?))
}
async fn ctrl_keychain_delete(State(ctrl): State<Arc<ControllerEngine>>, AxumPath((id, key)): AxumPath<(String, String)>, Query(q): Query<KeychainQuery>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.keychain_delete(&id, &validate_keychain_path_key(&key)?, q.db_path, q.auto_wake).await?))
}

fn validate_origin_header_syntax(headers: &HeaderMap) -> Result<()> {
    for origin_val in headers.get_all(header::ORIGIN) {
        let origin_str = origin_val.to_str().map_err(|_| OrchError::forbidden("invalid Origin header"))?;
        if extract_origin_authority(origin_str).is_none() {
            return Err(OrchError::forbidden(format!("invalid Origin header '{origin_str}'")));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn upgrade_pty_ws(
    uri: &axum::http::Uri,
    headers: HeaderMap,
    enforce_dns_rebinding: bool,
    enforce_same_origin_on_upgrade: bool,
    expected_origin: Option<&str>,
    ticket_signer: &TicketSigner,
    worker: Arc<WorkerEngine>,
    shutdown_rx: watch::Receiver<bool>,
    path_sandbox_id: &str,
    q: PtyWsQuery,
    ws: std::result::Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Result<Response> {
    let has_query_ticket = q.ticket.is_some()
        || uri.query().is_some_and(|raw| raw.split('&').any(|pair| {
            let key = pair.split_once('=').map_or(pair, |(k, _)| k);
            key.eq_ignore_ascii_case("ticket")
        }));
    if has_query_ticket {
        return Err(OrchError::bad_request(
            "PTY ticket must be sent in the initial WebSocket auth message, not URL query string",
        ));
    }
    if enforce_same_origin_on_upgrade || expected_origin.is_some() {
        validate_same_origin_headers(&headers, expected_origin, expected_origin.is_none())?;
    } else {
        validate_origin_header_syntax(&headers)?;
    }
    if enforce_dns_rebinding { check_origin_and_dns_rebinding(&headers, false, true)?; }
    let (cols, rows) = pty::clamp_pty_size(q.cols, q.rows);
    let shell = pty::validate_pty_shell(q.shell.as_deref())?;
    let workdir = pty::validate_pty_workdir(q.workdir.as_deref())?;
    let ws = ws.map_err(|e| OrchError::bad_request(e.to_string()))?;
    let auth_ctx = pty::PtyAuthContext {
        headers,
        expected_origin: expected_origin.map(str::to_string),
        ticket_signer: ticket_signer.clone(),
        path_sandbox_id: path_sandbox_id.to_string(),
    };
    Ok(ws.max_message_size(256 * 1024).max_frame_size(256 * 1024).on_upgrade(move |socket| {
        pty::handle_pty_socket(socket, worker, auth_ctx, cols, rows, shell, workdir, shutdown_rx)
    }))
}

async fn ctrl_pty_ws(
    State(ctrl): State<Arc<ControllerEngine>>, AxumPath(id): AxumPath<String>,
    uri: axum::http::Uri, Query(q): Query<PtyWsQuery>, headers: HeaderMap,
    ws: std::result::Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Result<Response> {
    let lw = ctrl.local_worker().ok_or_else(|| OrchError::bad_request(
        "controller-hosted PTY requires standalone mode; connect via direct_ws_url on multi-node clusters",
    ))?;
    let expected_origin = ctrl.oidc.as_deref().and_then(|o| o.expected_redirect_origin());
    upgrade_pty_ws(&uri, headers, !ctrl.is_auth_required(), true, expected_origin, &ctrl.ticket_signer, Arc::clone(lw), ctrl.subscribe_shutdown(), &id, q, ws)
}

// ---------------- Worker Internal RPC Handlers ----------------

macro_rules! wk_internal_rpc {
    (json: $( $h:ident ($req:ty) => $m:ident ),* $(,)?) => {
        $(
            async fn $h(State(st): State<WorkerAppState>, Json(req): Json<$req>) -> Result<impl IntoResponse> {
                crate::telemetry::record_span_context(Some(&req.sandbox_id), Some(&st.worker.cfg.node_id), Some(req.lease_epoch));
                Ok(Json(st.worker.$m(req).await?))
            }
        )*
    };
    (bool: $( $h:ident ($req:ty) => $m:ident, $key:literal ),* $(,)?) => {
        $(
            async fn $h(State(st): State<WorkerAppState>, Json(req): Json<$req>) -> Result<impl IntoResponse> {
                crate::telemetry::record_span_context(Some(&req.sandbox_id), Some(&st.worker.cfg.node_id), Some(req.lease_epoch));
                let v = st.worker.$m(req).await?;
                Ok(Json(json!({ "ok": true, $key: v })))
            }
        )*
    };
    (stream: $( $h:ident ($req:ty) => $m:ident, $kind:literal ),* $(,)?) => {
        $(
            async fn $h(State(st): State<WorkerAppState>, Json(req): Json<$req>) -> Result<Response> {
                crate::telemetry::record_span_context(Some(&req.sandbox_id), Some(&st.worker.cfg.node_id), Some(req.lease_epoch));
                Ok(ndjson_stream_response(st.worker.$m(req).await?, st.shutdown_rx.clone(), $kind))
            }
        )*
    };
}

wk_internal_rpc!(json:
    wk_internal_wake(WorkerWakeRequest) => wake,
    wk_internal_fork(WorkerForkRpcRequest) => fork_sandbox,
    wk_internal_exec(WorkerExecRpcRequest) => exec,
    wk_internal_fs(WorkerFsRpcRequest) => fs_op,
    wk_internal_db(WorkerDbRpcRequest) => db_op,
    wk_internal_keychain(WorkerKeychainRpcRequest) => keychain_op,
    wk_internal_snapshot(WorkerSnapshotRpcRequest) => snapshot_op,
    wk_internal_net_events(WorkerNetEventsRpcRequest) => net_events_list,
    wk_internal_checkpoint(WorkerCheckpointRpcRequest) => checkpoint,
    wk_internal_shutdown(WorkerShutdownRpcRequest) => shutdown,
    wk_internal_session_create(WorkerSessionCreateRpcRequest) => session_create,
    wk_internal_session_list(WorkerSessionListRpcRequest) => session_list,
    wk_internal_session_exec(WorkerSessionExecRpcRequest) => session_exec,
    wk_internal_service_start(WorkerServiceStartRpcRequest) => service_start,
    wk_internal_service_list(WorkerServiceListRpcRequest) => service_list,
    wk_internal_service_logs(WorkerServiceLogsRpcRequest) => service_logs,
);
wk_internal_rpc!(bool:
    wk_internal_kill_exec(WorkerKillExecRpcRequest) => kill_exec, "killed",
    wk_internal_session_interrupt(WorkerSessionControlRpcRequest) => session_interrupt, "interrupted",
    wk_internal_session_close(WorkerSessionControlRpcRequest) => session_close, "closed",
    wk_internal_service_stop(WorkerServiceStopRpcRequest) => service_stop, "stopped",
);
wk_internal_rpc!(stream:
    wk_internal_exec_stream(WorkerExecRpcRequest) => exec_stream, "exec_ndjson",
    wk_internal_session_exec_stream(WorkerSessionExecRpcRequest) => session_exec_stream, "session_ndjson",
);

async fn wk_healthz(State(st): State<WorkerAppState>) -> impl IntoResponse {
    Json(json!({ "ok": true, "node_id": st.worker.cfg.node_id, "fenced": st.worker.is_fenced() }))
}

async fn wk_prometheus_metrics(State(st): State<WorkerAppState>) -> Result<Response> {
    if !st.worker.metrics_enabled() { return render_prometheus_response(false); }
    st.worker.refresh_prometheus_gauges().await;
    render_prometheus_response(true)
}

#[derive(Debug, Default, Deserialize)]
struct ListExecsQuery { #[serde(default)] lease_epoch: Option<u64> }

async fn wk_internal_list_execs(
    State(st): State<WorkerAppState>, AxumPath(sandbox_id): AxumPath<String>, Query(q): Query<ListExecsQuery>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(Some(&sandbox_id), Some(&st.worker.cfg.node_id), q.lease_epoch);
    let list = match q.lease_epoch {
        Some(ep) => st.worker.list_active_execs_fenced(&sandbox_id, ep).await?,
        None => st.worker.list_active_execs(&sandbox_id).await?,
    };
    Ok(Json(list))
}

// ---------------- Worker Direct Lease-Ticket Data-Plane Handlers ----------------

async fn direct_fs(st: &WorkerAppState, c: LeaseTicketClaims, mut req: WorkerFsRpcRequest) -> Result<Json<Value>> {
    req.sandbox_id = c.sandbox_id;
    req.rsandbox_id = c.rsandbox_id;
    req.lease_epoch = c.lease_epoch;
    req.path = validate_fs_path(&req.path)?;
    Ok(Json(st.worker.fs_op(req).await?))
}

async fn direct_db(st: &WorkerAppState, c: LeaseTicketClaims, op: &str, payload: SqlitePayload) -> Result<Json<Value>> {
    Ok(Json(st.worker.db_op(WorkerDbRpcRequest {
        sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch,
        op: op.to_string(), payload, kek_b64: None,
    }).await?))
}

async fn direct_keychain(st: &WorkerAppState, c: LeaseTicketClaims, op: &str, db_path: String, key: Option<String>, value: Option<String>) -> Result<Json<Value>> {
    let mut out = st.worker.keychain_op(WorkerKeychainRpcRequest {
        sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch,
        op: op.to_string(), db_path, key, keys: Vec::new(), value, vault_ref: None, raw_ref: false, kek_b64: None,
    }).await?;
    if let Some(obj) = out.as_object_mut() { obj.remove("_has_vault_refs"); }
    Ok(Json(out))
}

async fn wk_direct_exec(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(exec): Json<ExecRequest>) -> Result<impl IntoResponse> {
    crate::controller::validate_env_map(&exec.env)?;
    Ok(Json(st.worker.exec(WorkerExecRpcRequest { sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, exec, kek_b64: None, display_command: None, resolved_keychain_values: None }).await?))
}

async fn wk_direct_exec_stream(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(exec): Json<ExecRequest>) -> Result<Response> {
    crate::controller::validate_env_map(&exec.env)?;
    let rx = st.worker.exec_stream(WorkerExecRpcRequest { sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, exec, kek_b64: None, display_command: None, resolved_keychain_values: None }).await?;
    Ok(ndjson_stream_response(rx, st.shutdown_rx.clone(), "exec_ndjson"))
}

async fn wk_direct_list_execs(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket) -> Result<impl IntoResponse> {
    Ok(Json(st.worker.list_active_execs_fenced(&c.sandbox_id, c.lease_epoch).await?))
}

async fn wk_direct_kill_exec(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, exec_id)): AxumPath<(String, String)>, _: Bytes) -> Result<impl IntoResponse> {
    let killed = st.worker.kill_exec(WorkerKillExecRpcRequest { sandbox_id: c.sandbox_id, exec_id: exec_id.clone(), lease_epoch: c.lease_epoch }).await?;
    Ok(Json(json!({ "ok": true, "exec_id": exec_id, "killed": killed })))
}

async fn wk_internal_fs_download(State(st): State<WorkerAppState>, Json(mut req): Json<WorkerFsDownloadRpcRequest>) -> Result<Response> {
    req.path = validate_fs_path(&req.path)?;
    crate::telemetry::record_span_context(Some(&req.sandbox_id), Some(&st.worker.cfg.node_id), Some(req.lease_epoch));
    let stream = st.worker.fs_download(req).await?;
    Ok(fs_download_response(stream, st.shutdown_rx.clone()))
}

async fn wk_direct_fs_read(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsReadRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_worker_rpc()?).await
}
async fn wk_direct_fs_download(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsDownloadRequest>) -> Result<Response> {
    let path = validate_fs_path(&r.path)?;
    let stream = st.worker.fs_download(WorkerFsDownloadRpcRequest {
        sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, path, kek_b64: None,
    }).await?;
    Ok(fs_download_response(stream, st.shutdown_rx.clone()))
}
async fn wk_direct_fs_write(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsWriteRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_worker_rpc()?).await
}
async fn wk_direct_fs_list(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsPathRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_list_worker_rpc()?).await
}
async fn wk_direct_fs_delete(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsPathRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_delete_worker_rpc()?).await
}
async fn wk_direct_fs_mkdir(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsMkdirRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_worker_rpc()?).await
}
async fn wk_direct_fs_patch(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsPatchRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_worker_rpc()?).await
}
async fn wk_direct_fs_glob(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsGlobRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_worker_rpc()?).await
}
async fn wk_direct_fs_grep(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<FsGrepRequest>) -> Result<impl IntoResponse> {
    direct_fs(&st, c, r.into_worker_rpc()?).await
}

async fn wk_direct_session_create(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(req): Json<CreateSessionRequest>) -> Result<impl IntoResponse> {
    crate::controller::validate_env_map(&req.env)?;
    Ok((StatusCode::CREATED, Json(st.worker.session_create(WorkerSessionCreateRpcRequest { sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, req, kek_b64: None, resolved_keychain_values: None }).await?)))
}
async fn wk_direct_session_list(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket) -> Result<impl IntoResponse> {
    Ok(Json(json!({ "sessions": st.worker.session_list(WorkerSessionListRpcRequest { sandbox_id: c.sandbox_id, lease_epoch: c.lease_epoch }).await? })))
}
async fn wk_direct_session_exec(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, session_id)): AxumPath<(String, String)>, Json(req): Json<SessionExecRequest>) -> Result<impl IntoResponse> {
    Ok(Json(st.worker.session_exec(WorkerSessionExecRpcRequest { sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, session_id, req, kek_b64: None, require_keychain_isolated: false }).await?))
}
async fn wk_direct_session_exec_stream(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, session_id)): AxumPath<(String, String)>, Json(req): Json<SessionExecRequest>) -> Result<Response> {
    let rx = st.worker.session_exec_stream(WorkerSessionExecRpcRequest { sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, session_id, req, kek_b64: None, require_keychain_isolated: false }).await?;
    Ok(ndjson_stream_response(rx, st.shutdown_rx.clone(), "session_ndjson"))
}
async fn wk_direct_session_interrupt(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, session_id)): AxumPath<(String, String)>, _: Bytes) -> Result<impl IntoResponse> {
    let v = st.worker.session_interrupt(WorkerSessionControlRpcRequest { sandbox_id: c.sandbox_id, lease_epoch: c.lease_epoch, session_id: session_id.clone(), require_keychain_isolated: false }).await?;
    Ok(Json(json!({ "ok": true, "session_id": session_id, "interrupted": v })))
}
async fn wk_direct_session_close(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, session_id)): AxumPath<(String, String)>) -> Result<impl IntoResponse> {
    let v = st.worker.session_close(WorkerSessionControlRpcRequest { sandbox_id: c.sandbox_id, lease_epoch: c.lease_epoch, session_id: session_id.clone(), require_keychain_isolated: false }).await?;
    Ok(Json(json!({ "ok": true, "session_id": session_id, "closed": v })))
}

async fn wk_direct_service_start(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(req): Json<StartServiceRequest>) -> Result<impl IntoResponse> {
    crate::controller::validate_env_map(&req.env)?;
    Ok((StatusCode::CREATED, Json(st.worker.service_start(WorkerServiceStartRpcRequest { sandbox_id: c.sandbox_id, rsandbox_id: c.rsandbox_id, lease_epoch: c.lease_epoch, req, kek_b64: None, resolved_keychain_values: None }).await?)))
}
async fn wk_direct_service_list(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket) -> Result<impl IntoResponse> {
    Ok(Json(json!({ "services": st.worker.service_list(WorkerServiceListRpcRequest { sandbox_id: c.sandbox_id, lease_epoch: c.lease_epoch }).await? })))
}
async fn wk_direct_service_logs(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, name)): AxumPath<(String, String)>, Query(q): Query<ServiceLogsQuery>) -> Result<impl IntoResponse> {
    Ok(Json(st.worker.service_logs(WorkerServiceLogsRpcRequest { sandbox_id: c.sandbox_id, lease_epoch: c.lease_epoch, name, tail: q.tail, since_seq: q.since_seq, require_keychain_isolated: false }).await?))
}
async fn wk_direct_service_stop(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, name)): AxumPath<(String, String)>) -> Result<impl IntoResponse> {
    let v = st.worker.service_stop(WorkerServiceStopRpcRequest { sandbox_id: c.sandbox_id, lease_epoch: c.lease_epoch, name: name.clone(), require_keychain_isolated: false }).await?;
    Ok(Json(json!({ "ok": true, "name": name, "stopped": v })))
}

async fn wk_direct_pty_ws(
    State(st): State<WorkerAppState>, AxumPath(id): AxumPath<String>,
    uri: axum::http::Uri, Query(q): Query<PtyWsQuery>, headers: HeaderMap,
    ws: std::result::Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Result<Response> {
    upgrade_pty_ws(&uri, headers, false, false, None, &st.ticket_signer, Arc::clone(&st.worker), st.shutdown_rx.clone(), &id, q, ws)
}

async fn wk_direct_db_query(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<DbQueryRequest>) -> Result<impl IntoResponse> {
    direct_db(&st, c, "query", r.into_sqlite_payload()).await
}
async fn wk_direct_db_exec(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<DbExecRequest>) -> Result<impl IntoResponse> {
    direct_db(&st, c, "exec", r.into_sqlite_payload()).await
}
async fn wk_direct_db_schema(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Json(r): Json<DbSchemaRequest>) -> Result<impl IntoResponse> {
    direct_db(&st, c, "schema", r.into_sqlite_payload()).await
}

#[derive(Debug, Deserialize)]
struct DirectKeychainQuery { #[serde(default)] db_path: Option<String> }
impl DirectKeychainQuery {
    fn resolved_db_path(self) -> String { self.db_path.unwrap_or_else(|| DEFAULT_SQLITE_DB_PATH.to_string()) }
}

async fn wk_direct_keychain_list(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, Query(q): Query<DirectKeychainQuery>) -> Result<impl IntoResponse> {
    direct_keychain(&st, c, "list", q.resolved_db_path(), None, None).await
}
async fn wk_direct_keychain_set(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, key)): AxumPath<(String, String)>, Json(r): Json<KeychainSetRequest>) -> Result<impl IntoResponse> {
    if r.vault_ref.is_some() {
        return Err(OrchError::forbidden(
            "setting Vault keychain references requires the Controller API so Vault path allowlists are enforced",
        ).with_pre_exec_fallback_safe());
    }
    if st.worker.slot_has_vault_keychain(&c.sandbox_id).await {
        return Err(OrchError::forbidden(
            "modifying keychain entries on a sandbox with Vault references requires the Controller API",
        ).with_pre_exec_fallback_safe());
    }
    let val = r.value.ok_or_else(|| OrchError::bad_request("keychain set requires 'value'"))?;
    direct_keychain(&st, c, "set", r.db_path, Some(validate_keychain_path_key(&key)?), Some(val)).await
}
async fn wk_direct_keychain_get(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, key)): AxumPath<(String, String)>, Query(q): Query<DirectKeychainQuery>) -> Result<impl IntoResponse> {
    let Json(out) = direct_keychain(&st, c, "get", q.resolved_db_path(), Some(validate_keychain_path_key(&key)?), None).await?;
    if out.get("source").and_then(Value::as_str) == Some("vault") || out.get("vault_ref").is_some() {
        return Err(OrchError::forbidden(
            "reading Vault keychain references requires the Controller API",
        ).with_pre_exec_fallback_safe());
    }
    Ok(Json(out))
}
async fn wk_direct_keychain_delete(State(st): State<WorkerAppState>, DirectTicket(c): DirectTicket, AxumPath((_id, key)): AxumPath<(String, String)>, Query(q): Query<DirectKeychainQuery>) -> Result<impl IntoResponse> {
    if st.worker.slot_has_vault_keychain(&c.sandbox_id).await {
        return Err(OrchError::forbidden(
            "deleting keychain entries on a sandbox with Vault references requires the Controller API",
        ).with_pre_exec_fallback_safe());
    }
    direct_keychain(&st, c, "delete", q.resolved_db_path(), Some(validate_keychain_path_key(&key)?), None).await
}
