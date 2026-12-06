use crate::controller::ControllerEngine;
use crate::error::{OrchError, Result};
use crate::mcp;
use crate::model::{
    AuditListQuery, CreateSandboxRequest, CreateSessionRequest, DbExecRequest, DbQueryRequest,
    DbSchemaRequest, ExecRequest, ForkSandboxRequest, FsGlobRequest, FsGrepRequest, FsMkdirRequest,
    FsPatchRequest, FsPathRequest, FsReadRequest, FsWriteRequest, KeychainSetRequest,
    LeaseTicketRequest, MigrateSandboxRequest, NetEventsQuery, PtyTicketRequest, PtyWsQuery,
    PullImageRequest, SandboxProfile, SandboxType, ServiceLogsQuery, SessionExecRequest,
    ShutdownSandboxRequest, SnapshotCreateRequest, SnapshotOpQuery, StartSandboxRequest,
    StartServiceRequest, UiBootstrapResponse, UpdateSandboxRequest, WorkerCheckpointRpcRequest,
    WorkerDbRpcRequest, WorkerExecRpcRequest, WorkerForkRpcRequest, WorkerFsRpcRequest,
    WorkerHeartbeatRequest, WorkerKeychainRpcRequest, WorkerKillExecRpcRequest,
    WorkerNetEventsRpcRequest, WorkerRegisterRequest, WorkerServiceListRpcRequest,
    WorkerServiceLogsRpcRequest, WorkerServiceStartRpcRequest, WorkerServiceStopRpcRequest,
    WorkerSessionControlRpcRequest, WorkerSessionCreateRpcRequest, WorkerSessionExecRpcRequest,
    WorkerSessionListRpcRequest, WorkerShutdownRpcRequest, WorkerSnapshotRpcRequest,
    WorkerWakeRequest,
};
use crate::pty;
use crate::ticket::{LeaseTicketClaims, TicketSigner};
use crate::ui;
use crate::worker::WorkerEngine;
use axum::body::Body;
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::{
    DefaultBodyLimit, FromRequestParts, MatchedPath, Path as AxumPath, Query, Request, State,
};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_util::stream;
use hyper::body::Body as _;
use rsandbox::storage::fs_ops::{MAX_FS_READ_BYTES, workspace_rel_path};
use rsandbox::storage::sqlite::{DEFAULT_SQLITE_DB_PATH, SqlitePayload};
use rsandbox::telemetry::{
    HEADER_REQUEST_ID, sanitize_or_generate_request_id, set_span_parent_from_http,
};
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
    fn default() -> Self {
        Self {
            expose_mcp: true,
            ui_enabled: true,
            ui_dir: None,
        }
    }
}

#[derive(Clone)]
struct UiBootstrapState {
    ctrl: Arc<ControllerEngine>,
    expose_mcp: bool,
}

pub fn build_controller_router(ctrl: Arc<ControllerEngine>) -> Router {
    build_controller_router_with_options(ctrl, ControllerRouterOptions::default())
}

pub fn build_controller_router_with_mcp(ctrl: Arc<ControllerEngine>, expose_mcp: bool) -> Router {
    build_controller_router_with_options(
        ctrl,
        ControllerRouterOptions {
            expose_mcp,
            ..ControllerRouterOptions::default()
        },
    )
}

pub fn build_controller_router_with_options(
    ctrl: Arc<ControllerEngine>,
    opts: ControllerRouterOptions,
) -> Router {
    let public = Router::new()
        .route("/v1/healthz", get(ctrl_healthz))
        .route("/v1/readyz", get(ctrl_readyz))
        .with_state(Arc::clone(&ctrl));

    let ui_bootstrap = Router::new()
        .route("/v1/ui/bootstrap", get(ctrl_ui_bootstrap))
        .with_state(UiBootstrapState {
            ctrl: Arc::clone(&ctrl),
            expose_mcp: opts.expose_mcp,
        });

    let api_routes = Router::new()
        // Metrics (JSON snapshot + Prometheus exposition format on `/metrics`)
        .route("/v1/metrics", get(ctrl_metrics))
        .route("/metrics", get(ctrl_prometheus_metrics))
        // Audit Events (Admin-only)
        .route("/v1/audit", get(ctrl_list_audit))
        // Images (Admin-only; never exposed on /mcp)
        .route("/v1/images", get(ctrl_list_images))
        .route("/v1/images/pull", post(ctrl_pull_image))
        .route("/v1/images/pull/stream", post(ctrl_pull_image_stream))
        .route("/v1/images/{name}", delete(ctrl_delete_image))
        // Profiles
        .route("/v1/profiles", post(ctrl_upsert_profile).get(ctrl_list_profiles))
        .route(
            "/v1/profiles/{name}",
            get(ctrl_get_profile).delete(ctrl_delete_profile),
        )
        // Sandbox Types & MCP Tool Registry
        .route("/v1/types", post(ctrl_upsert_type).get(ctrl_list_types))
        .route("/v1/types/presets", get(ctrl_list_type_presets))
        .route(
            "/v1/types/{name}",
            get(ctrl_get_type).delete(ctrl_delete_type),
        )
        // Sandboxes
        .route(
            "/v1/sandboxes",
            post(ctrl_create_sandbox).get(ctrl_list_sandboxes),
        )
        .route(
            "/v1/sandboxes/{id}",
            get(ctrl_get_sandbox)
                .patch(ctrl_update_sandbox)
                .delete(ctrl_delete_sandbox),
        )
        .route("/v1/sandboxes/{id}/start", post(ctrl_start_sandbox))
        .route("/v1/sandboxes/{id}/wake", post(ctrl_start_sandbox))
        .route("/v1/sandboxes/{id}/exec", post(ctrl_exec_sandbox))
        .route("/v1/sandboxes/{id}/exec/stream", post(ctrl_exec_stream))
        .route("/v1/sandboxes/{id}/execs", get(ctrl_list_execs))
        .route(
            "/v1/sandboxes/{id}/execs/{exec_id}/kill",
            post(ctrl_kill_exec),
        )
        .route("/v1/sandboxes/{id}/fs/read", post(ctrl_fs_read))
        .route(
            "/v1/sandboxes/{id}/fs/write",
            post(ctrl_fs_write).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)),
        )
        .route("/v1/sandboxes/{id}/fs/list", post(ctrl_fs_list))
        .route("/v1/sandboxes/{id}/fs/delete", post(ctrl_fs_delete))
        .route("/v1/sandboxes/{id}/fs/mkdir", post(ctrl_fs_mkdir))
        .route(
            "/v1/sandboxes/{id}/fs/patch",
            post(ctrl_fs_patch).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)),
        )
        .route("/v1/sandboxes/{id}/fs/glob", post(ctrl_fs_glob))
        .route("/v1/sandboxes/{id}/fs/grep", post(ctrl_fs_grep))
        .route("/v1/sandboxes/{id}/fork", post(ctrl_fork_sandbox))
        // Stateful Persistent Execution Sessions (shell / python / node)
        .route(
            "/v1/sandboxes/{id}/sessions",
            post(ctrl_session_create).get(ctrl_session_list),
        )
        .route(
            "/v1/sandboxes/{id}/sessions/{session_id}/exec",
            post(ctrl_session_exec),
        )
        .route(
            "/v1/sandboxes/{id}/sessions/{session_id}/exec/stream",
            post(ctrl_session_exec_stream),
        )
        .route(
            "/v1/sandboxes/{id}/sessions/{session_id}/interrupt",
            post(ctrl_session_interrupt),
        )
        .route(
            "/v1/sandboxes/{id}/sessions/{session_id}",
            delete(ctrl_session_close),
        )
        // Managed Background Services
        .route(
            "/v1/sandboxes/{id}/services",
            post(ctrl_service_start).get(ctrl_service_list),
        )
        .route(
            "/v1/sandboxes/{id}/services/{name}/logs",
            get(ctrl_service_logs),
        )
        .route(
            "/v1/sandboxes/{id}/services/{name}",
            delete(ctrl_service_stop),
        )
        // Snapshots (Admin-only)
        .route(
            "/v1/sandboxes/{id}/snapshots",
            get(ctrl_snapshot_list).post(ctrl_snapshot_create),
        )
        .route(
            "/v1/sandboxes/{id}/snapshots/{snap_name}/restore",
            post(ctrl_snapshot_restore),
        )
        .route(
            "/v1/sandboxes/{id}/snapshots/{snap_name}",
            delete(ctrl_snapshot_delete),
        )
        // Per-CLI NetGateway persisted audit events (Admin-only)
        .route("/v1/sandboxes/{id}/net-events", get(ctrl_net_events_list))
        // Interactive PTY ticket minting (Admin-only; WebSocket upgrade validates ticket)
        .route("/v1/sandboxes/{id}/pty/ticket", post(ctrl_pty_ticket))
        .route("/v1/sandboxes/{id}/db/query", post(ctrl_db_query))
        .route("/v1/sandboxes/{id}/db/exec", post(ctrl_db_exec))
        .route("/v1/sandboxes/{id}/db/schema", post(ctrl_db_schema))
        // Non-MCP Keychain REST API (never exposed on /mcp or /mcp/sandboxes/{id})
        .route("/v1/sandboxes/{id}/keychain", get(ctrl_keychain_list))
        .route(
            "/v1/sandboxes/{id}/keychain/{*key}",
            get(ctrl_keychain_get)
                .put(ctrl_keychain_set)
                .delete(ctrl_keychain_delete)
                .layer(DefaultBodyLimit::max(KEYCHAIN_BODY_LIMIT)),
        )
        .route("/v1/sandboxes/{id}/checkpoint", post(ctrl_checkpoint))
        .route("/v1/sandboxes/{id}/lease-ticket", post(ctrl_lease_ticket))
        .route("/v1/sandboxes/{id}/shutdown", post(ctrl_shutdown))
        .route("/v1/sandboxes/{id}/migrate", post(ctrl_migrate))
        // Nodes
        .route("/v1/nodes", get(ctrl_list_nodes))
        .route("/v1/nodes/{id}/drain", post(ctrl_drain_node))
        .route("/v1/nodes/{id}/uncordon", post(ctrl_uncordon_node))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&ctrl),
            require_api_auth,
        ))
        .with_state(Arc::clone(&ctrl));

    let cluster_routes = Router::new()
        .route("/internal/v1/nodes/register", post(ctrl_register_node))
        .route("/internal/v2/nodes/register", post(ctrl_register_node))
        .route("/internal/v1/nodes/heartbeat", post(ctrl_heartbeat_node))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&ctrl),
            require_ctrl_cluster_auth,
        ))
        .with_state(Arc::clone(&ctrl));

    // Ticket-authenticated WebSocket PTY attach route (browser WebSockets cannot send
    // `Authorization: Bearer`; requires short-lived HMAC PTY ticket minted via Bearer-protected
    // `POST /v1/sandboxes/{id}/pty/ticket` + strict Origin/Host check).
    let pty_ws_routes = Router::new()
        .route("/v1/sandboxes/{id}/pty", get(ctrl_pty_ws))
        .with_state(Arc::clone(&ctrl));

    let mut router = public
        .merge(ui_bootstrap)
        .merge(api_routes)
        .merge(pty_ws_routes)
        .merge(cluster_routes);

    if opts.expose_mcp {
        let mcp_routes = Router::new()
            .route(
                "/mcp",
                post(ctrl_mcp_post)
                    .get(ctrl_mcp_sse)
                    .delete(ctrl_mcp_delete),
            )
            .route(
                "/mcp/sandboxes/{sandbox_id}",
                post(ctrl_mcp_sandbox_post)
                    .get(ctrl_mcp_sandbox_sse)
                    .delete(ctrl_mcp_sandbox_delete),
            )
            .layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT))
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(&ctrl),
                require_mcp_auth,
            ))
            .with_state(Arc::clone(&ctrl));
        router = router.merge(mcp_routes);
    }

    // In standalone mode, also expose `/worker/v1/*` direct ticket routes on the same HTTP server!
    if let Some(lw) = ctrl.local_worker() {
        let ws = WorkerAppState {
            worker: Arc::clone(lw),
            cluster_token: ctrl.cfg.cluster_token.clone(),
            ticket_signer: ctrl.ticket_signer.clone(),
            shutdown_rx: ctrl.subscribe_shutdown(),
        };
        router = router.merge(build_direct_worker_data_routes(ws));
    }

    if opts.ui_enabled {
        router = router.merge(ui::build_ui_router(opts.ui_dir));
    }

    router
        .route_layer(middleware::from_fn(capture_matched_route))
        .layer(middleware::from_fn(observe_controller_http))
        .layer(middleware::from_fn(apply_request_body_timeout))
}

pub fn build_worker_router(
    worker: Arc<WorkerEngine>,
    cluster_token: String,
    ticket_signer: TicketSigner,
) -> Router {
    // Keep a static Sender alive so `shutdown_rx.changed()` stays pending instead of immediately
    // returning `Err(RecvError)` and truncating NDJSON streams.
    static NEVER_SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
    let shutdown_rx = NEVER_SHUTDOWN_TX
        .get_or_init(|| watch::channel(false).0)
        .subscribe();
    build_worker_router_with_shutdown(worker, cluster_token, ticket_signer, shutdown_rx)
}

pub fn build_worker_router_with_shutdown(
    worker: Arc<WorkerEngine>,
    cluster_token: String,
    ticket_signer: TicketSigner,
    shutdown_rx: watch::Receiver<bool>,
) -> Router {
    let st = WorkerAppState {
        worker,
        cluster_token,
        ticket_signer,
        shutdown_rx,
    };

    let public = Router::new()
        .route("/internal/v1/healthz", get(wk_healthz))
        .with_state(st.clone());

    let internal = Router::new()
        .route("/metrics", get(wk_prometheus_metrics))
        .route("/internal/v2/wake", post(wk_internal_wake))
        .route("/internal/v1/fork", post(wk_internal_fork))
        .route("/internal/v1/exec", post(wk_internal_exec))
        .route("/internal/v1/exec/stream", post(wk_internal_exec_stream))
        .route("/internal/v1/execs/{sandbox_id}", get(wk_internal_list_execs))
        .route("/internal/v1/exec/kill", post(wk_internal_kill_exec))
        .route(
            "/internal/v1/fs",
            post(wk_internal_fs).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)),
        )
        .route("/internal/v1/db", post(wk_internal_db))
        .route(
            "/internal/v1/keychain",
            post(wk_internal_keychain).layer(DefaultBodyLimit::max(KEYCHAIN_BODY_LIMIT)),
        )
        .route("/internal/v1/snapshot", post(wk_internal_snapshot))
        .route("/internal/v1/net-events", post(wk_internal_net_events))
        .route(
            "/internal/v1/sessions/create",
            post(wk_internal_session_create),
        )
        .route("/internal/v1/sessions/list", post(wk_internal_session_list))
        .route("/internal/v1/sessions/exec", post(wk_internal_session_exec))
        .route(
            "/internal/v1/sessions/exec/stream",
            post(wk_internal_session_exec_stream),
        )
        .route(
            "/internal/v1/sessions/interrupt",
            post(wk_internal_session_interrupt),
        )
        .route(
            "/internal/v1/sessions/close",
            post(wk_internal_session_close),
        )
        .route(
            "/internal/v1/services/start",
            post(wk_internal_service_start),
        )
        .route("/internal/v1/services/list", post(wk_internal_service_list))
        .route("/internal/v1/services/logs", post(wk_internal_service_logs))
        .route("/internal/v1/services/stop", post(wk_internal_service_stop))
        .route("/internal/v1/checkpoint", post(wk_internal_checkpoint))
        .route("/internal/v1/shutdown", post(wk_internal_shutdown))
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .route_layer(middleware::from_fn_with_state(
            st.clone(),
            require_worker_cluster_auth,
        ))
        .with_state(st.clone());

    public
        .merge(internal)
        .merge(build_direct_worker_data_routes(st))
        .route_layer(middleware::from_fn(capture_matched_route))
        .layer(middleware::from_fn(observe_worker_http))
        .layer(middleware::from_fn(apply_request_body_timeout))
}

fn build_direct_worker_data_routes(st: WorkerAppState) -> Router {
    Router::new()
        .route("/worker/v1/sandboxes/{id}/exec", post(wk_direct_exec))
        .route(
            "/worker/v1/sandboxes/{id}/exec/stream",
            post(wk_direct_exec_stream),
        )
        .route("/worker/v1/sandboxes/{id}/execs", get(wk_direct_list_execs))
        .route(
            "/worker/v1/sandboxes/{id}/execs/{exec_id}/kill",
            post(wk_direct_kill_exec),
        )
        .route("/worker/v1/sandboxes/{id}/fs/read", post(wk_direct_fs_read))
        .route(
            "/worker/v1/sandboxes/{id}/fs/write",
            post(wk_direct_fs_write).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)),
        )
        .route("/worker/v1/sandboxes/{id}/fs/list", post(wk_direct_fs_list))
        .route(
            "/worker/v1/sandboxes/{id}/fs/delete",
            post(wk_direct_fs_delete),
        )
        .route(
            "/worker/v1/sandboxes/{id}/fs/mkdir",
            post(wk_direct_fs_mkdir),
        )
        .route(
            "/worker/v1/sandboxes/{id}/fs/patch",
            post(wk_direct_fs_patch).layer(DefaultBodyLimit::max(FS_WRITE_BODY_LIMIT)),
        )
        .route(
            "/worker/v1/sandboxes/{id}/fs/glob",
            post(wk_direct_fs_glob),
        )
        .route(
            "/worker/v1/sandboxes/{id}/fs/grep",
            post(wk_direct_fs_grep),
        )
        .route(
            "/worker/v1/sandboxes/{id}/sessions",
            post(wk_direct_session_create).get(wk_direct_session_list),
        )
        .route(
            "/worker/v1/sandboxes/{id}/sessions/{session_id}/exec",
            post(wk_direct_session_exec),
        )
        .route(
            "/worker/v1/sandboxes/{id}/sessions/{session_id}/exec/stream",
            post(wk_direct_session_exec_stream),
        )
        .route(
            "/worker/v1/sandboxes/{id}/sessions/{session_id}/interrupt",
            post(wk_direct_session_interrupt),
        )
        .route(
            "/worker/v1/sandboxes/{id}/sessions/{session_id}",
            delete(wk_direct_session_close),
        )
        .route(
            "/worker/v1/sandboxes/{id}/services",
            post(wk_direct_service_start).get(wk_direct_service_list),
        )
        .route(
            "/worker/v1/sandboxes/{id}/services/{name}/logs",
            get(wk_direct_service_logs),
        )
        .route(
            "/worker/v1/sandboxes/{id}/services/{name}",
            delete(wk_direct_service_stop),
        )
        .route("/worker/v1/sandboxes/{id}/pty", get(wk_direct_pty_ws))
        .route(
            "/worker/v1/sandboxes/{id}/db/query",
            post(wk_direct_db_query),
        )
        .route(
            "/worker/v1/sandboxes/{id}/db/exec",
            post(wk_direct_db_exec),
        )
        .route(
            "/worker/v1/sandboxes/{id}/db/schema",
            post(wk_direct_db_schema),
        )
        .route(
            "/worker/v1/sandboxes/{id}/keychain",
            get(wk_direct_keychain_list),
        )
        .route(
            "/worker/v1/sandboxes/{id}/keychain/{*key}",
            get(wk_direct_keychain_get)
                .put(wk_direct_keychain_set)
                .delete(wk_direct_keychain_delete)
                .layer(DefaultBodyLimit::max(KEYCHAIN_BODY_LIMIT)),
        )
        .layer(DefaultBodyLimit::max(CTRL_BODY_LIMIT))
        .with_state(st)
}

// ---------------- Observability Middleware (Tracing / OTLP / Request-ID / Prometheus) ----------------

#[derive(Clone)]
struct MatchedRoute(Arc<str>);

async fn capture_matched_route(req: Request, next: Next) -> Response {
    let matched: Option<Arc<str>> = req
        .extensions()
        .get::<MatchedPath>()
        .map(|m| Arc::from(m.as_str()));
    if let Some(ref route) = matched {
        tracing::Span::current().record("http.route", route.as_ref());
    }
    let mut resp = next.run(req).await;
    if let Some(route) = matched {
        resp.extensions_mut().insert(MatchedRoute(route));
    }
    resp
}

async fn observe_controller_http(req: Request, next: Next) -> Response {
    observe_http_inner("controller", req, next).await
}

async fn observe_worker_http(req: Request, next: Next) -> Response {
    observe_http_inner("worker", req, next).await
}

struct InFlightGuard(Option<&'static str>);

impl InFlightGuard {
    fn enter(role: &'static str) -> Self {
        if crate::telemetry::is_metrics_enabled() {
            metrics::gauge!("rsandboxd_http_requests_in_flight", "role" => role).increment(1.0);
            Self(Some(role))
        } else {
            Self(None)
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if let Some(role) = self.0 {
            metrics::gauge!("rsandboxd_http_requests_in_flight", "role" => role).decrement(1.0);
        }
    }
}

async fn observe_http_inner(role: &'static str, req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = crate::telemetry::normalize_http_method(req.method().as_str());
    let (path_sandbox_id, path_node_id) = crate::telemetry::extract_ids_from_path(req.uri().path());
    let inbound_req_id = req
        .headers()
        .get(HEADER_REQUEST_ID)
        .and_then(|v| v.to_str().ok());
    let req_id = sanitize_or_generate_request_id(inbound_req_id);

    let span = tracing::info_span!(
        "http.request",
        role = role,
        request_id = %req_id,
        sandbox_id = tracing::field::Empty,
        node_id = tracing::field::Empty,
        lease_epoch = tracing::field::Empty,
        http.method = method,
        http.route = tracing::field::Empty,
        http.status_code = tracing::field::Empty
    );
    if let Some(ref sid) = path_sandbox_id {
        span.record("sandbox_id", sid.as_str());
    }
    if let Some(ref nid) = path_node_id {
        span.record("node_id", nid.as_str());
    }
    if req.headers().contains_key("traceparent") {
        set_span_parent_from_http(&span, req.headers());
    }

    let _in_flight = InFlightGuard::enter(role);

    let mut resp = crate::telemetry::CURRENT_REQUEST_ID
        .scope(req_id.clone(), next.run(req))
        .instrument(span.clone())
        .await;

    let route = resp
        .extensions_mut()
        .remove::<MatchedRoute>()
        .map(|r| r.0)
        .unwrap_or_else(|| {
            span.record("http.route", "unmatched");
            Arc::from("unmatched")
        });

    let status = resp.status().as_u16();
    let elapsed = started.elapsed();
    span.record("http.status_code", status);

    if let Ok(hv) = HeaderValue::from_str(&req_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static(HEADER_REQUEST_ID), hv);
    }

    crate::telemetry::record_http_request(role, method, &route, status, elapsed.as_secs_f64());

    let is_probe = matches!(
        route.as_ref(),
        "/v1/healthz"
            | "/v1/readyz"
            | "/v1/ui/bootstrap"
            | "/internal/v1/healthz"
            | "/metrics"
            | "/"
            | "/ui"
            | "/ui/"
            | "/ui/{*path}"
    );
    let _enter = span.enter();
    if status >= 500 {
        tracing::error!(
            status,
            duration_ms = elapsed.as_millis() as u64,
            "http request failed"
        );
    } else if status >= 400 {
        tracing::warn!(
            status,
            duration_ms = elapsed.as_millis() as u64,
            "http request client error"
        );
    } else if is_probe {
        tracing::debug!(
            status,
            duration_ms = elapsed.as_millis() as u64,
            "http probe request completed"
        );
    } else {
        tracing::info!(
            status,
            duration_ms = elapsed.as_millis() as u64,
            "http request completed"
        );
    }

    resp
}

// ---------------- Request-Body Timeout, CSRF/DNS-Rebinding, & Auth Middleware ----------------

/// Wraps an incoming request body with a hard read deadline (preventing Slowloris body-trickle
/// connection exhaustion) while delegating `size_hint()` to Axum's `DefaultBodyLimit` and
/// leaving handler execution and long-lived SSE/NDJSON response streams completely unaffected.
struct TimeoutBody {
    inner: Body,
    deadline: Pin<Box<tokio::time::Sleep>>,
}

impl hyper::body::Body for TimeoutBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Poll::Ready(res) = Pin::new(&mut self.inner).poll_frame(cx) {
            return Poll::Ready(res);
        }
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request body read timed out",
            )))));
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

async fn apply_request_body_timeout(req: Request, next: Next) -> Response {
    if req.body().is_end_stream() {
        return next.run(req).await;
    }
    let path = req.uri().path();
    let timeout = if path.ends_with("/fs/write")
        || path.ends_with("/fs/patch")
        || path == "/internal/v1/fs"
        || path == "/mcp"
        || path.starts_with("/mcp/")
        || path.contains("/keychain/")
        || path == "/internal/v1/keychain"
    {
        LARGE_BODY_READ_TIMEOUT
    } else {
        CTRL_BODY_READ_TIMEOUT
    };
    let (parts, body) = req.into_parts();
    let wrapped = Body::new(TimeoutBody {
        inner: body,
        deadline: Box::pin(tokio::time::sleep(timeout)),
    });
    next.run(Request::from_parts(parts, wrapped)).await
}

fn is_loopback_host(host_port: &str) -> bool {
    let trimmed = host_port.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        h
    } else if let Some((h, port)) = trimmed.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        trimmed
    };
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn extract_origin_authority(origin: &str) -> Option<&str> {
    let authority = origin
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("http://"))
        .map(|_| &origin[7..])
        .or_else(|| {
            origin
                .get(..8)
                .filter(|p| p.eq_ignore_ascii_case("https://"))
                .map(|_| &origin[8..])
        })?;
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return None;
    }
    Some(authority)
}

fn is_loopback_origin(origin: &str) -> bool {
    extract_origin_authority(origin).is_some_and(is_loopback_host)
}

/// Validates browser WebSocket `Origin` headers to prevent Cross-Site WebSocket Hijacking (CSWSH).
/// Permits loopback origins (local UI/dev servers) or exact same-authority matches with `Host`.
fn check_ws_origin(headers: &HeaderMap) -> Result<()> {
    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    for origin_val in headers.get_all(header::ORIGIN) {
        let origin_str = origin_val
            .to_str()
            .map_err(|_| OrchError::forbidden("invalid Origin header"))?;
        let Some(authority) = extract_origin_authority(origin_str) else {
            return Err(OrchError::forbidden(format!(
                "cross-origin WebSocket request from '{origin_str}' is forbidden"
            )));
        };
        let same_host = host_header.is_some_and(|h| authority.eq_ignore_ascii_case(h));
        if !is_loopback_host(authority) && !same_host {
            return Err(OrchError::forbidden(format!(
                "cross-origin WebSocket request from '{origin_str}' is forbidden"
            )));
        }
    }
    Ok(())
}

fn check_origin_and_dns_rebinding(
    headers: &HeaderMap,
    enforce_origin: bool,
    unauthenticated: bool,
) -> Result<()> {
    if enforce_origin || unauthenticated {
        for origin_val in headers.get_all(header::ORIGIN) {
            let origin_str = origin_val
                .to_str()
                .map_err(|_| OrchError::forbidden("invalid Origin header"))?;
            if !is_loopback_origin(origin_str) {
                return Err(OrchError::forbidden(format!(
                    "cross-origin request from '{origin_str}' is forbidden"
                )));
            }
        }
    }
    if unauthenticated {
        let mut host_count = 0usize;
        for host_val in headers.get_all(header::HOST) {
            host_count += 1;
            if host_count > 1 {
                return Err(OrchError::forbidden(
                    "multiple Host headers rejected on unauthenticated endpoint",
                ));
            }
            let host_str = host_val
                .to_str()
                .map_err(|_| OrchError::forbidden("invalid Host header"))?;
            if !is_loopback_host(host_str) {
                return Err(OrchError::forbidden(format!(
                    "non-loopback Host header '{host_str}' rejected on unauthenticated endpoint (DNS rebinding protection)"
                )));
            }
        }
    }
    Ok(())
}

async fn require_api_auth(
    State(ctrl): State<Arc<ControllerEngine>>,
    req: Request,
    next: Next,
) -> Result<Response> {
    let expected = ctrl.cfg.api_token.as_deref();
    check_origin_and_dns_rebinding(req.headers(), false, expected.is_none())?;
    check_bearer(expected, req.headers())?;
    Ok(next.run(req).await)
}

async fn require_mcp_auth(
    State(ctrl): State<Arc<ControllerEngine>>,
    req: Request,
    next: Next,
) -> Result<Response> {
    let expected = ctrl
        .cfg
        .mcp_token
        .as_deref()
        .or(ctrl.cfg.api_token.as_deref());
    // MCP Streamable HTTP spec: validate Origin header (always) and Host header (when unauthenticated)
    // to block browser CSRF and DNS-rebinding attacks against local/remote MCP endpoints.
    check_origin_and_dns_rebinding(req.headers(), true, expected.is_none())?;
    check_bearer(expected, req.headers())?;

    // Require `Content-Type: application/json` on `POST /mcp*` to block browser simple-request CSRF.
    if *req.method() == Method::POST {
        let is_json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .and_then(|ct| ct.split(';').next())
            .map(str::trim)
            .is_some_and(|mime| mime.eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Ok((
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                Json(json!({
                    "ok": false,
                    "error": {
                        "code": "BAD_REQUEST",
                        "message": "POST /mcp requires Content-Type: application/json"
                    }
                })),
            )
                .into_response());
        }
    }
    Ok(next.run(req).await)
}

async fn require_ctrl_cluster_auth(
    State(ctrl): State<Arc<ControllerEngine>>,
    req: Request,
    next: Next,
) -> Result<Response> {
    check_cluster_auth(&ctrl.cfg.cluster_token, req.headers())?;
    Ok(next.run(req).await)
}

async fn require_worker_cluster_auth(
    State(st): State<WorkerAppState>,
    req: Request,
    next: Next,
) -> Result<Response> {
    check_cluster_auth(&st.cluster_token, req.headers())?;
    Ok(next.run(req).await)
}

fn check_bearer(expected: Option<&str>, headers: &HeaderMap) -> Result<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    if expected.is_empty() {
        return Err(OrchError::unauthorized(
            "API token is misconfigured (empty expected token)",
        ));
    }
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let (scheme, tok) = s.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(tok.trim())
        })
        .filter(|t| !t.is_empty());
    if supplied.is_some_and(|s| rsandbox::crypto::constant_time_eq(s.as_bytes(), expected.as_bytes()))
    {
        Ok(())
    } else {
        Err(OrchError::unauthorized(
            "missing or invalid Bearer API token",
        ))
    }
}

fn check_cluster_auth(expected: &str, headers: &HeaderMap) -> Result<()> {
    if expected.is_empty() {
        return Err(OrchError::unauthorized(
            "cluster token is misconfigured (empty expected token)",
        ));
    }
    let supplied = headers
        .get("X-Cluster-Token")
        .and_then(|v| v.to_str().ok());
    if supplied.is_some_and(|s| rsandbox::crypto::constant_time_eq(s.as_bytes(), expected.as_bytes()))
    {
        Ok(())
    } else {
        Err(OrchError::unauthorized(
            "missing or invalid X-Cluster-Token",
        ))
    }
}

/// Verifies `X-Lease-Ticket` (signature, expiry, node scope, and path `{id}` scope) in
/// `FromRequestParts` — guaranteed to run BEFORE Axum buffers or deserializes any JSON body.
struct DirectTicket(LeaseTicketClaims);

#[derive(Deserialize)]
struct SandboxIdPath {
    id: String,
}

impl FromRequestParts<WorkerAppState> for DirectTicket {
    type Rejection = OrchError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &WorkerAppState,
    ) -> std::result::Result<Self, Self::Rejection> {
        let AxumPath(SandboxIdPath { id }) =
            AxumPath::<SandboxIdPath>::from_request_parts(parts, state)
                .await
                .map_err(|e| OrchError::bad_request(format!("invalid sandbox path: {e}")))?;
        verify_direct_ticket(state, &parts.headers, &id).map(Self)
    }
}

fn verify_direct_ticket(
    st: &WorkerAppState,
    headers: &HeaderMap,
    path_sandbox_id: &str,
) -> Result<LeaseTicketClaims> {
    let tok = headers
        .get("X-Lease-Ticket")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| OrchError::unauthorized("missing X-Lease-Ticket header"))?;
    let claims = st.ticket_signer.verify(tok)?;
    if claims.node_id != st.worker.cfg.node_id {
        return Err(OrchError::forbidden(format!(
            "lease ticket is scoped to node '{}', not '{}'",
            claims.node_id, st.worker.cfg.node_id
        )));
    }
    if claims.sandbox_id != path_sandbox_id {
        return Err(OrchError::forbidden(format!(
            "lease ticket is scoped to sandbox '{}', not '{path_sandbox_id}'",
            claims.sandbox_id
        )));
    }
    crate::telemetry::record_span_context(
        Some(&claims.sandbox_id),
        Some(&claims.node_id),
        Some(claims.lease_epoch),
    );
    Ok(claims)
}

// ---------------- Boundary Validation & Response Helpers ----------------

fn validate_fs_path(path: &str) -> Result<String> {
    let (canonical, _) = workspace_rel_path(path)?;
    Ok(canonical)
}

fn validate_fs_read_max_bytes(max_bytes: usize) -> Result<usize> {
    if max_bytes == 0 || max_bytes > MAX_FS_READ_BYTES {
        return Err(OrchError::bad_request(format!(
            "max_bytes ({max_bytes}) must be between 1 and {MAX_FS_READ_BYTES}"
        )));
    }
    Ok(max_bytes)
}

fn validate_keychain_path_key(raw: &str) -> Result<String> {
    let key = raw.trim_start_matches('/');
    rsandbox::config::validate_keychain_key(key).map_err(|e| OrchError::bad_request(e.message))?;
    Ok(key.to_string())
}

fn ndjson_stream_response<T: serde::Serialize + Send + 'static>(
    rx: mpsc::Receiver<T>,
    shutdown_rx: watch::Receiver<bool>,
    stream_kind: &'static str,
) -> Response {
    let stream_guard = crate::telemetry::track_active_stream(stream_kind);
    let stream = stream::unfold(
        (rx, shutdown_rx, stream_guard),
        |(mut rx, mut sd, guard)| async move {
            let ev = loop {
                if *sd.borrow() {
                    return None;
                }
                tokio::select! {
                    biased;
                    changed = sd.changed() => {
                        if changed.is_err() || *sd.borrow() {
                            return None;
                        }
                    }
                    maybe_ev = rx.recv() => break maybe_ev?,
                }
            };
            let mut line = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
            line.push('\n');
            Some((
                Ok::<Bytes, std::io::Error>(Bytes::from(line)),
                (rx, sd, guard),
            ))
        },
    );
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    resp
}

fn render_prometheus_response(enabled: bool) -> Result<Response> {
    if !enabled {
        return Err(OrchError::not_found(
            "prometheus metrics endpoint is disabled",
        ));
    }
    let body = crate::telemetry::render_prometheus_metrics()
        .ok_or_else(|| OrchError::internal("prometheus metrics recorder unavailable"))?;
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(crate::telemetry::PROMETHEUS_CONTENT_TYPE),
    );
    Ok(resp)
}

// ---------------- Controller Handlers ----------------

async fn ctrl_healthz() -> impl IntoResponse {
    Json(json!({ "ok": true, "status": "healthy" }))
}

async fn ctrl_readyz(State(ctrl): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.readiness().await?))
}

async fn ctrl_ui_bootstrap(
    State(st): State<UiBootstrapState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse> {
    let unauthenticated = st.ctrl.cfg.api_token.is_none();
    check_origin_and_dns_rebinding(&headers, false, unauthenticated)?;
    Ok(Json(UiBootstrapResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        auth_required: st.ctrl.cfg.api_token.is_some(),
        ha_mode: st.ctrl.ha_mode_str().to_string(),
        store_configured: st.ctrl.store_configured(),
        metrics_enabled: st.ctrl.metrics_enabled(),
        mcp_exposed: st.expose_mcp,
    }))
}

async fn ctrl_list_audit(
    State(ctrl): State<Arc<ControllerEngine>>,
    Query(query): Query<AuditListQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.list_audit_events(query).await?))
}

async fn ctrl_metrics(State(ctrl): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.try_metrics().await?))
}

async fn ctrl_prometheus_metrics(State(ctrl): State<Arc<ControllerEngine>>) -> Result<Response> {
    if !ctrl.metrics_enabled() {
        return render_prometheus_response(false);
    }
    if let Ok(snap) = ctrl.try_metrics().await {
        crate::telemetry::refresh_controller_gauges(&snap, ctrl.pg_pool_stats());
    }
    if let Some(lw) = ctrl.local_worker() {
        lw.refresh_prometheus_gauges().await;
    }
    render_prometheus_response(true)
}

async fn ctrl_list_images(State(ctrl): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.list_images().await?))
}

async fn ctrl_pull_image(
    State(ctrl): State<Arc<ControllerEngine>>,
    Json(req): Json<PullImageRequest>,
) -> Result<impl IntoResponse> {
    let manifest = ctrl.pull_image(req).await?;
    Ok((StatusCode::OK, Json(manifest)))
}

async fn ctrl_pull_image_stream(
    State(ctrl): State<Arc<ControllerEngine>>,
    Json(req): Json<PullImageRequest>,
) -> Result<Response> {
    let rx = ctrl.pull_image_stream(req).await?;
    Ok(ndjson_stream_response(
        rx,
        ctrl.subscribe_shutdown(),
        "image_pull_ndjson",
    ))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteImageQuery {
    #[serde(default)]
    force: bool,
}

async fn ctrl_delete_image(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(name): AxumPath<String>,
    Query(q): Query<DeleteImageQuery>,
) -> Result<impl IntoResponse> {
    ctrl.delete_image(&name, q.force).await?;
    Ok(Json(json!({ "ok": true, "deleted": name })))
}

async fn ctrl_upsert_profile(
    State(ctrl): State<Arc<ControllerEngine>>,
    Json(mut raw): Json<Value>,
) -> Result<impl IntoResponse> {
    if let Some(default_ttl) = ctrl.cfg.default_idle_ttl_secs
        && let Some(obj) = raw.as_object_mut()
        && !obj.contains_key("idle_ttl_secs")
    {
        obj.insert("idle_ttl_secs".to_string(), json!(default_ttl));
    }
    let profile: SandboxProfile = serde_json::from_value(raw)
        .map_err(|e| OrchError::bad_request(format!("invalid sandbox profile: {e}")))?;
    Ok(Json(ctrl.upsert_profile(profile).await?))
}

async fn ctrl_list_profiles(State(ctrl): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.try_list_profiles().await?))
}

async fn ctrl_get_profile(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(name): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.get_profile(&name).await?))
}

async fn ctrl_delete_profile(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(name): AxumPath<String>,
) -> Result<impl IntoResponse> {
    ctrl.delete_profile(&name).await?;
    Ok(Json(json!({ "ok": true, "deleted": name })))
}

#[derive(Debug, Deserialize)]
struct DeleteTypeQuery {
    #[serde(default)]
    force: bool,
}

async fn ctrl_upsert_type(
    State(ctrl): State<Arc<ControllerEngine>>,
    Json(stype): Json<SandboxType>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.upsert_type(stype).await?))
}

async fn ctrl_list_types(State(ctrl): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.try_list_types().await?))
}

#[derive(Debug, Default, Deserialize)]
struct TypePresetsQuery {
    #[serde(default)]
    profile: Option<String>,
}

async fn ctrl_list_type_presets(
    State(ctrl): State<Arc<ControllerEngine>>,
    Query(q): Query<TypePresetsQuery>,
) -> Result<impl IntoResponse> {
    let profile = match q.profile.filter(|s| !s.trim().is_empty()) {
        Some(p) => p,
        None => ctrl
            .try_list_profiles()
            .await
            .ok()
            .and_then(|list| list.into_iter().next().map(|p| p.name))
            .unwrap_or_else(|| "default".to_string()),
    };
    Ok(Json(SandboxType::builtin_presets(profile)))
}

async fn ctrl_get_type(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(name): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.get_type(&name).await?))
}

async fn ctrl_delete_type(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(name): AxumPath<String>,
    Query(q): Query<DeleteTypeQuery>,
) -> Result<impl IntoResponse> {
    ctrl.delete_type(&name, q.force).await?;
    Ok(Json(json!({ "ok": true, "deleted": name })))
}

// ---------------- Native MCP Streamable HTTP Handlers ----------------

fn extract_mcp_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic()))
        .map(str::to_string)
}

async fn ctrl_mcp_post(
    State(ctrl): State<Arc<ControllerEngine>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp::handle_mcp_post(ctrl, None, extract_mcp_session_id(&headers), body).await
}

async fn ctrl_mcp_sse(
    State(ctrl): State<Arc<ControllerEngine>>,
    headers: HeaderMap,
) -> Result<Response> {
    mcp::handle_mcp_sse(ctrl, None, extract_mcp_session_id(&headers)).await
}

async fn ctrl_mcp_delete() -> Response {
    mcp::handle_mcp_delete().await
}

async fn ctrl_mcp_sandbox_post(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(sandbox_id): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    mcp::handle_mcp_post(ctrl, Some(sandbox_id), extract_mcp_session_id(&headers), body).await
}

async fn ctrl_mcp_sandbox_sse(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(sandbox_id): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Response> {
    mcp::handle_mcp_sse(ctrl, Some(sandbox_id), extract_mcp_session_id(&headers)).await
}

async fn ctrl_mcp_sandbox_delete(AxumPath(_sandbox_id): AxumPath<String>) -> Response {
    mcp::handle_mcp_delete().await
}

// ---------------- Controller Sandbox & Node Handlers ----------------

async fn ctrl_create_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    headers: HeaderMap,
    Json(req): Json<CreateSandboxRequest>,
) -> Result<impl IntoResponse> {
    let idem_owned = parse_idempotency_key(&headers)?;
    let sbx = ctrl.create_sandbox(req, idem_owned.as_deref()).await?;
    Ok((StatusCode::CREATED, Json(sbx)))
}

async fn ctrl_fork_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    body: Option<Json<ForkSandboxRequest>>,
) -> Result<impl IntoResponse> {
    let idem_owned = parse_idempotency_key(&headers)?;
    let req = body.map(|b| b.0).unwrap_or(ForkSandboxRequest {
        name: None,
        from_snapshot: None,
        profile: None,
        sandbox_type: None,
        start: true,
        copy_keychain: false,
        mounts: None,
        env: Default::default(),
        idle_ttl_secs: None,
        node_selector: Default::default(),
        require_linux_exec: false,
    });
    let sbx = ctrl.fork_sandbox(&id, req, idem_owned.as_deref()).await?;
    Ok((StatusCode::CREATED, Json(sbx)))
}

fn parse_idempotency_key(headers: &HeaderMap) -> Result<Option<String>> {
    match headers.get("Idempotency-Key") {
        None => Ok(None),
        Some(v) => {
            let s = v
                .to_str()
                .map_err(|_| OrchError::bad_request("Idempotency-Key must be valid ASCII/UTF-8"))?;
            let trimmed = s.trim();
            if trimmed.is_empty()
                || trimmed.len() > MAX_IDEMPOTENCY_KEY_BYTES
                || trimmed.chars().any(|c| c.is_control())
            {
                return Err(OrchError::bad_request(format!(
                    "Idempotency-Key must be 1..={MAX_IDEMPOTENCY_KEY_BYTES} printable characters"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

async fn ctrl_list_sandboxes(
    State(ctrl): State<Arc<ControllerEngine>>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.try_list_sandboxes().await?))
}

async fn ctrl_get_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.get_sandbox(&id).await?))
}

async fn ctrl_update_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpdateSandboxRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.update_sandbox(&id, req).await?))
}

#[derive(Debug, Default, Deserialize)]
struct DeleteQuery {
    #[serde(default)]
    keep_remote: bool,
}

async fn ctrl_delete_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<DeleteQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.delete_sandbox(&id, q.keep_remote).await?))
}

async fn ctrl_start_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<StartSandboxRequest>>,
) -> Result<impl IntoResponse> {
    let req = body.map(|b| b.0).unwrap_or_default();
    Ok(Json(ctrl.start_sandbox(&id, req).await?))
}

async fn ctrl_exec_sandbox(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ExecRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.exec_sandbox(&id, req).await?))
}

async fn ctrl_exec_stream(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ExecRequest>,
) -> Result<Response> {
    let rx = ctrl.exec_sandbox_stream(&id, req).await?;
    Ok(ndjson_stream_response(
        rx,
        ctrl.subscribe_shutdown(),
        "exec_ndjson",
    ))
}

async fn ctrl_list_execs(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.list_execs(&id).await?))
}

async fn ctrl_kill_exec(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, exec_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let killed = ctrl.kill_exec(&id, &exec_id).await?;
    Ok(Json(json!({ "ok": true, "exec_id": exec_id, "killed": killed })))
}

async fn ctrl_fs_read(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsReadRequest>,
) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    req.max_bytes = validate_fs_read_max_bytes(req.max_bytes)?;
    Ok(Json(ctrl.fs_read(&id, req).await?))
}

async fn ctrl_fs_write(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsWriteRequest>,
) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    Ok(Json(ctrl.fs_write(&id, req).await?))
}

async fn ctrl_fs_list(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsPathRequest>,
) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    Ok(Json(ctrl.fs_list(&id, req).await?))
}

async fn ctrl_fs_delete(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsPathRequest>,
) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    Ok(Json(ctrl.fs_delete(&id, req).await?))
}

async fn ctrl_fs_mkdir(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsMkdirRequest>,
) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    Ok(Json(ctrl.fs_mkdir(&id, req).await?))
}

async fn ctrl_fs_patch(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsPatchRequest>,
) -> Result<impl IntoResponse> {
    req.path = validate_fs_path(&req.path)?;
    Ok(Json(ctrl.fs_patch(&id, req).await?))
}

async fn ctrl_fs_glob(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsGlobRequest>,
) -> Result<impl IntoResponse> {
    if let Some(ref bp) = req.base_path {
        req.base_path = Some(validate_fs_path(bp)?);
    }
    Ok(Json(ctrl.fs_glob(&id, req).await?))
}

async fn ctrl_fs_grep(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(mut req): Json<FsGrepRequest>,
) -> Result<impl IntoResponse> {
    if let Some(ref bp) = req.base_path {
        req.base_path = Some(validate_fs_path(bp)?);
    }
    Ok(Json(ctrl.fs_grep(&id, req).await?))
}

async fn ctrl_session_create(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<CreateSessionRequest>,
) -> Result<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(ctrl.session_create(&id, req).await?)))
}

async fn ctrl_session_list(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(json!({ "sessions": ctrl.session_list(&id).await? })))
}

async fn ctrl_session_exec(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, session_id)): AxumPath<(String, String)>,
    Json(req): Json<SessionExecRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.session_exec(&id, &session_id, req).await?))
}

async fn ctrl_session_exec_stream(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, session_id)): AxumPath<(String, String)>,
    Json(req): Json<SessionExecRequest>,
) -> Result<Response> {
    let rx = ctrl.session_exec_stream(&id, &session_id, req).await?;
    Ok(ndjson_stream_response(
        rx,
        ctrl.subscribe_shutdown(),
        "session_ndjson",
    ))
}

async fn ctrl_session_interrupt(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, session_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let interrupted = ctrl.session_interrupt(&id, &session_id).await?;
    Ok(Json(json!({ "ok": true, "session_id": session_id, "interrupted": interrupted })))
}

async fn ctrl_session_close(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, session_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let closed = ctrl.session_close(&id, &session_id).await?;
    Ok(Json(json!({ "ok": true, "session_id": session_id, "closed": closed })))
}

async fn ctrl_service_start(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<StartServiceRequest>,
) -> Result<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(ctrl.service_start(&id, req).await?)))
}

async fn ctrl_service_list(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(json!({ "services": ctrl.service_list(&id).await? })))
}

async fn ctrl_service_logs(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, name)): AxumPath<(String, String)>,
    Query(q): Query<ServiceLogsQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.service_logs(&id, &name, q).await?))
}

async fn ctrl_service_stop(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, name)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let stopped = ctrl.service_stop(&id, &name).await?;
    Ok(Json(json!({ "ok": true, "name": name, "stopped": stopped })))
}

async fn ctrl_snapshot_list(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<SnapshotOpQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.snapshot_list(&id, q.auto_wake).await?))
}

async fn ctrl_snapshot_create(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<SnapshotCreateRequest>,
) -> Result<impl IntoResponse> {
    Ok((StatusCode::CREATED, Json(ctrl.snapshot_create(&id, req).await?)))
}

async fn ctrl_snapshot_restore(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, snap_name)): AxumPath<(String, String)>,
    Query(q): Query<SnapshotOpQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(
        ctrl.snapshot_restore(&id, &snap_name, q.auto_wake).await?,
    ))
}

async fn ctrl_snapshot_delete(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, snap_name)): AxumPath<(String, String)>,
    Query(q): Query<SnapshotOpQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(
        ctrl.snapshot_delete(&id, &snap_name, q.auto_wake).await?,
    ))
}

async fn ctrl_net_events_list(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<NetEventsQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.net_events_list(&id, q).await?))
}

async fn ctrl_pty_ticket(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<PtyTicketRequest>>,
) -> Result<impl IntoResponse> {
    let req = body.map(|b| b.0).unwrap_or_default();
    Ok(Json(ctrl.issue_pty_ticket(&id, req).await?))
}

#[allow(clippy::too_many_arguments)]
fn upgrade_pty_ws(
    headers: &HeaderMap,
    enforce_dns_rebinding: bool,
    ticket_signer: &TicketSigner,
    worker: Arc<WorkerEngine>,
    shutdown_rx: watch::Receiver<bool>,
    path_sandbox_id: &str,
    q: PtyWsQuery,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    check_ws_origin(headers)?;
    if enforce_dns_rebinding {
        check_origin_and_dns_rebinding(headers, false, true)?;
    }
    let claims = ticket_signer.verify_pty(&q.ticket)?;
    if claims.node_id != worker.cfg.node_id {
        return Err(OrchError::forbidden(format!(
            "PTY ticket is scoped to node '{}', not '{}'",
            claims.node_id, worker.cfg.node_id
        )));
    }
    if claims.sandbox_id != path_sandbox_id {
        return Err(OrchError::forbidden(format!(
            "PTY ticket is scoped to sandbox '{}', not '{path_sandbox_id}'",
            claims.sandbox_id
        )));
    }
    crate::telemetry::record_span_context(
        Some(&claims.sandbox_id),
        Some(&claims.node_id),
        Some(claims.lease_epoch),
    );
    let (cols, rows) = pty::clamp_pty_size(q.cols, q.rows);
    let shell = pty::validate_pty_shell(q.shell.as_deref())?;
    let workdir = pty::validate_pty_workdir(q.workdir.as_deref())?;
    Ok(ws.on_upgrade(move |socket| {
        pty::handle_pty_socket(
            socket,
            worker,
            claims.sandbox_id,
            claims.rsandbox_id,
            claims.lease_epoch,
            cols,
            rows,
            shell,
            workdir,
            shutdown_rx,
        )
    }))
}

async fn ctrl_pty_ws(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<PtyWsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    let Some(lw) = ctrl.local_worker() else {
        return Err(OrchError::bad_request(
            "controller-hosted PTY requires standalone mode; connect via direct_ws_url on multi-node clusters",
        ));
    };
    upgrade_pty_ws(
        &headers,
        ctrl.cfg.api_token.is_none(),
        &ctrl.ticket_signer,
        Arc::clone(lw),
        ctrl.subscribe_shutdown(),
        &id,
        q,
        ws,
    )
}

async fn ctrl_db_query(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DbQueryRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.db_query(&id, req).await?))
}

async fn ctrl_db_exec(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DbExecRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.db_exec(&id, req).await?))
}

async fn ctrl_db_schema(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DbSchemaRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.db_schema(&id, req).await?))
}

#[derive(Debug, Deserialize)]
struct KeychainQuery {
    #[serde(default)]
    db_path: Option<String>,
    #[serde(default = "default_kc_auto_wake")]
    auto_wake: bool,
}

fn default_kc_auto_wake() -> bool {
    true
}

async fn ctrl_keychain_list(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<KeychainQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.keychain_list(&id, q.db_path, q.auto_wake).await?))
}

async fn ctrl_keychain_set(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, key)): AxumPath<(String, String)>,
    Json(req): Json<KeychainSetRequest>,
) -> Result<impl IntoResponse> {
    let key = validate_keychain_path_key(&key)?;
    Ok(Json(ctrl.keychain_set(&id, &key, req).await?))
}

async fn ctrl_keychain_get(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, key)): AxumPath<(String, String)>,
    Query(q): Query<KeychainQuery>,
) -> Result<impl IntoResponse> {
    let key = validate_keychain_path_key(&key)?;
    Ok(Json(
        ctrl.keychain_get(&id, &key, q.db_path, q.auto_wake).await?,
    ))
}

async fn ctrl_keychain_delete(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath((id, key)): AxumPath<(String, String)>,
    Query(q): Query<KeychainQuery>,
) -> Result<impl IntoResponse> {
    let key = validate_keychain_path_key(&key)?;
    Ok(Json(
        ctrl.keychain_delete(&id, &key, q.db_path, q.auto_wake)
            .await?,
    ))
}

async fn ctrl_checkpoint(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.checkpoint_sandbox(&id).await?))
}

async fn ctrl_lease_ticket(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<LeaseTicketRequest>>,
) -> Result<impl IntoResponse> {
    let req = body
        .map(|b| b.0)
        .unwrap_or(LeaseTicketRequest { ttl_secs: 60 });
    Ok(Json(ctrl.issue_lease_ticket(&id, req).await?))
}

async fn ctrl_shutdown(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ShutdownSandboxRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.shutdown_sandbox(&id, req).await?))
}

async fn ctrl_migrate(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<MigrateSandboxRequest>>,
) -> Result<impl IntoResponse> {
    let req = body.map(|b| b.0).unwrap_or_default();
    Ok(Json(ctrl.migrate_sandbox(&id, req).await?))
}

async fn ctrl_list_nodes(State(ctrl): State<Arc<ControllerEngine>>) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.try_list_nodes().await?))
}

async fn ctrl_drain_node(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.drain_node(&id).await?))
}

async fn ctrl_uncordon_node(
    State(ctrl): State<Arc<ControllerEngine>>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.uncordon_node(&id).await?))
}

async fn ctrl_register_node(
    State(ctrl): State<Arc<ControllerEngine>>,
    Json(req): Json<WorkerRegisterRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.register_node(req).await?))
}

async fn ctrl_heartbeat_node(
    State(ctrl): State<Arc<ControllerEngine>>,
    Json(req): Json<WorkerHeartbeatRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(ctrl.heartbeat_node(req).await?))
}

// ---------------- Worker Internal RPC Handlers ----------------

async fn wk_healthz(State(st): State<WorkerAppState>) -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "node_id": st.worker.cfg.node_id,
        "fenced": st.worker.is_fenced(),
    }))
}

async fn wk_internal_wake(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerWakeRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.wake(req).await?))
}

async fn wk_internal_fork(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerForkRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.fork_sandbox(req).await?))
}

async fn wk_internal_exec(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerExecRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.exec(req).await?))
}

async fn wk_internal_exec_stream(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerExecRpcRequest>,
) -> Result<Response> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    let rx = st.worker.exec_stream(req).await?;
    Ok(ndjson_stream_response(
        rx,
        st.shutdown_rx.clone(),
        "exec_ndjson",
    ))
}

#[derive(Debug, Default, Deserialize)]
struct ListExecsQuery {
    #[serde(default)]
    lease_epoch: Option<u64>,
}

async fn wk_internal_list_execs(
    State(st): State<WorkerAppState>,
    AxumPath(sandbox_id): AxumPath<String>,
    Query(q): Query<ListExecsQuery>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&sandbox_id),
        Some(&st.worker.cfg.node_id),
        q.lease_epoch,
    );
    let list = if let Some(epoch) = q.lease_epoch {
        st.worker
            .list_active_execs_fenced(&sandbox_id, epoch)
            .await?
    } else {
        st.worker.list_active_execs(&sandbox_id).await?
    };
    Ok(Json(list))
}

async fn wk_internal_kill_exec(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerKillExecRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    let killed = st.worker.kill_exec(req).await?;
    Ok(Json(json!({ "ok": true, "killed": killed })))
}

async fn wk_internal_fs(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerFsRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.fs_op(req).await?))
}

async fn wk_internal_db(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerDbRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.db_op(req).await?))
}

async fn wk_internal_keychain(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerKeychainRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.keychain_op(req).await?))
}

async fn wk_internal_snapshot(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSnapshotRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.snapshot_op(req).await?))
}

async fn wk_internal_net_events(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerNetEventsRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.net_events_list(req).await?))
}

async fn wk_internal_checkpoint(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerCheckpointRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.checkpoint(req).await?))
}

async fn wk_prometheus_metrics(State(st): State<WorkerAppState>) -> Result<Response> {
    if !st.worker.metrics_enabled() {
        return render_prometheus_response(false);
    }
    st.worker.refresh_prometheus_gauges().await;
    render_prometheus_response(true)
}

async fn wk_internal_shutdown(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerShutdownRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.shutdown(req).await?))
}

async fn wk_internal_session_create(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSessionCreateRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.session_create(req).await?))
}

async fn wk_internal_session_list(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSessionListRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.session_list(req).await?))
}

async fn wk_internal_session_exec(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSessionExecRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.session_exec(req).await?))
}

async fn wk_internal_session_exec_stream(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSessionExecRpcRequest>,
) -> Result<Response> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    let rx = st.worker.session_exec_stream(req).await?;
    Ok(ndjson_stream_response(
        rx,
        st.shutdown_rx.clone(),
        "session_ndjson",
    ))
}

async fn wk_internal_session_interrupt(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSessionControlRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    let interrupted = st.worker.session_interrupt(req).await?;
    Ok(Json(json!({ "ok": true, "interrupted": interrupted })))
}

async fn wk_internal_session_close(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerSessionControlRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    let closed = st.worker.session_close(req).await?;
    Ok(Json(json!({ "ok": true, "closed": closed })))
}

async fn wk_internal_service_start(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerServiceStartRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.service_start(req).await?))
}

async fn wk_internal_service_list(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerServiceListRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.service_list(req).await?))
}

async fn wk_internal_service_logs(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerServiceLogsRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    Ok(Json(st.worker.service_logs(req).await?))
}

async fn wk_internal_service_stop(
    State(st): State<WorkerAppState>,
    Json(req): Json<WorkerServiceStopRpcRequest>,
) -> Result<impl IntoResponse> {
    crate::telemetry::record_span_context(
        Some(&req.sandbox_id),
        Some(&st.worker.cfg.node_id),
        Some(req.lease_epoch),
    );
    let stopped = st.worker.service_stop(req).await?;
    Ok(Json(json!({ "ok": true, "stopped": stopped })))
}

// ---------------- Worker Direct Lease-Ticket Data-Plane Handlers ----------------

#[allow(clippy::too_many_arguments)]
async fn direct_fs_op(
    st: &WorkerAppState,
    claims: LeaseTicketClaims,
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
) -> Result<Json<Value>> {
    let canonical = validate_fs_path(&path)?;
    Ok(Json(
        st.worker
            .fs_op(WorkerFsRpcRequest {
                sandbox_id: claims.sandbox_id,
                rsandbox_id: claims.rsandbox_id,
                lease_epoch: claims.lease_epoch,
                op: op.to_string(),
                path: canonical,
                content,
                encoding,
                append,
                recursive,
                max_bytes,
                patch_spec,
                dry_run,
                glob_opts,
                grep_opts,
                kek_b64: None,
            })
            .await?,
    ))
}

async fn direct_db_op(
    st: &WorkerAppState,
    claims: LeaseTicketClaims,
    op: &str,
    payload: SqlitePayload,
) -> Result<Json<Value>> {
    Ok(Json(
        st.worker
            .db_op(WorkerDbRpcRequest {
                sandbox_id: claims.sandbox_id,
                rsandbox_id: claims.rsandbox_id,
                lease_epoch: claims.lease_epoch,
                op: op.to_string(),
                payload,
                kek_b64: None,
            })
            .await?,
    ))
}

async fn direct_keychain_op(
    st: &WorkerAppState,
    claims: LeaseTicketClaims,
    op: &str,
    db_path: String,
    key: Option<String>,
    value: Option<String>,
) -> Result<Json<Value>> {
    Ok(Json(
        st.worker
            .keychain_op(WorkerKeychainRpcRequest {
                sandbox_id: claims.sandbox_id,
                rsandbox_id: claims.rsandbox_id,
                lease_epoch: claims.lease_epoch,
                op: op.to_string(),
                db_path,
                key,
                keys: Vec::new(),
                value,
                kek_b64: None,
            })
            .await?,
    ))
}

async fn wk_direct_exec(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(exec): Json<ExecRequest>,
) -> Result<impl IntoResponse> {
    crate::controller::validate_env_map(&exec.env)?;
    let resp = st
        .worker
        .exec(WorkerExecRpcRequest {
            sandbox_id: claims.sandbox_id,
            rsandbox_id: claims.rsandbox_id,
            lease_epoch: claims.lease_epoch,
            exec,
            kek_b64: None,
        })
        .await?;
    Ok(Json(resp))
}

async fn wk_direct_exec_stream(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(exec): Json<ExecRequest>,
) -> Result<Response> {
    crate::controller::validate_env_map(&exec.env)?;
    let rx = st
        .worker
        .exec_stream(WorkerExecRpcRequest {
            sandbox_id: claims.sandbox_id,
            rsandbox_id: claims.rsandbox_id,
            lease_epoch: claims.lease_epoch,
            exec,
            kek_b64: None,
        })
        .await?;
    Ok(ndjson_stream_response(
        rx,
        st.shutdown_rx.clone(),
        "exec_ndjson",
    ))
}

async fn wk_direct_list_execs(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
) -> Result<impl IntoResponse> {
    Ok(Json(
        st.worker
            .list_active_execs_fenced(&claims.sandbox_id, claims.lease_epoch)
            .await?,
    ))
}

async fn wk_direct_kill_exec(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, exec_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let killed = st
        .worker
        .kill_exec(WorkerKillExecRpcRequest {
            sandbox_id: claims.sandbox_id,
            exec_id: exec_id.clone(),
            lease_epoch: claims.lease_epoch,
        })
        .await?;
    Ok(Json(json!({ "ok": true, "exec_id": exec_id, "killed": killed })))
}

async fn wk_direct_fs_read(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsReadRequest>,
) -> Result<impl IntoResponse> {
    let max_bytes = validate_fs_read_max_bytes(req.max_bytes)?;
    direct_fs_op(
        &st,
        claims,
        "read",
        req.path,
        None,
        rsandbox::storage::patch::FsContentEncoding::Utf8,
        false,
        false,
        max_bytes,
        None,
        false,
        None,
        None,
    )
    .await
}

async fn wk_direct_fs_write(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsWriteRequest>,
) -> Result<impl IntoResponse> {
    direct_fs_op(
        &st,
        claims,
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
    .await
}

async fn wk_direct_fs_list(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsPathRequest>,
) -> Result<impl IntoResponse> {
    direct_fs_op(
        &st,
        claims,
        "list",
        req.path,
        None,
        rsandbox::storage::patch::FsContentEncoding::Utf8,
        false,
        false,
        0,
        None,
        false,
        None,
        None,
    )
    .await
}

async fn wk_direct_fs_delete(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsPathRequest>,
) -> Result<impl IntoResponse> {
    direct_fs_op(
        &st,
        claims,
        "delete",
        req.path,
        None,
        rsandbox::storage::patch::FsContentEncoding::Utf8,
        false,
        req.recursive,
        0,
        None,
        false,
        None,
        None,
    )
    .await
}

async fn wk_direct_fs_mkdir(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsMkdirRequest>,
) -> Result<impl IntoResponse> {
    direct_fs_op(
        &st,
        claims,
        "mkdir",
        req.path,
        None,
        rsandbox::storage::patch::FsContentEncoding::Utf8,
        false,
        false,
        0,
        None,
        false,
        None,
        None,
    )
    .await
}

async fn wk_direct_fs_patch(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsPatchRequest>,
) -> Result<impl IntoResponse> {
    direct_fs_op(
        &st,
        claims,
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
    .await
}

async fn wk_direct_fs_glob(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsGlobRequest>,
) -> Result<impl IntoResponse> {
    let base_path = match req.base_path {
        Some(bp) => Some(validate_fs_path(&bp)?),
        None => None,
    };
    let path = base_path
        .clone()
        .unwrap_or_else(|| "/workspace".to_string());
    let opts = rsandbox::storage::patch::FsGlobOptions {
        pattern: req.pattern,
        base_path,
        include_dirs: req.include_dirs,
        max_results: req.max_results,
    };
    direct_fs_op(
        &st,
        claims,
        "glob",
        path,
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
    .await
}

async fn wk_direct_fs_grep(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<FsGrepRequest>,
) -> Result<impl IntoResponse> {
    let base_path = match req.base_path {
        Some(bp) => Some(validate_fs_path(&bp)?),
        None => None,
    };
    let path = base_path
        .clone()
        .unwrap_or_else(|| "/workspace".to_string());
    let opts = rsandbox::storage::patch::FsGrepOptions {
        pattern: req.pattern,
        fixed_strings: req.fixed_strings,
        case_insensitive: req.case_insensitive,
        base_path,
        glob: req.glob,
        context_before: req.context_before,
        context_after: req.context_after,
        max_matches: req.max_matches,
        max_file_bytes: req.max_file_bytes,
    };
    direct_fs_op(
        &st,
        claims,
        "grep",
        path,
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
    .await
}

async fn wk_direct_session_create(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<CreateSessionRequest>,
) -> Result<impl IntoResponse> {
    crate::controller::validate_env_map(&req.env)?;
    let info = st
        .worker
        .session_create(WorkerSessionCreateRpcRequest {
            sandbox_id: claims.sandbox_id,
            rsandbox_id: claims.rsandbox_id,
            lease_epoch: claims.lease_epoch,
            req,
            kek_b64: None,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(info)))
}

async fn wk_direct_session_list(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
) -> Result<impl IntoResponse> {
    let sessions = st
        .worker
        .session_list(WorkerSessionListRpcRequest {
            sandbox_id: claims.sandbox_id,
            lease_epoch: claims.lease_epoch,
        })
        .await?;
    Ok(Json(json!({ "sessions": sessions })))
}

async fn wk_direct_session_exec(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, session_id)): AxumPath<(String, String)>,
    Json(req): Json<SessionExecRequest>,
) -> Result<impl IntoResponse> {
    Ok(Json(
        st.worker
            .session_exec(WorkerSessionExecRpcRequest {
                sandbox_id: claims.sandbox_id,
                rsandbox_id: claims.rsandbox_id,
                lease_epoch: claims.lease_epoch,
                session_id,
                req,
                kek_b64: None,
            })
            .await?,
    ))
}

async fn wk_direct_session_exec_stream(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, session_id)): AxumPath<(String, String)>,
    Json(req): Json<SessionExecRequest>,
) -> Result<Response> {
    let rx = st
        .worker
        .session_exec_stream(WorkerSessionExecRpcRequest {
            sandbox_id: claims.sandbox_id,
            rsandbox_id: claims.rsandbox_id,
            lease_epoch: claims.lease_epoch,
            session_id,
            req,
            kek_b64: None,
        })
        .await?;
    Ok(ndjson_stream_response(
        rx,
        st.shutdown_rx.clone(),
        "session_ndjson",
    ))
}

async fn wk_direct_session_interrupt(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, session_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let interrupted = st
        .worker
        .session_interrupt(WorkerSessionControlRpcRequest {
            sandbox_id: claims.sandbox_id,
            lease_epoch: claims.lease_epoch,
            session_id: session_id.clone(),
        })
        .await?;
    Ok(Json(json!({ "ok": true, "session_id": session_id, "interrupted": interrupted })))
}

async fn wk_direct_session_close(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, session_id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let closed = st
        .worker
        .session_close(WorkerSessionControlRpcRequest {
            sandbox_id: claims.sandbox_id,
            lease_epoch: claims.lease_epoch,
            session_id: session_id.clone(),
        })
        .await?;
    Ok(Json(json!({ "ok": true, "session_id": session_id, "closed": closed })))
}

async fn wk_direct_service_start(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<StartServiceRequest>,
) -> Result<impl IntoResponse> {
    crate::controller::validate_env_map(&req.env)?;
    let info = st
        .worker
        .service_start(WorkerServiceStartRpcRequest {
            sandbox_id: claims.sandbox_id,
            rsandbox_id: claims.rsandbox_id,
            lease_epoch: claims.lease_epoch,
            req,
            kek_b64: None,
        })
        .await?;
    Ok((StatusCode::CREATED, Json(info)))
}

async fn wk_direct_service_list(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
) -> Result<impl IntoResponse> {
    let services = st
        .worker
        .service_list(WorkerServiceListRpcRequest {
            sandbox_id: claims.sandbox_id,
            lease_epoch: claims.lease_epoch,
        })
        .await?;
    Ok(Json(json!({ "services": services })))
}

async fn wk_direct_service_logs(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, name)): AxumPath<(String, String)>,
    Query(q): Query<ServiceLogsQuery>,
) -> Result<impl IntoResponse> {
    Ok(Json(
        st.worker
            .service_logs(WorkerServiceLogsRpcRequest {
                sandbox_id: claims.sandbox_id,
                lease_epoch: claims.lease_epoch,
                name,
                tail: q.tail,
                since_seq: q.since_seq,
            })
            .await?,
    ))
}

async fn wk_direct_service_stop(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, name)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse> {
    let stopped = st
        .worker
        .service_stop(WorkerServiceStopRpcRequest {
            sandbox_id: claims.sandbox_id,
            lease_epoch: claims.lease_epoch,
            name: name.clone(),
        })
        .await?;
    Ok(Json(json!({ "ok": true, "name": name, "stopped": stopped })))
}

async fn wk_direct_pty_ws(
    State(st): State<WorkerAppState>,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<PtyWsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    upgrade_pty_ws(
        &headers,
        false,
        &st.ticket_signer,
        Arc::clone(&st.worker),
        st.shutdown_rx.clone(),
        &id,
        q,
        ws,
    )
}

async fn wk_direct_db_query(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<DbQueryRequest>,
) -> Result<impl IntoResponse> {
    direct_db_op(&st, claims, "query", req.into_sqlite_payload()).await
}

async fn wk_direct_db_exec(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<DbExecRequest>,
) -> Result<impl IntoResponse> {
    direct_db_op(&st, claims, "exec", req.into_sqlite_payload()).await
}

async fn wk_direct_db_schema(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Json(req): Json<DbSchemaRequest>,
) -> Result<impl IntoResponse> {
    direct_db_op(&st, claims, "schema", req.into_sqlite_payload()).await
}

#[derive(Debug, Deserialize)]
struct DirectKeychainQuery {
    #[serde(default)]
    db_path: Option<String>,
}

impl DirectKeychainQuery {
    fn resolved_db_path(self) -> String {
        self.db_path
            .unwrap_or_else(|| DEFAULT_SQLITE_DB_PATH.to_string())
    }
}

async fn wk_direct_keychain_list(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    Query(q): Query<DirectKeychainQuery>,
) -> Result<impl IntoResponse> {
    direct_keychain_op(&st, claims, "list", q.resolved_db_path(), None, None).await
}

async fn wk_direct_keychain_set(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, key)): AxumPath<(String, String)>,
    Json(req): Json<KeychainSetRequest>,
) -> Result<impl IntoResponse> {
    let key = validate_keychain_path_key(&key)?;
    direct_keychain_op(&st, claims, "set", req.db_path, Some(key), Some(req.value)).await
}

async fn wk_direct_keychain_get(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, key)): AxumPath<(String, String)>,
    Query(q): Query<DirectKeychainQuery>,
) -> Result<impl IntoResponse> {
    let key = validate_keychain_path_key(&key)?;
    direct_keychain_op(&st, claims, "get", q.resolved_db_path(), Some(key), None).await
}

async fn wk_direct_keychain_delete(
    State(st): State<WorkerAppState>,
    DirectTicket(claims): DirectTicket,
    AxumPath((_id, key)): AxumPath<(String, String)>,
    Query(q): Query<DirectKeychainQuery>,
) -> Result<impl IntoResponse> {
    let key = validate_keychain_path_key(&key)?;
    direct_keychain_op(&st, claims, "delete", q.resolved_db_path(), Some(key), None).await
}
