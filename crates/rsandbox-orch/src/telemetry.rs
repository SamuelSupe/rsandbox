//! Orchestrator observability layer:
//! - Prometheus metrics registry & scrape renderer (`GET /metrics`, **enabled by default**)
//! - Task-local `request_id` context (`X-Request-Id`) propagated across HTTP, WorkerClient, and subprocesses
//! - Unified metric recording helpers with bounded low-cardinality labels.

use crate::model::MetricsSnapshot;
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use std::borrow::Cow;
use std::future::Future;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::Instrument;

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const LATENCY_BUCKETS_SECS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];
const MAX_PATH_ID_BYTES: usize = 128;

static PROM_HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();
static METRICS_ENABLED: AtomicBool = AtomicBool::new(true);

tokio::task_local! {
    /// Active HTTP/RPC request identifier (`X-Request-Id`) propagated automatically to outbound
    /// WorkerClient RPCs and `rsandbox` subprocesses.
    pub static CURRENT_REQUEST_ID: String;
}

/// Returns the active task-local `request_id`, if executing within a tracked request scope.
pub fn current_request_id() -> Option<String> {
    CURRENT_REQUEST_ID.try_with(Clone::clone).ok()
}

/// Spawns a Tokio task while propagating both the current `tracing::Span` (including OTLP trace
/// context) and the active task-local `request_id` (`X-Request-Id`).
pub fn spawn_traced<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let span = tracing::Span::current();
    let instrumented = fut.instrument(span);
    if let Some(req_id) = current_request_id() {
        tokio::spawn(CURRENT_REQUEST_ID.scope(req_id, instrumented))
    } else {
        tokio::spawn(instrumented)
    }
}

/// Records standard structured context fields (`sandbox_id`, `node_id`, `lease_epoch`) onto the
/// current tracing span whenever non-empty values are supplied.
pub fn record_span_context(
    sandbox_id: Option<&str>,
    node_id: Option<&str>,
    lease_epoch: Option<u64>,
) {
    let span = tracing::Span::current();
    if let Some(sid) = sandbox_id
        && !sid.is_empty()
    {
        span.record("sandbox_id", sid);
    }
    if let Some(nid) = node_id
        && !nid.is_empty()
    {
        span.record("node_id", nid);
    }
    if let Some(epoch) = lease_epoch {
        span.record("lease_epoch", epoch);
    }
}

/// RAII gauge guard tracking long-lived streaming HTTP responses (`exec_ndjson`, `mcp_sse`)
/// until EOF or client disconnect.
pub struct StreamGaugeGuard {
    kind: Option<&'static str>,
}

impl Drop for StreamGaugeGuard {
    fn drop(&mut self) {
        if let Some(kind) = self.kind {
            metrics::gauge!("rsandboxd_http_active_streams", "kind" => kind).decrement(1.0);
        }
    }
}

/// Increments `rsandboxd_http_active_streams{kind}` when metrics are enabled and returns an RAII
/// guard that decrements it on stream termination or drop.
pub fn track_active_stream(kind: &'static str) -> StreamGaugeGuard {
    if is_metrics_enabled() {
        metrics::gauge!("rsandboxd_http_active_streams", "kind" => kind).increment(1.0);
        StreamGaugeGuard { kind: Some(kind) }
    } else {
        StreamGaugeGuard { kind: None }
    }
}

/// Normalizes an HTTP method string into a bounded static label to prevent Prometheus cardinality
/// exhaustion from arbitrary RFC 9110 extension methods sent by untrusted clients.
pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        "HEAD" => "HEAD",
        "OPTIONS" => "OPTIONS",
        _ => "OTHER",
    }
}

fn format_http_status(status: u16) -> Cow<'static, str> {
    match status {
        200 => Cow::Borrowed("200"),
        201 => Cow::Borrowed("201"),
        202 => Cow::Borrowed("202"),
        204 => Cow::Borrowed("204"),
        304 => Cow::Borrowed("304"),
        400 => Cow::Borrowed("400"),
        401 => Cow::Borrowed("401"),
        403 => Cow::Borrowed("403"),
        404 => Cow::Borrowed("404"),
        405 => Cow::Borrowed("405"),
        409 => Cow::Borrowed("409"),
        413 => Cow::Borrowed("413"),
        415 => Cow::Borrowed("415"),
        422 => Cow::Borrowed("422"),
        429 => Cow::Borrowed("429"),
        500 => Cow::Borrowed("500"),
        502 => Cow::Borrowed("502"),
        503 => Cow::Borrowed("503"),
        504 => Cow::Borrowed("504"),
        other => Cow::Owned(other.to_string()),
    }
}

/// Sets the global metrics enabled flag (default `true`).
pub fn set_metrics_enabled(enabled: bool) {
    METRICS_ENABLED.store(enabled, Ordering::Relaxed);
}

/// Returns whether Prometheus metrics collection/exposition is globally enabled.
pub fn is_metrics_enabled() -> bool {
    METRICS_ENABLED.load(Ordering::Relaxed)
}

/// Initializes the global Prometheus metrics recorder (idempotent).
///
/// When `enabled == true` (the default), installs `PrometheusBuilder` with curated latency
/// histogram buckets and registers metric descriptions (`# HELP` / `# TYPE`).
pub fn init_prometheus_recorder(enabled: bool) -> Option<PrometheusHandle> {
    set_metrics_enabled(enabled);
    if !enabled {
        return None;
    }
    ensure_prometheus_handle()
}

/// Ensures the global Prometheus recorder is installed and returns its handle for rendering.
pub fn ensure_prometheus_handle() -> Option<PrometheusHandle> {
    PROM_HANDLE
        .get_or_init(|| {
            let builder = PrometheusBuilder::new()
                .set_buckets_for_metric(
                    Matcher::Suffix("_duration_seconds".to_string()),
                    LATENCY_BUCKETS_SECS,
                )
                .unwrap_or_else(|_| PrometheusBuilder::new());
            match builder.install_recorder() {
                Ok(handle) => {
                    describe_all_metrics();
                    Some(handle)
                }
                Err(_) => None,
            }
        })
        .clone()
}

/// Renders the current Prometheus metrics exposition text if metrics are enabled.
pub fn render_prometheus_metrics() -> Option<String> {
    if !is_metrics_enabled() {
        return None;
    }
    let handle = ensure_prometheus_handle()?;
    Some(handle.render())
}

fn describe_all_metrics() {
    metrics::describe_counter!(
        "rsandboxd_http_requests_total",
        "Total HTTP requests handled by rsandboxd"
    );
    metrics::describe_histogram!(
        "rsandboxd_http_request_duration_seconds",
        "HTTP request latency in seconds"
    );
    metrics::describe_gauge!(
        "rsandboxd_http_requests_in_flight",
        "Currently in-flight HTTP requests"
    );
    metrics::describe_gauge!(
        "rsandboxd_http_active_streams",
        "Currently open long-lived HTTP streaming responses (NDJSON/SSE)"
    );
    metrics::describe_gauge!(
        "rsandboxd_reconcile_leader",
        "Controller HA reconciler leadership state (1 = leader, 0 = standby)"
    );
    metrics::describe_gauge!(
        "rsandboxd_sandboxes_state",
        "Number of sandboxes by lifecycle state"
    );
    metrics::describe_gauge!(
        "rsandboxd_nodes_state",
        "Number of worker nodes by health state"
    );
    metrics::describe_counter!(
        "rsandboxd_wake_total",
        "Total sandbox wake and warm-pool claim attempts"
    );
    metrics::describe_histogram!(
        "rsandboxd_wake_duration_seconds",
        "Sandbox wake latency in seconds"
    );
    metrics::describe_counter!(
        "rsandboxd_sandbox_shutdown_total",
        "Total sandbox shutdown operations by mode and outcome"
    );
    metrics::describe_counter!(
        "rsandboxd_auto_hibernations_total",
        "Total idle auto-hibernation sweeps"
    );
    metrics::describe_counter!(
        "rsandboxd_migrations_total",
        "Total sandbox live/offline migrations"
    );
    metrics::describe_counter!(
        "rsandboxd_exec_total",
        "Total sandbox command executions by mode and outcome"
    );
    metrics::describe_histogram!(
        "rsandboxd_exec_duration_seconds",
        "Sandbox command execution duration in seconds"
    );
    metrics::describe_counter!(
        "rsandboxd_exec_oom_kills_total",
        "Total sandbox executions terminated by cgroups v2 OOM killer"
    );
    metrics::describe_counter!(
        "rsandbox_oci_image_pulls_total",
        "Total OCI/Docker image pull operations by outcome"
    );
    metrics::describe_histogram!(
        "rsandbox_oci_pull_duration_seconds",
        "OCI/Docker image pull duration in seconds"
    );
    metrics::describe_counter!(
        "rsandbox_oci_blob_cache_total",
        "OCI layer blob local cache lookups (hit vs miss)"
    );
    metrics::describe_counter!(
        "rsandboxd_exec_pids_rejected_total",
        "Total fork/clone attempts rejected by cgroups v2 pids.max"
    );
    metrics::describe_counter!(
        "rsandboxd_exec_cpu_throttled_microseconds_total",
        "Cumulative CPU throttled microseconds reported by cgroups v2 cpu.stat"
    );
    metrics::describe_counter!(
        "rsandboxd_mcp_requests_total",
        "Total MCP JSON-RPC requests handled by method and outcome"
    );
    metrics::describe_counter!(
        "rsandboxd_mcp_tool_calls_total",
        "Total MCP tool calls by outcome"
    );
    metrics::describe_histogram!(
        "rsandboxd_mcp_tool_duration_seconds",
        "MCP tool call execution latency in seconds"
    );
    metrics::describe_counter!(
        "rsandboxd_pg_tx_total",
        "Total PostgreSQL HA transactions by operation and outcome"
    );
    metrics::describe_histogram!(
        "rsandboxd_pg_tx_duration_seconds",
        "PostgreSQL HA transaction latency in seconds"
    );
    metrics::describe_gauge!(
        "rsandboxd_pg_pool_connections",
        "PostgreSQL connection pool counts by state (idle, in_use, max)"
    );
    metrics::describe_gauge!(
        "rsandboxd_worker_active_sandboxes",
        "Currently active loaded sandbox slots on worker"
    );
    metrics::describe_gauge!(
        "rsandboxd_worker_cache_bytes",
        "Local RO dataset cache bytes used on worker"
    );
    metrics::describe_gauge!(
        "rsandboxd_worker_fenced",
        "Worker self-fencing state (1 = fenced, 0 = healthy)"
    );
    metrics::describe_counter!(
        "rsandbox_sync_ops_total",
        "Total core rsandbox object-store sync operations"
    );
    metrics::describe_histogram!(
        "rsandbox_sync_duration_seconds",
        "Core rsandbox object-store sync latency in seconds"
    );
    metrics::describe_counter!(
        "rsandbox_sync_conflicts_total",
        "Total object-store optimistic concurrency sync conflicts"
    );
    metrics::describe_counter!(
        "rsandbox_net_gateway_events_total",
        "Total Per-CLI NetGateway L4/L7 allow and block events"
    );
    metrics::describe_counter!(
        "rsandbox_sqlite_ops_total",
        "Total sandbox SQLite operations by type and outcome"
    );
    metrics::describe_counter!(
        "rsandbox_linux_exec_total",
        "Total core Linux isolated sandbox executions by outcome"
    );
    metrics::describe_histogram!(
        "rsandbox_linux_exec_duration_seconds",
        "Core Linux isolated sandbox execution duration in seconds"
    );
}

/// Refreshes Controller-level gauges from a freshly computed `MetricsSnapshot` and optional PG pool stats.
pub fn refresh_controller_gauges(
    snap: &MetricsSnapshot,
    pg_pool: Option<(usize, usize, usize)>,
) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::gauge!("rsandboxd_nodes_state", "state" => "ready").set(snap.nodes_ready as f64);
    metrics::gauge!("rsandboxd_nodes_state", "state" => "total").set(snap.nodes_total as f64);
    metrics::gauge!("rsandboxd_nodes_state", "state" => "not_ready")
        .set(snap.nodes_total.saturating_sub(snap.nodes_ready) as f64);

    metrics::gauge!("rsandboxd_sandboxes_state", "state" => "running")
        .set(snap.sandboxes_running as f64);
    metrics::gauge!("rsandboxd_sandboxes_state", "state" => "warm_pooled")
        .set(snap.sandboxes_warm_pooled as f64);
    metrics::gauge!("rsandboxd_sandboxes_state", "state" => "hibernated")
        .set(snap.sandboxes_hibernated as f64);
    metrics::gauge!("rsandboxd_sandboxes_state", "state" => "total")
        .set(snap.sandboxes_total as f64);
    metrics::gauge!("rsandboxd_reconcile_leader")
        .set(if snap.is_reconcile_leader { 1.0 } else { 0.0 });

    if let Some((idle, in_use, max)) = pg_pool {
        metrics::gauge!("rsandboxd_pg_pool_connections", "state" => "idle").set(idle as f64);
        metrics::gauge!("rsandboxd_pg_pool_connections", "state" => "in_use").set(in_use as f64);
        metrics::gauge!("rsandboxd_pg_pool_connections", "state" => "max").set(max as f64);
    }
}

/// Refreshes Worker-level gauges (active slots, cache usage, and self-fencing state).
pub fn refresh_worker_gauges(
    node_id: &str,
    active_sandboxes: usize,
    cache_bytes: u64,
    fenced: bool,
) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::gauge!("rsandboxd_worker_active_sandboxes", "node_id" => node_id.to_string())
        .set(active_sandboxes as f64);
    metrics::gauge!("rsandboxd_worker_cache_bytes", "node_id" => node_id.to_string())
        .set(cache_bytes as f64);
    metrics::gauge!("rsandboxd_worker_fenced", "node_id" => node_id.to_string())
        .set(if fenced { 1.0 } else { 0.0 });
}

pub fn record_http_request(
    role: &'static str,
    method: &str,
    route: &str,
    status: u16,
    duration_secs: f64,
) {
    if !is_metrics_enabled() {
        return;
    }
    let method_label = normalize_http_method(method);
    let status_label = format_http_status(status);
    metrics::counter!(
        "rsandboxd_http_requests_total",
        "role" => role,
        "method" => method_label,
        "route" => route.to_string(),
        "status" => status_label
    )
    .increment(1);
    metrics::histogram!(
        "rsandboxd_http_request_duration_seconds",
        "role" => role,
        "method" => method_label,
        "route" => route.to_string()
    )
    .record(duration_secs);
}

pub fn record_wake(outcome: &'static str, duration_secs: f64) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!("rsandboxd_wake_total", "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_wake_duration_seconds", "outcome" => outcome)
        .record(duration_secs);
}

pub fn record_exec(
    mode: &'static str,
    outcome: &'static str,
    duration_secs: f64,
    oom_killed: bool,
    pids_rejected: Option<u64>,
    cpu_throttled_us: Option<u64>,
) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!("rsandboxd_exec_total", "mode" => mode, "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_exec_duration_seconds", "mode" => mode).record(duration_secs);
    if oom_killed {
        metrics::counter!("rsandboxd_exec_oom_kills_total").increment(1);
    }
    if let Some(rej) = pids_rejected
        && rej > 0
    {
        metrics::counter!("rsandboxd_exec_pids_rejected_total").increment(rej);
    }
    if let Some(us) = cpu_throttled_us
        && us > 0
    {
        metrics::counter!("rsandboxd_exec_cpu_throttled_microseconds_total").increment(us);
    }
}

pub fn record_shutdown(mode: &'static str, outcome: &'static str) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!(
        "rsandboxd_sandbox_shutdown_total",
        "mode" => mode,
        "outcome" => outcome
    )
    .increment(1);
}

pub fn record_auto_hibernate(outcome: &'static str) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!("rsandboxd_auto_hibernations_total", "outcome" => outcome).increment(1);
}

pub fn record_migration(outcome: &'static str) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!("rsandboxd_migrations_total", "outcome" => outcome).increment(1);
}

pub fn record_mcp_request(method: &str, outcome: &'static str) {
    if !is_metrics_enabled() {
        return;
    }
    let bounded_method: &'static str = match method {
        "initialize" => "initialize",
        "notifications/initialized" => "notifications/initialized",
        "notifications/cancelled" => "notifications/cancelled",
        "ping" => "ping",
        "tools/list" => "tools/list",
        "tools/call" => "tools/call",
        "resources/list" => "resources/list",
        "resources/read" => "resources/read",
        "resources/templates/list" => "resources/templates/list",
        "prompts/list" => "prompts/list",
        _ => "other",
    };
    metrics::counter!(
        "rsandboxd_mcp_requests_total",
        "method" => bounded_method,
        "outcome" => outcome
    )
    .increment(1);
}

pub fn record_mcp_tool(outcome: &'static str, duration_secs: f64) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!("rsandboxd_mcp_tool_calls_total", "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_mcp_tool_duration_seconds").record(duration_secs);
}

pub fn record_pg_tx(op: &'static str, outcome: &'static str, duration_secs: f64) {
    if !is_metrics_enabled() {
        return;
    }
    metrics::counter!("rsandboxd_pg_tx_total", "op" => op, "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_pg_tx_duration_seconds", "op" => op).record(duration_secs);
}

fn bounded_path_id(seg: &str) -> Option<&str> {
    (!seg.is_empty()
        && seg.len() <= MAX_PATH_ID_BYTES
        && seg.bytes().all(|b| b.is_ascii_graphic()))
    .then_some(seg)
}

/// Extracts `(sandbox_id, node_id)` from well-known Axum request URI paths for structured log
/// correlation without heap-allocating a segment vector.
pub fn extract_ids_from_path(path: &str) -> (Option<String>, Option<String>) {
    let mut it = path.split('/').filter(|s| !s.is_empty());
    let segs = [it.next(), it.next(), it.next(), it.next()];
    match segs {
        [Some("v1"), Some("sandboxes"), Some(id), _]
        | [Some("worker"), Some("v1"), Some("sandboxes"), Some(id)]
        | [Some("mcp"), Some("sandboxes"), Some(id), _]
        | [Some("internal"), Some("v1"), Some("execs"), Some(id)] => {
            (bounded_path_id(id).map(str::to_string), None)
        }
        [Some("v1"), Some("nodes"), Some(id), _] => {
            (None, bounded_path_id(id).map(str::to_string))
        }
        _ => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass6_http_method_normalization_and_bounded_path_id_extraction() {
        assert_eq!(normalize_http_method("GET"), "GET");
        assert_eq!(normalize_http_method("POST"), "POST");
        assert_eq!(normalize_http_method("DELETE"), "DELETE");
        assert_eq!(normalize_http_method("PROPFIND"), "OTHER");
        assert_eq!(normalize_http_method("X-ATTACKER-RANDOM-999"), "OTHER");

        assert_eq!(
            extract_ids_from_path("/v1/sandboxes/sbx_42/exec"),
            (Some("sbx_42".to_string()), None)
        );
        assert_eq!(
            extract_ids_from_path("/worker/v1/sandboxes/sbx_99/fs/read"),
            (Some("sbx_99".to_string()), None)
        );
        assert_eq!(
            extract_ids_from_path("/v1/nodes/node-1/drain"),
            (None, Some("node-1".to_string()))
        );
        // Oversized (>128B) or control-char path segments are rejected cleanly.
        let huge = format!("/v1/sandboxes/{}/exec", "a".repeat(200));
        assert_eq!(extract_ids_from_path(&huge), (None, None));
        assert_eq!(
            extract_ids_from_path("/v1/sandboxes/bad\nid/exec"),
            (None, None)
        );
    }
}
