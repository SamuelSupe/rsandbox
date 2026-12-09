//! Orchestrator observability layer: Prometheus metrics, task-local `request_id` propagation,
//! and bounded low-cardinality metric helpers.

use crate::model::{AuthMethod, ConsoleRole, MetricsSnapshot};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use std::borrow::Cow;
use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::Instrument;

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

const LATENCY_BUCKETS_SECS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];
const MAX_PATH_ID_BYTES: usize = 128;

static PROM_HANDLE: OnceLock<Option<PrometheusHandle>> = OnceLock::new();
static METRICS_ENABLED: AtomicBool = AtomicBool::new(true);

#[derive(Debug, Clone)]
pub struct RequestAuthContext {
    pub actor: Arc<str>,
    pub role: ConsoleRole,
    pub auth_method: AuthMethod,
}

tokio::task_local! {
    pub static CURRENT_REQUEST_ID: String;
    pub static CURRENT_AUTH_CONTEXT: RequestAuthContext;
}

pub fn current_request_id() -> Option<String> {
    CURRENT_REQUEST_ID.try_with(Clone::clone).ok()
}

pub fn current_auth_context() -> Option<RequestAuthContext> {
    CURRENT_AUTH_CONTEXT.try_with(Clone::clone).ok()
}

pub fn current_actor() -> Option<String> {
    CURRENT_AUTH_CONTEXT.try_with(|c| c.actor.to_string()).ok()
}

pub fn current_role() -> Option<ConsoleRole> {
    CURRENT_AUTH_CONTEXT.try_with(|c| c.role).ok()
}

pub fn spawn_traced<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let instrumented = fut.instrument(tracing::Span::current());
    match (current_request_id(), current_auth_context()) {
        (Some(req_id), Some(auth)) => tokio::spawn(
            CURRENT_REQUEST_ID.scope(req_id, CURRENT_AUTH_CONTEXT.scope(auth, instrumented)),
        ),
        (Some(req_id), None) => tokio::spawn(CURRENT_REQUEST_ID.scope(req_id, instrumented)),
        (None, Some(auth)) => tokio::spawn(CURRENT_AUTH_CONTEXT.scope(auth, instrumented)),
        (None, None) => tokio::spawn(instrumented),
    }
}

pub fn record_span_context(sandbox_id: Option<&str>, node_id: Option<&str>, lease_epoch: Option<u64>) {
    let span = tracing::Span::current();
    if let Some(sid) = sandbox_id.filter(|s| !s.is_empty()) { span.record("sandbox_id", sid); }
    if let Some(nid) = node_id.filter(|s| !s.is_empty()) { span.record("node_id", nid); }
    if let Some(epoch) = lease_epoch { span.record("lease_epoch", epoch); }
}

pub struct StreamGaugeGuard { kind: Option<&'static str> }

impl Drop for StreamGaugeGuard {
    fn drop(&mut self) {
        if let Some(kind) = self.kind {
            metrics::gauge!("rsandboxd_http_active_streams", "kind" => kind).decrement(1.0);
        }
    }
}

pub fn track_active_stream(kind: &'static str) -> StreamGaugeGuard {
    if is_metrics_enabled() {
        metrics::gauge!("rsandboxd_http_active_streams", "kind" => kind).increment(1.0);
        StreamGaugeGuard { kind: Some(kind) }
    } else {
        StreamGaugeGuard { kind: None }
    }
}

pub fn normalize_http_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET", "POST" => "POST", "PUT" => "PUT", "PATCH" => "PATCH",
        "DELETE" => "DELETE", "HEAD" => "HEAD", "OPTIONS" => "OPTIONS", _ => "OTHER",
    }
}

fn format_http_status(status: u16) -> Cow<'static, str> {
    Cow::Borrowed(match status {
        200 => "200", 201 => "201", 202 => "202", 204 => "204", 304 => "304",
        400 => "400", 401 => "401", 403 => "403", 404 => "404", 405 => "405",
        409 => "409", 413 => "413", 415 => "415", 422 => "422", 429 => "429",
        500 => "500", 502 => "502", 503 => "503", 504 => "504",
        other => return Cow::Owned(other.to_string()),
    })
}

pub fn set_metrics_enabled(enabled: bool) { METRICS_ENABLED.store(enabled, Ordering::Relaxed); }
pub fn is_metrics_enabled() -> bool { METRICS_ENABLED.load(Ordering::Relaxed) }

pub fn init_prometheus_recorder(enabled: bool) -> Option<PrometheusHandle> {
    set_metrics_enabled(enabled);
    enabled.then(ensure_prometheus_handle).flatten()
}

pub fn ensure_prometheus_handle() -> Option<PrometheusHandle> {
    PROM_HANDLE.get_or_init(|| {
        let builder = PrometheusBuilder::new()
            .set_buckets_for_metric(Matcher::Suffix("_duration_seconds".to_string()), LATENCY_BUCKETS_SECS)
            .unwrap_or_else(|_| PrometheusBuilder::new());
        builder.install_recorder().ok().inspect(|_| describe_all_metrics())
    }).clone()
}

pub fn render_prometheus_metrics() -> Option<String> {
    is_metrics_enabled().then(|| ensure_prometheus_handle().map(|h| h.render())).flatten()
}

macro_rules! describe_metrics {
    (counter: [$( ($ck:literal, $cd:literal) ),* $(,)?],
     histogram: [$( ($hk:literal, $hd:literal) ),* $(,)?],
     gauge: [$( ($gk:literal, $gd:literal) ),* $(,)?]) => {
        $( metrics::describe_counter!($ck, $cd); )*
        $( metrics::describe_histogram!($hk, $hd); )*
        $( metrics::describe_gauge!($gk, $gd); )*
    };
}

fn describe_all_metrics() {
    describe_metrics!(
        counter: [
            ("rsandboxd_http_requests_total", "Total HTTP requests handled by rsandboxd"),
            ("rsandboxd_wake_total", "Total sandbox wake and warm-pool claim attempts"),
            ("rsandboxd_sandbox_shutdown_total", "Total sandbox shutdown operations by mode and outcome"),
            ("rsandboxd_auto_hibernations_total", "Total idle auto-hibernation sweeps"),
            ("rsandboxd_migrations_total", "Total sandbox live/offline migrations"),
            ("rsandboxd_exec_total", "Total sandbox command executions by mode and outcome"),
            ("rsandboxd_exec_oom_kills_total", "Total sandbox executions terminated by cgroups v2 OOM killer"),
            ("rsandbox_oci_image_pulls_total", "Total OCI/Docker image pull operations by outcome"),
            ("rsandbox_oci_blob_cache_total", "OCI layer blob local cache lookups (hit vs miss)"),
            ("rsandboxd_exec_pids_rejected_total", "Total fork/clone attempts rejected by cgroups v2 pids.max"),
            ("rsandboxd_exec_cpu_throttled_microseconds_total", "Cumulative CPU throttled microseconds reported by cgroups v2 cpu.stat"),
            ("rsandboxd_mcp_requests_total", "Total MCP JSON-RPC requests handled by method and outcome"),
            ("rsandboxd_mcp_tool_calls_total", "Total MCP tool calls by outcome"),
            ("rsandboxd_pg_tx_total", "Total PostgreSQL HA transactions by operation and outcome"),
            ("rsandbox_sync_ops_total", "Total core rsandbox object-store sync operations"),
            ("rsandbox_sync_conflicts_total", "Total object-store optimistic concurrency sync conflicts"),
            ("rsandbox_net_gateway_events_total", "Total Per-CLI NetGateway L4/L7 allow and block events"),
            ("rsandbox_sqlite_ops_total", "Total sandbox SQLite operations by type and outcome"),
            ("rsandbox_linux_exec_total", "Total core Linux isolated sandbox executions by outcome"),
        ],
        histogram: [
            ("rsandboxd_http_request_duration_seconds", "HTTP request latency in seconds"),
            ("rsandboxd_wake_duration_seconds", "Sandbox wake latency in seconds"),
            ("rsandboxd_exec_duration_seconds", "Sandbox command execution duration in seconds"),
            ("rsandbox_oci_pull_duration_seconds", "OCI/Docker image pull duration in seconds"),
            ("rsandboxd_mcp_tool_duration_seconds", "MCP tool call execution latency in seconds"),
            ("rsandboxd_pg_tx_duration_seconds", "PostgreSQL HA transaction latency in seconds"),
            ("rsandbox_sync_duration_seconds", "Core rsandbox object-store sync latency in seconds"),
            ("rsandbox_linux_exec_duration_seconds", "Core Linux isolated sandbox execution duration in seconds"),
        ],
        gauge: [
            ("rsandboxd_http_requests_in_flight", "Currently in-flight HTTP requests"),
            ("rsandboxd_http_active_streams", "Currently open long-lived HTTP streaming responses (NDJSON/SSE)"),
            ("rsandboxd_reconcile_leader", "Controller HA reconciler leadership state (1 = leader, 0 = standby)"),
            ("rsandboxd_sandboxes_state", "Number of sandboxes by lifecycle state"),
            ("rsandboxd_nodes_state", "Number of worker nodes by health state"),
            ("rsandboxd_pg_pool_connections", "PostgreSQL connection pool counts by state (idle, in_use, max)"),
            ("rsandboxd_worker_active_sandboxes", "Currently active loaded sandbox slots on worker"),
            ("rsandboxd_worker_cache_bytes", "Local RO dataset cache bytes used on worker"),
            ("rsandboxd_worker_fenced", "Worker self-fencing state (1 = fenced, 0 = healthy)"),
        ]
    );
}

pub fn refresh_controller_gauges(snap: &MetricsSnapshot, pg_pool: Option<(usize, usize, usize)>) {
    if !is_metrics_enabled() { return; }
    for (s, v) in [("ready", snap.nodes_ready), ("total", snap.nodes_total), ("not_ready", snap.nodes_total.saturating_sub(snap.nodes_ready))] {
        metrics::gauge!("rsandboxd_nodes_state", "state" => s).set(v as f64);
    }
    for (s, v) in [("running", snap.sandboxes_running), ("warm_pooled", snap.sandboxes_warm_pooled), ("hibernated", snap.sandboxes_hibernated), ("total", snap.sandboxes_total)] {
        metrics::gauge!("rsandboxd_sandboxes_state", "state" => s).set(v as f64);
    }
    metrics::gauge!("rsandboxd_reconcile_leader").set(if snap.is_reconcile_leader { 1.0 } else { 0.0 });
    if let Some((idle, in_use, max)) = pg_pool {
        for (s, v) in [("idle", idle), ("in_use", in_use), ("max", max)] {
            metrics::gauge!("rsandboxd_pg_pool_connections", "state" => s).set(v as f64);
        }
    }
}

pub fn refresh_worker_gauges(node_id: &str, active_sandboxes: usize, cache_bytes: u64, fenced: bool) {
    if !is_metrics_enabled() { return; }
    metrics::gauge!("rsandboxd_worker_active_sandboxes", "node_id" => node_id.to_string()).set(active_sandboxes as f64);
    metrics::gauge!("rsandboxd_worker_cache_bytes", "node_id" => node_id.to_string()).set(cache_bytes as f64);
    metrics::gauge!("rsandboxd_worker_fenced", "node_id" => node_id.to_string()).set(if fenced { 1.0 } else { 0.0 });
}

pub fn record_http_request(role: &'static str, method: &str, route: &str, status: u16, duration_secs: f64) {
    if !is_metrics_enabled() { return; }
    let (m, s) = (normalize_http_method(method), format_http_status(status));
    metrics::counter!("rsandboxd_http_requests_total", "role" => role, "method" => m, "route" => route.to_string(), "status" => s).increment(1);
    metrics::histogram!("rsandboxd_http_request_duration_seconds", "role" => role, "method" => m, "route" => route.to_string()).record(duration_secs);
}

pub fn record_wake(outcome: &'static str, duration_secs: f64) {
    if !is_metrics_enabled() { return; }
    metrics::counter!("rsandboxd_wake_total", "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_wake_duration_seconds", "outcome" => outcome).record(duration_secs);
}

pub fn record_exec(
    mode: &'static str, outcome: &'static str, duration_secs: f64,
    oom_killed: bool, pids_rejected: Option<u64>, cpu_throttled_us: Option<u64>,
) {
    if !is_metrics_enabled() { return; }
    metrics::counter!("rsandboxd_exec_total", "mode" => mode, "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_exec_duration_seconds", "mode" => mode).record(duration_secs);
    if oom_killed { metrics::counter!("rsandboxd_exec_oom_kills_total").increment(1); }
    if let Some(rej) = pids_rejected.filter(|&r| r > 0) { metrics::counter!("rsandboxd_exec_pids_rejected_total").increment(rej); }
    if let Some(us) = cpu_throttled_us.filter(|&u| u > 0) { metrics::counter!("rsandboxd_exec_cpu_throttled_microseconds_total").increment(us); }
}

pub fn record_shutdown(mode: &'static str, outcome: &'static str) {
    if is_metrics_enabled() { metrics::counter!("rsandboxd_sandbox_shutdown_total", "mode" => mode, "outcome" => outcome).increment(1); }
}

pub fn record_auto_hibernate(outcome: &'static str) {
    if is_metrics_enabled() { metrics::counter!("rsandboxd_auto_hibernations_total", "outcome" => outcome).increment(1); }
}

pub fn record_migration(outcome: &'static str) {
    if is_metrics_enabled() { metrics::counter!("rsandboxd_migrations_total", "outcome" => outcome).increment(1); }
}

pub fn record_mcp_request(method: &str, outcome: &'static str) {
    if !is_metrics_enabled() { return; }
    let bounded: &'static str = match method {
        "initialize" => "initialize", "notifications/initialized" => "notifications/initialized",
        "notifications/cancelled" => "notifications/cancelled", "ping" => "ping",
        "tools/list" => "tools/list", "tools/call" => "tools/call",
        "resources/list" => "resources/list", "resources/read" => "resources/read",
        "resources/templates/list" => "resources/templates/list", "prompts/list" => "prompts/list",
        _ => "other",
    };
    metrics::counter!("rsandboxd_mcp_requests_total", "method" => bounded, "outcome" => outcome).increment(1);
}

pub fn record_mcp_tool(outcome: &'static str, duration_secs: f64) {
    if !is_metrics_enabled() { return; }
    metrics::counter!("rsandboxd_mcp_tool_calls_total", "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_mcp_tool_duration_seconds").record(duration_secs);
}

pub fn record_pg_tx(op: &'static str, outcome: &'static str, duration_secs: f64) {
    if !is_metrics_enabled() { return; }
    metrics::counter!("rsandboxd_pg_tx_total", "op" => op, "outcome" => outcome).increment(1);
    metrics::histogram!("rsandboxd_pg_tx_duration_seconds", "op" => op).record(duration_secs);
}

fn bounded_path_id(seg: &str) -> Option<&str> {
    (!seg.is_empty() && seg.len() <= MAX_PATH_ID_BYTES && seg.bytes().all(|b| b.is_ascii_graphic())).then_some(seg)
}

pub fn extract_ids_from_path(path: &str) -> (Option<String>, Option<String>) {
    let mut it = path.split('/').filter(|s| !s.is_empty());
    match [it.next(), it.next(), it.next(), it.next()] {
        [Some("v1"), Some("sandboxes"), Some(id), _]
        | [Some("worker"), Some("v1"), Some("sandboxes"), Some(id)]
        | [Some("mcp"), Some("sandboxes"), Some(id), _]
        | [Some("internal"), Some("v1"), Some("execs"), Some(id)] => (bounded_path_id(id).map(str::to_string), None),
        [Some("v1"), Some("nodes"), Some(id), _] => (None, bounded_path_id(id).map(str::to_string)),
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

        assert_eq!(extract_ids_from_path("/v1/sandboxes/sbx_42/exec"), (Some("sbx_42".to_string()), None));
        assert_eq!(extract_ids_from_path("/worker/v1/sandboxes/sbx_99/fs/read"), (Some("sbx_99".to_string()), None));
        assert_eq!(extract_ids_from_path("/v1/nodes/node-1/drain"), (None, Some("node-1".to_string())));
        let huge = format!("/v1/sandboxes/{}/exec", "a".repeat(200));
        assert_eq!(extract_ids_from_path(&huge), (None, None));
        assert_eq!(extract_ids_from_path("/v1/sandboxes/bad\nid/exec"), (None, None));
    }
}
