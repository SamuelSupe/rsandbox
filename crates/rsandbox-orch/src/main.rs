use clap::{Args, Parser, Subcommand};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rsandbox::telemetry::{
    DEFAULT_LOG_LEVEL, HEADER_REQUEST_ID, LogFormat, ObservabilityConfig, OtlpProtocol,
    init_tracing, inject_current_trace_headers, parse_otlp_headers,
    sanitize_or_generate_request_id,
};
use rsandbox_orch::api::{
    ControllerRouterOptions, build_controller_router_with_options, build_worker_router_with_shutdown,
};
use rsandbox_orch::controller::{ControllerConfig, ControllerEngine};
use rsandbox_orch::ctl::{CtlArgs, run_ctl};
use rsandbox_orch::endpoint_pool::{EndpointPool, MAX_HTTP_BODY_BYTES, read_ureq_body_bounded};
use rsandbox_orch::error::{OrchError, OrchErrorCode, Result};
use rsandbox_orch::kms::{KeyProvider, LocalKeyProvider, read_keychain_kek_b64_if_exists};
use rsandbox_orch::mcp_stdio::{McpStdioArgs, run_mcp_stdio};
use rsandbox_orch::model::{WorkerHeartbeatResponse, WorkerRegisterRequest};
use rsandbox_orch::pg_store::{MAX_IDLE_TTL_SECS, PgStore};
use rsandbox_orch::state::StateStore;
use rsandbox_orch::ticket::TicketSigner;
use rsandbox_orch::worker::{
    WorkerConfig, WorkerEngine, WorkerStoreConfig, discover_rsandbox_binary,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::MissedTickBehavior;

const MAX_CONCURRENT_HTTP_CONNS: usize = 2048;
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(25);
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
const BG_TASK_JOIN_TIMEOUT: Duration = Duration::from_secs(5);
const OTLP_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Args)]
struct ObservabilityArgs {
    #[arg(long, global = true, env = "RSANDBOXD_METRICS_ENABLED", default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    metrics_enabled: bool,
    #[arg(long, global = true, env = "RSANDBOXD_LOG_ENABLED", default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    log_enabled: bool,
    #[arg(long, global = true, env = "RSANDBOXD_LOG_LEVEL")]
    log_level: Option<String>,
    #[arg(long, global = true, env = "RSANDBOXD_LOG_FORMAT", value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,
    #[arg(long, global = true, env = "RSANDBOXD_OTLP_ENABLED", default_value_t = false, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    otlp_enabled: bool,
    #[arg(long, global = true, env = "RSANDBOXD_OTLP_ENDPOINT")]
    otlp_endpoint: Option<String>,
    #[arg(long, global = true, env = "RSANDBOXD_OTLP_PROTOCOL", value_enum, default_value_t = OtlpProtocol::HttpProtobuf)]
    otlp_protocol: OtlpProtocol,
    #[arg(long, global = true, env = "RSANDBOXD_OTLP_SERVICE_NAME")]
    otlp_service_name: Option<String>,
    #[arg(long, global = true, env = "RSANDBOXD_OTLP_SAMPLE_RATIO", default_value_t = 1.0)]
    otlp_sample_ratio: f64,
    #[arg(long = "otlp-header", global = true)]
    otlp_headers: Vec<String>,
}

impl ObservabilityArgs {
    fn to_config(&self, default_service: &str, default_log_level: &str, async_runtime: bool) -> Result<ObservabilityConfig> {
        let env_headers = ObservabilityConfig::resolve_env_otlp_headers("RSANDBOXD_OTLP_HEADERS");
        let otlp_headers = parse_otlp_headers(&self.otlp_headers, env_headers.as_deref()).map_err(OrchError::from)?;
        Ok(ObservabilityConfig {
            service_name: ObservabilityConfig::resolve_service_name(self.otlp_service_name.as_deref(), default_service),
            log_enabled: self.log_enabled,
            log_level: self.log_level.clone(),
            default_log_level: default_log_level.to_string(),
            log_format: self.log_format,
            metrics_enabled: self.metrics_enabled,
            otlp_enabled: self.otlp_enabled,
            otlp_endpoint: self.otlp_endpoint.clone(),
            otlp_protocol: self.otlp_protocol,
            otlp_sample_ratio: self.otlp_sample_ratio,
            otlp_headers,
            async_runtime,
        })
    }
}

#[derive(Debug, Parser)]
#[command(name = "rsandboxd", version, about = "Unified single-node and multi-node cluster orchestrator for rsandbox")]
struct Cli {
    #[command(flatten)]
    obs: ObservabilityArgs,
    #[command(subcommand)]
    command: DaemonCommand,
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    Standalone(StandaloneArgs),
    Controller(ControllerArgs),
    Worker(WorkerArgs),
    Ctl(CtlArgs),
    McpStdio(McpStdioArgs),
    MigrateState(MigrateStateArgs),
}

#[derive(Debug, Args)]
struct CommonStoreArgs {
    #[arg(long, env = "RSANDBOX_STORE_URL")] store_url: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_ENDPOINT")] s3_endpoint: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_REGION", default_value = "us-east-1")] s3_region: String,
    #[arg(long, env = "RSANDBOX_S3_ACCESS_KEY")] s3_access_key: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_SECRET_KEY")] s3_secret_key: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_PATH_STYLE", default_value_t = true)] s3_path_style: bool,
}

#[derive(Debug, Args)]
struct CommonControllerArgs {
    #[arg(long, default_value = "127.0.0.1:8080")] listen: SocketAddr,
    #[arg(long, env = "RSANDBOXD_API_TOKEN")] api_token: Option<String>,
    #[arg(long, env = "RSANDBOXD_MCP_TOKEN")] mcp_token: Option<String>,
    #[arg(long, env = "RSANDBOX_KEY_FILE")] key_file: Option<PathBuf>,
    #[arg(long, default_value_t = 2)] reconcile_interval_secs: u64,
    #[arg(long, env = "RSANDBOXD_MAX_RUNNING_SANDBOXES")] max_running_sandboxes: Option<usize>,
    #[arg(long, env = "RSANDBOXD_DEFAULT_IDLE_TTL_SECS")] default_idle_ttl_secs: Option<u64>,
    #[arg(long, env = "RSANDBOXD_DATABASE_URL")] database_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_DB_MAX_CONNECTIONS", default_value_t = 16)] db_max_connections: usize,
    #[arg(long, env = "RSANDBOXD_CONTROLLER_ID")] controller_id: Option<String>,
    #[arg(long, default_value_t = 6)] controller_lease_ttl_secs: u64,
    #[arg(long, env = "RSANDBOXD_UI_ENABLED", default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    ui_enabled: bool,
    #[arg(long, env = "RSANDBOXD_UI_DIR")] ui_dir: Option<PathBuf>,
    #[command(flatten)] store: CommonStoreArgs,
}

impl CommonControllerArgs {
    fn into_config(self, state_dir: PathBuf, cluster_token: String, node_timeout_secs: u64, standalone_direct_url: Option<String>) -> ControllerConfig {
        ControllerConfig {
            state_dir, store_url: self.store.store_url, s3_endpoint: self.store.s3_endpoint,
            s3_region: self.store.s3_region, s3_access_key: self.store.s3_access_key,
            s3_secret_key: self.store.s3_secret_key, s3_path_style: self.store.s3_path_style,
            api_token: self.api_token, mcp_token: self.mcp_token, cluster_token, node_timeout_secs,
            standalone_direct_url, max_running_sandboxes: self.max_running_sandboxes,
            default_idle_ttl_secs: self.default_idle_ttl_secs, database_url: self.database_url,
            db_max_connections: self.db_max_connections, controller_id: self.controller_id,
            controller_lease_ttl_secs: self.controller_lease_ttl_secs,
        }
    }
}

#[derive(Debug, Args)]
struct CommonWorkerRuntimeArgs {
    #[arg(long)] rsandbox_bin: Option<PathBuf>,
    #[arg(long, default_value_t = 32)] max_sandboxes: usize,
    #[arg(long = "allow-host-mount-root")] allow_host_mount_roots: Vec<PathBuf>,
    #[arg(long = "label")] labels: Vec<String>,
    #[arg(long, env = "RSANDBOXD_CGROUP_ROOT")] cgroup_root: Option<PathBuf>,
    #[arg(long, env = "RSANDBOXD_CGROUP_MODE", value_enum, default_value_t = rsandbox::config::CgroupMode::Auto)]
    cgroup_mode: rsandbox::config::CgroupMode,
}

impl CommonWorkerRuntimeArgs {
    fn into_worker_config(
        self, node_id: String, home_dir: PathBuf, store: &CommonStoreArgs, max_cache_mb: u64, lease_ttl_secs: u64,
    ) -> Result<WorkerConfig> {
        Ok(WorkerConfig {
            node_id, rsandbox_bin: discover_rsandbox_binary(self.rsandbox_bin.as_deref()), home_dir,
            store: build_worker_store_cfg(store), max_sandboxes: self.max_sandboxes,
            cache_budget_bytes: max_cache_mb.saturating_mul(1024 * 1024),
            allowed_host_mount_roots: self.allow_host_mount_roots, labels: parse_labels(&self.labels)?,
            lease_ttl_secs, cgroup_root: self.cgroup_root, cgroup_mode: self.cgroup_mode,
        })
    }
}

#[derive(Debug, Args)]
struct StandaloneArgs {
    #[command(flatten)] common: CommonControllerArgs,
    #[arg(long, default_value = "standalone-local")] node_id: String,
    #[arg(long, env = "RSANDBOXD_DATA_DIR")] data_dir: Option<PathBuf>,
    #[arg(long, env = "RSANDBOXD_ADVERTISE_URL")] advertise_url: Option<String>,
    #[arg(long, default_value_t = 2048)] max_cache_mb: u64,
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN")] cluster_token: Option<String>,
    #[command(flatten)] worker_runtime: CommonWorkerRuntimeArgs,
}

#[derive(Debug, Args)]
struct ControllerArgs {
    #[command(flatten)] common: CommonControllerArgs,
    #[arg(long, env = "RSANDBOXD_STATE_DIR")] state_dir: Option<PathBuf>,
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN", default_value = "rsandbox-cluster-secret")] cluster_token: String,
    #[arg(long, default_value_t = 30)] node_timeout_secs: u64,
}

#[derive(Debug, Args)]
struct WorkerArgs {
    #[arg(long)] node_id: String,
    #[arg(long, default_value = "127.0.0.1:8081")] listen: SocketAddr,
    #[arg(long)] advertise_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_CONTROLLER_URL")] controller_url: String,
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN", default_value = "rsandbox-cluster-secret")] cluster_token: String,
    #[arg(long, env = "RSANDBOX_HOME")] home_dir: Option<PathBuf>,
    #[arg(long, default_value_t = 4096)] max_cache_mb: u64,
    #[arg(long, default_value_t = 5)] heartbeat_interval_secs: u64,
    #[arg(long, default_value_t = 25)] lease_ttl_secs: u64,
    #[command(flatten)] worker_runtime: CommonWorkerRuntimeArgs,
    #[command(flatten)] store: CommonStoreArgs,
}

#[derive(Debug, Args)]
struct MigrateStateArgs {
    #[arg(long)] from_state_dir: PathBuf,
    #[arg(long, env = "RSANDBOXD_DATABASE_URL")] database_url: String,
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN", default_value = "rsandbox-cluster-secret")] cluster_token: String,
    #[arg(long, env = "RSANDBOX_KEY_FILE")] key_file: Option<PathBuf>,
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        DaemonCommand::Ctl(args) => run_sync_with_obs(&cli.obs, "rsandboxd-ctl", || run_ctl(args)),
        DaemonCommand::McpStdio(args) => run_sync_with_obs(&cli.obs, "rsandboxd-mcp-stdio", || run_mcp_stdio(args)),
        async_cmd => match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => {
                let out = rt.block_on(dispatch_async(cli.obs, async_cmd));
                rt.shutdown_timeout(OTLP_SHUTDOWN_TIMEOUT);
                out
            }
            Err(e) => Err(OrchError::internal(format!("failed to initialize async runtime: {e}"))),
        },
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run_sync_with_obs(obs: &ObservabilityArgs, service: &str, f: impl FnOnce() -> Result<()>) -> Result<()> {
    let guard = init_tracing(&obs.to_config(service, "warn", false)?).map_err(OrchError::from)?;
    let res = f();
    guard.shutdown();
    res
}

async fn dispatch_async(obs: ObservabilityArgs, cmd: DaemonCommand) -> Result<()> {
    let default_service = match &cmd {
        DaemonCommand::Standalone(_) => "rsandboxd-standalone",
        DaemonCommand::Controller(_) => "rsandboxd-controller",
        DaemonCommand::Worker(_) => "rsandboxd-worker",
        DaemonCommand::MigrateState(_) => "rsandboxd-migrate",
        DaemonCommand::Ctl(_) | DaemonCommand::McpStdio(_) => unreachable!(),
    };
    let obs_cfg = obs.to_config(default_service, DEFAULT_LOG_LEVEL, true)?;
    let _ = rsandbox_orch::telemetry::init_prometheus_recorder(obs_cfg.metrics_enabled);
    let telemetry_guard = init_tracing(&obs_cfg).map_err(OrchError::from)?;

    let res = match cmd {
        DaemonCommand::Standalone(args) => run_standalone(args).await,
        DaemonCommand::Controller(args) => run_controller(args).await,
        DaemonCommand::Worker(args) => run_worker(args).await,
        DaemonCommand::MigrateState(args) => run_migrate_state(args).await,
        DaemonCommand::Ctl(_) | DaemonCommand::McpStdio(_) => unreachable!(),
    };
    if tokio::time::timeout(OTLP_SHUTDOWN_TIMEOUT, tokio::task::spawn_blocking(move || telemetry_guard.shutdown())).await.is_err() {
        eprintln!("warn: OTLP telemetry shutdown exceeded {}s timeout", OTLP_SHUTDOWN_TIMEOUT.as_secs());
    }
    res
}

fn build_local_kms(key_file: Option<&std::path::Path>) -> Result<Arc<LocalKeyProvider>> {
    Ok(Arc::new(LocalKeyProvider::from_sources(key_file, std::env::var("RSANDBOX_MASTER_KEY").ok().as_deref())?))
}

fn validate_listener(listen: SocketAddr, cluster_token: &str, management: Option<(Option<&str>, Option<&str>)>) -> Result<()> {
    if cluster_token.trim().is_empty() {
        return Err(OrchError::bad_request("--cluster-token cannot be empty or whitespace-only"));
    }
    let is_default_cluster = matches!(cluster_token, "rsandbox-cluster-secret" | "rsandbox-standalone-secret");
    if !listen.ip().is_loopback() && is_default_cluster {
        return Err(OrchError::bad_request("a non-loopback listener requires a private --cluster-token"));
    }
    if let Some((admin, mcp)) = management {
        if admin.is_some_and(|a| a.trim().is_empty()) {
            return Err(OrchError::bad_request("--api-token cannot be empty or whitespace-only"));
        }
        if !listen.ip().is_loopback() && admin.is_none_or(|s| s.trim().is_empty()) {
            return Err(OrchError::bad_request("a non-loopback management listener requires --api-token"));
        }
        if (admin.is_some() || mcp.is_some()) && is_default_cluster {
            return Err(OrchError::bad_request("configuring --api-token or --mcp-token requires a private --cluster-token (not the hardcoded default)"));
        }
        if admin == Some(cluster_token) {
            return Err(OrchError::bad_request("use separate administrative and cluster credentials"));
        }
        if let Some(tools) = mcp && (tools.trim().is_empty() || tools == cluster_token || admin.is_none_or(|a| a == tools)) {
            return Err(OrchError::bad_request("--mcp-token requires distinct administrative, cluster and MCP credentials"));
        }
    }
    Ok(())
}

fn validate_controller_timings(
    node_timeout_secs: u64, default_idle_ttl_secs: Option<u64>, controller_lease_ttl_secs: u64, db_max_connections: usize,
) -> Result<()> {
    if node_timeout_secs == 0 || node_timeout_secs > MAX_IDLE_TTL_SECS {
        return Err(OrchError::bad_request(format!("--node-timeout-secs ({node_timeout_secs}) must be between 1 and {MAX_IDLE_TTL_SECS}")));
    }
    if let Some(ttl) = default_idle_ttl_secs && ttl > MAX_IDLE_TTL_SECS {
        return Err(OrchError::bad_request(format!("--default-idle-ttl-secs ({ttl}) exceeds maximum allowed ({MAX_IDLE_TTL_SECS})")));
    }
    if !(2..=300).contains(&controller_lease_ttl_secs) {
        return Err(OrchError::bad_request(format!("--controller-lease-ttl-secs ({controller_lease_ttl_secs}) must be between 2 and 300")));
    }
    if !(2..=256).contains(&db_max_connections) {
        return Err(OrchError::bad_request(format!("--db-max-connections ({db_max_connections}) must be between 2 and 256")));
    }
    Ok(())
}

async fn serve_http_with_limits<F: std::future::Future<Output = ()>>(listener: TcpListener, app: axum::Router, shutdown_fut: F) -> Result<()> {
    let (conn_sd_tx, conn_sd_rx) = tokio::sync::watch::channel(false);
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNS));
    let mut http1_builder = http1::Builder::new();
    http1_builder.timer(TokioTimer::new()).header_read_timeout(HTTP_HEADER_READ_TIMEOUT).max_buf_size(64 * 1024).max_headers(64);

    tokio::pin!(shutdown_fut);
    loop {
        let permit = tokio::select! {
            biased;
            _ = &mut shutdown_fut => break,
            p = Arc::clone(&conn_sem).acquire_owned() => match p { Ok(p) => p, Err(_) => break },
        };
        let (stream, _peer) = tokio::select! {
            biased;
            _ = &mut shutdown_fut => { drop(permit); break; }
            res = listener.accept() => match res {
                Ok(pair) => pair,
                Err(e) => {
                    drop(permit);
                    tracing::warn!(error = %e, "HTTP listener accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let (svc, builder, mut sd_rx) = (TowerToHyperService::new(app.clone()), http1_builder.clone(), conn_sd_rx.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let conn = builder.serve_connection(TokioIo::new(stream), svc).with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => {}
                _ = sd_rx.changed() => { conn.as_mut().graceful_shutdown(); let _ = conn.await; }
            }
        });
    }

    drop(listener);
    let _ = conn_sd_tx.send(true);
    if tokio::time::timeout(GRACEFUL_SHUTDOWN_TIMEOUT, conn_sem.acquire_many(MAX_CONCURRENT_HTTP_CONNS as u32)).await.is_err() {
        tracing::warn!(timeout_secs = GRACEFUL_SHUTDOWN_TIMEOUT.as_secs(), "graceful HTTP drain timed out; terminating remaining connections");
    }
    Ok(())
}

async fn join_handles_bounded(handles: Vec<tokio::task::JoinHandle<()>>) {
    let _ = tokio::time::timeout(BG_TASK_JOIN_TIMEOUT, async { for h in handles { let _ = h.await; } }).await;
}

async fn boot_and_serve_controller(
    common: CommonControllerArgs,
    state_dir: PathBuf,
    cluster_token: String,
    node_timeout_secs: u64,
    embedded_worker: Option<Arc<WorkerEngine>>,
    advertise_url: Option<String>,
) -> Result<()> {
    validate_controller_timings(node_timeout_secs, common.default_idle_ttl_secs, common.controller_lease_ttl_secs, common.db_max_connections)?;
    validate_listener(common.listen, &cluster_token, Some((common.api_token.as_deref(), common.mcp_token.as_deref())))?;
    let kms = build_local_kms(common.key_file.as_deref())?;
    let listen = common.listen;
    // Bind BEFORE initializing PG HA leases so EADDRINUSE never leaks an HA lease.
    let listener = TcpListener::bind(listen).await?;
    let local_addr = listener.local_addr()?;

    let (reconcile_secs, lease_ttl_secs, ui_enabled, ui_dir) = (
        common.reconcile_interval_secs, common.controller_lease_ttl_secs, common.ui_enabled, common.ui_dir.clone(),
    );
    let is_standalone = embedded_worker.is_some();
    let direct_url = is_standalone.then(|| {
        advertise_url.filter(|u| !u.trim().is_empty()).unwrap_or_else(|| format!("http://{local_addr}"))
    });
    let banner = match &direct_url {
        Some(url) => format!("rsandboxd standalone listening on {url}"),
        None => format!("rsandboxd controller listening on http://{local_addr}"),
    };
    let ctrl = ControllerEngine::new_async(
        common.into_config(state_dir, cluster_token, node_timeout_secs, direct_url),
        kms,
        embedded_worker.as_ref().map(Arc::clone),
    ).await?;
    if is_standalone { ctrl.restore_standalone_slots().await?; }

    let (reconcile_sd_tx, reconcile_sd_rx) = tokio::sync::watch::channel(false);
    let (bg_sd_tx, bg_sd_rx) = tokio::sync::watch::channel(false);
    let interval = Duration::from_secs(reconcile_secs.max(1));
    let ha_hb = Duration::from_secs((lease_ttl_secs / 3).clamp(1, 2));

    let mut bg_handles = vec![
        spawn_periodic_loop(bg_sd_rx.clone(), ha_hb, Arc::clone(&ctrl), |c| async move { let _ = c.run_ha_heartbeat_tick().await; }),
        spawn_periodic_loop(reconcile_sd_rx, interval, Arc::clone(&ctrl), |c| async move { c.run_reconcile_tick().await; }),
    ];
    if let Some(ref w) = embedded_worker {
        bg_handles.push(spawn_periodic_loop(bg_sd_rx, interval, Arc::clone(w), |w| async move { w.run_checkpoint_tick().await; }));
    }

    let ui_url = ui_enabled.then(|| format!("http://{listen}/ui/"));
    tracing::info!(listen = %listen, metrics_enabled = ctrl.metrics_enabled(), ui_enabled, ui_url = ui_url.as_deref().unwrap_or("disabled"), "{banner}");
    let app = build_controller_router_with_options(Arc::clone(&ctrl), ControllerRouterOptions {
        expose_mcp: listen.ip().is_loopback() || ctrl.cfg.mcp_token.is_some(), ui_enabled, ui_dir,
    });
    let (ctrl_sd, rec_sd_srv) = (Arc::clone(&ctrl), reconcile_sd_tx.clone());
    serve_http_with_limits(listener, app, async move {
        shutdown_signal().await;
        let _ = rec_sd_srv.send(true);
        ctrl_sd.notify_shutdown();
    }).await?;

    let _ = reconcile_sd_tx.send(true);
    let _ = bg_sd_tx.send(true);
    ctrl.notify_shutdown();
    join_handles_bounded(bg_handles).await;
    let drain_res = match embedded_worker {
        Some(worker) => worker.graceful_drain_all().await,
        None => Ok(()),
    };
    let _ = ctrl.flush_state().await;
    drain_res
}

async fn run_standalone(args: StandaloneArgs) -> Result<()> {
    let cluster_token = match args.cluster_token {
        Some(t) => t,
        None if args.common.database_url.is_some() => {
            return Err(OrchError::bad_request("standalone with --database-url requires an explicit shared --cluster-token"));
        }
        None => rsandbox::crypto::random_token_hex(32)
            .map_err(|e| OrchError::internal(format!("failed generating random standalone cluster token: {e}")))?,
    };
    let base_dir = args.data_dir.unwrap_or_else(|| rsandbox::config::default_home_dir().join("orch-standalone"));
    let worker_cfg = args.worker_runtime.into_worker_config(
        args.node_id, base_dir.join("worker"), &args.common.store, args.max_cache_mb, 0,
    )?;
    let worker = Arc::new(WorkerEngine::new(worker_cfg)?);
    boot_and_serve_controller(args.common, base_dir.join("controller"), cluster_token, 30, Some(worker), args.advertise_url).await
}

async fn run_controller(args: ControllerArgs) -> Result<()> {
    let state_dir = args.state_dir.unwrap_or_else(|| rsandbox::config::default_home_dir().join("orch-controller"));
    boot_and_serve_controller(args.common, state_dir, args.cluster_token, args.node_timeout_secs, None, None).await
}

struct WorkerHeartbeatLoopCtx {
    worker: Arc<WorkerEngine>,
    ctrl_pool: Arc<EndpointPool>,
    cluster_token: String,
    reg_template: WorkerRegisterRequest,
}

async fn run_worker(args: WorkerArgs) -> Result<()> {
    validate_listener(args.listen, &args.cluster_token, None)?;
    if args.heartbeat_interval_secs < 1 || args.heartbeat_interval_secs >= args.lease_ttl_secs {
        return Err(OrchError::bad_request(format!(
            "--heartbeat-interval-secs ({}) must be >= 1 and strictly less than --lease-ttl-secs ({})",
            args.heartbeat_interval_secs, args.lease_ttl_secs
        )));
    }
    let home_dir = args.home_dir.unwrap_or_else(|| rsandbox::config::default_home_dir().join(format!("worker-{}", args.node_id)));
    let worker_cfg = args.worker_runtime.into_worker_config(
        args.node_id.clone(), home_dir, &args.store, args.max_cache_mb, args.lease_ttl_secs,
    )?;
    let worker = Arc::new(WorkerEngine::new(worker_cfg)?);

    let listener = TcpListener::bind(args.listen).await?;
    let local_addr = listener.local_addr()?;
    let advertise = args.advertise_url.unwrap_or_else(|| {
        if local_addr.ip().is_unspecified() {
            tracing::warn!(node_id = %args.node_id, listen = %local_addr, "worker --listen is bound to unspecified address without --advertise-url; remote controllers may not reach it");
        }
        format!("http://{local_addr}")
    });

    let ctrl_pool = Arc::new(EndpointPool::parse(&args.controller_url)?);
    let (local_images, local_digests) = worker.scan_local_images_async().await;
    let reg_req = WorkerRegisterRequest {
        node_id: args.node_id.clone(), rpc_url: advertise.clone(), direct_url: Some(advertise.clone()),
        capabilities: worker.capabilities.clone(), max_sandboxes: worker.cfg.max_sandboxes,
        cache_budget_bytes: worker.cfg.cache_budget_bytes, labels: worker.cfg.labels.clone(),
        images: local_images, image_digests: local_digests,
    };
    register_with_retry(&ctrl_pool, &args.cluster_token, &reg_req).await?;

    let (http_sd_tx, http_sd_rx) = tokio::sync::watch::channel(false);
    let (bg_sd_tx, bg_sd_rx) = tokio::sync::watch::channel(false);
    let hb_interval = Duration::from_secs(args.heartbeat_interval_secs.max(1));
    let hb_ctx = Arc::new(WorkerHeartbeatLoopCtx {
        worker: Arc::clone(&worker), ctrl_pool: Arc::clone(&ctrl_pool),
        cluster_token: args.cluster_token.clone(), reg_template: reg_req,
    });
    let hb_handle = spawn_periodic_loop(bg_sd_rx.clone(), hb_interval, hb_ctx, |ctx| async move {
        let hb = ctx.worker.snapshot_heartbeat_request().await;
        let sent_at = std::time::Instant::now();
        match post_cluster_json::<_, WorkerHeartbeatResponse>(&ctx.ctrl_pool, "/internal/v1/nodes/heartbeat", &ctx.cluster_token, &hb).await {
            Ok(resp) => ctx.worker.record_controller_ack(sent_at, &hb.held_leases, &resp.valid_leases).await,
            Err(e) if e.code == OrchErrorCode::NotFound => {
                tracing::warn!(node_id = %ctx.worker.cfg.node_id, "controller returned 404 on heartbeat; re-registering worker node");
                let mut r = ctx.reg_template.clone();
                let (imgs, digests) = ctx.worker.scan_local_images_async().await;
                r.images = imgs;
                r.image_digests = digests;
                if let Err(reg_err) = post_cluster_json::<_, serde_json::Value>(&ctx.ctrl_pool, "/internal/v2/nodes/register", &ctx.cluster_token, &r).await {
                    tracing::warn!(node_id = %ctx.worker.cfg.node_id, error = %reg_err, "worker re-registration failed");
                }
            }
            Err(e) => {
                tracing::warn!(node_id = %ctx.worker.cfg.node_id, error = %e, "worker heartbeat failed");
                let _ = ctx.worker.check_self_fence().await;
            }
        }
    });
    let watchdog_handle = spawn_periodic_loop(bg_sd_rx.clone(), Duration::from_secs(1), Arc::clone(&worker), |w| async move { let _ = w.check_self_fence().await; });
    let checkpoint_handle = spawn_periodic_loop(bg_sd_rx, hb_interval, Arc::clone(&worker), |w| async move { w.run_checkpoint_tick().await; });

    tracing::info!(node_id = %args.node_id, advertise_url = %advertise, controller_url = %args.controller_url, metrics_enabled = worker.metrics_enabled(), "rsandboxd worker listening");
    let signer = TicketSigner::new(&args.cluster_token);
    let app = build_worker_router_with_shutdown(Arc::clone(&worker), args.cluster_token, signer, http_sd_rx);
    serve_http_with_limits(listener, app, async move { shutdown_signal().await; let _ = http_sd_tx.send(true); }).await?;
    let _ = bg_sd_tx.send(true);
    join_handles_bounded(vec![hb_handle, watchdog_handle, checkpoint_handle]).await;
    worker.graceful_drain_all().await
}

async fn run_migrate_state(args: MigrateStateArgs) -> Result<()> {
    let state_file = args.from_state_dir.join("state.json");
    if !state_file.is_file() {
        return Err(OrchError::not_found(format!(
            "state file '{}' not found; refusing to migrate an uninitialized directory", state_file.display()
        )));
    }
    let loaded = StateStore::new(&args.from_state_dir)?.export_state()?;
    let local_kek = read_keychain_kek_b64_if_exists(&args.from_state_dir.join(".keychain_master.key"))?;
    let explicit_kek = build_local_kms(args.key_file.as_deref())?.resolve_key_b64(None)?;
    let (mcp_tx, _) = tokio::sync::broadcast::channel(16);
    let (pg, _) = PgStore::connect_and_init_with_seed_kek(
        &args.database_url, 4, format!("migrate-{}", std::process::id()), None, 6, &args.cluster_token,
        explicit_kek.as_deref().map(String::as_str), local_kek.as_deref().map(String::as_str), mcp_tx,
    ).await?;
    let import_res = pg.import_cluster_state(&loaded).await;
    pg.shutdown().await;
    let (profiles, types, sandboxes) = import_res?;
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
        "ok": true, "imported_profiles": profiles, "imported_types": types,
        "imported_sandboxes": sandboxes, "imported_keychain_kek": local_kek.is_some(),
    }))?);
    Ok(())
}

async fn register_with_retry(ctrl_pool: &Arc<EndpointPool>, cluster_token: &str, reg_req: &WorkerRegisterRequest) -> Result<()> {
    let mut backoff_ms = 200u64;
    for attempt in 1..=10 {
        match post_cluster_json::<_, serde_json::Value>(ctrl_pool, "/internal/v2/nodes/register", cluster_token, reg_req).await {
            Ok(_) => return Ok(()),
            Err(e) if e.code == OrchErrorCode::NotFound => return Err(OrchError::conflict("upgrade the controller before starting this worker")),
            Err(e) if attempt < 10 => {
                tracing::warn!(node_id = %reg_req.node_id, attempt, backoff_ms, error = %e, "worker registration attempt failed; retrying");
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(2_000);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn shared_heartbeat_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(2))
            .timeout(Duration::from_secs(4))
            .max_idle_connections(16)
            .max_idle_connections_per_host(8)
            .build()
    })
}

async fn post_cluster_json<Req: serde::Serialize, Resp: serde::de::DeserializeOwned + Send + 'static>(
    ctrl_pool: &Arc<EndpointPool>, path: &str, cluster_token: &str, body: &Req,
) -> Result<Resp> {
    let (pool, path_owned, tok, payload) = (Arc::clone(ctrl_pool), path.to_string(), cluster_token.to_string(), serde_json::to_string(body)?);
    let req_id = rsandbox_orch::telemetry::current_request_id().unwrap_or_else(|| sanitize_or_generate_request_id(None));
    let mut trace_headers = Vec::with_capacity(2);
    inject_current_trace_headers(&mut trace_headers);
    tokio::task::spawn_blocking(move || {
        let raw_res = pool.execute_ureq(|base_url| {
            let mut req = shared_heartbeat_agent()
                .post(&format!("{}{}", base_url.trim_end_matches('/'), path_owned))
                .set("Content-Type", "application/json")
                .set("X-Cluster-Token", &tok)
                .set(HEADER_REQUEST_ID, &req_id);
            for (k, v) in &trace_headers { req = req.set(k, v); }
            req.send_string(&payload).map_err(Box::new)
        });
        match raw_res {
            Ok(resp) => Ok(serde_json::from_slice(&read_ureq_body_bounded(resp, MAX_HTTP_BODY_BYTES, &path_owned)?)?),
            Err(err) => match *err {
                ureq::Error::Status(404, resp) => {
                    let msg = read_ureq_body_bounded(resp, 1024 * 1024, &path_owned)
                        .map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_else(|_| "not found".into());
                    Err(OrchError::not_found(msg))
                }
                e => Err(OrchError::worker_unavailable(format!("controller call {path_owned} failed across endpoints: {e}"))),
            },
        }
    }).await.map_err(|e| OrchError::internal(format!("join error: {e}")))?
}

fn build_worker_store_cfg(s: &CommonStoreArgs) -> Option<WorkerStoreConfig> {
    s.store_url.as_ref().map(|url| WorkerStoreConfig {
        store_url: url.clone(), s3_endpoint: s.s3_endpoint.clone(), s3_region: s.s3_region.clone(),
        s3_access_key: s.s3_access_key.clone(), s3_secret_key: s.s3_secret_key.clone(), s3_path_style: s.s3_path_style,
    })
}

fn parse_labels(raw: &[String]) -> Result<BTreeMap<String, String>> {
    raw.iter().map(|item| {
        let (k, v) = item.split_once('=').ok_or_else(|| OrchError::bad_request(format!("invalid --label '{item}': expected key=value")))?;
        Ok((k.trim().to_string(), v.trim().to_string()))
    }).collect()
}

fn spawn_periodic_loop<T, F, Fut>(
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>, interval: Duration, state: Arc<T>, f: F,
) -> tokio::task::JoinHandle<()>
where
    T: Send + Sync + 'static,
    F: Fn(Arc<T>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => { if changed.is_err() || *shutdown_rx.borrow() { break; } }
                _ = ticker.tick() => { if *shutdown_rx.borrow() { break; } f(Arc::clone(&state)).await; }
            }
        }
    })
}

async fn shutdown_signal() {
    let ctrl_c = async { let _ = tokio::signal::ctrl_c().await; };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => { sig.recv().await; }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
