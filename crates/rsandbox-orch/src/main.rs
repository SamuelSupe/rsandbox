use clap::{Args, Parser, Subcommand};
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rsandbox::config::{S3Credentials, S3CredentialsProvider};
use rsandbox::secret::{SecretResolver, VaultCliArgs, is_file_ref_str, is_vault_ref_str};
use rsandbox::telemetry::{
    DEFAULT_LOG_LEVEL, HEADER_REQUEST_ID, LogFormat, ObservabilityConfig, OtlpProtocol,
    init_tracing, inject_current_trace_headers, parse_otlp_headers,
    sanitize_or_generate_request_id,
};
use rsandbox_orch::api::{
    ControllerRouterOptions, build_controller_router_with_options, build_worker_router_with_shutdown,
};
use rsandbox_orch::controller::{
    ControllerConfig, ControllerEngine, ControllerVaultOptions, LiveAuthTokens,
};
use rsandbox_orch::ctl::{CtlArgs, run_ctl_with_resolver};
use rsandbox_orch::endpoint_pool::{EndpointPool, MAX_HTTP_BODY_BYTES, read_ureq_body_bounded};
use rsandbox_orch::error::{OrchError, OrchErrorCode, Result};
use rsandbox_orch::kms::{
    CompositeKeyProvider, DEFAULT_VAULT_KMS_FIELD, DEFAULT_VAULT_KMS_STALE_GRACE_SECS, KeyProvider,
    LocalKeyProvider, VaultKeyProvider, VaultKmsConfig, read_keychain_kek_b64_if_exists,
    resolve_external_keychain_kek_b64,
};
use rsandbox_orch::mcp_stdio::{McpStdioArgs, run_mcp_stdio_with_resolver};
use rsandbox_orch::model::{WorkerHeartbeatResponse, WorkerRegisterRequest};
use rsandbox_orch::oidc::{
    DEFAULT_OIDC_SESSION_TTL_SECS, OidcConfig, OidcCookieSecure, OidcDefaultRole, OidcManager,
    OidcRbacConfig, OidcUserInfoMode,
};
use rsandbox_orch::pg_store::{MAX_IDLE_TTL_SECS, PgDsnProvider, PgStore};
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
const VAULT_MAINTAIN_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_CLUSTER_TOKEN: &str = "rsandbox-cluster-secret";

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
    fn to_config(
        &self,
        default_service: &str,
        default_log_level: &str,
        async_runtime: bool,
        resolver: &SecretResolver,
    ) -> Result<ObservabilityConfig> {
        let env_headers = match ObservabilityConfig::resolve_env_otlp_headers("RSANDBOXD_OTLP_HEADERS") {
            Some(h) => Some(h),
            None if resolver.has_bundle_source() => resolver
                .resolve_bundle_str("otlp_headers")
                .map_err(OrchError::from)?
                .map(|z| z.to_string()),
            None => None,
        };
        let mut otlp_headers = parse_otlp_headers(&self.otlp_headers, env_headers.as_deref()).map_err(OrchError::from)?;
        resolver.resolve_otlp_headers_map(&mut otlp_headers).map_err(OrchError::from)?;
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
    #[command(flatten)]
    vault: VaultCliArgs,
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

#[derive(Debug, Clone, Args)]
struct CommonStoreArgs {
    #[arg(long, env = "RSANDBOX_STORE_URL")] store_url: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_ENDPOINT")] s3_endpoint: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_REGION", default_value = "us-east-1")] s3_region: String,
    #[arg(long, env = "RSANDBOX_S3_ACCESS_KEY")] s3_access_key: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_SECRET_KEY")] s3_secret_key: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_SESSION_TOKEN")] s3_session_token: Option<String>,
    #[arg(long, env = "RSANDBOX_S3_PATH_STYLE", default_value_t = true)] s3_path_style: bool,
}

#[derive(Debug, Clone, Args)]
struct OidcArgs {
    #[arg(long, env = "RSANDBOXD_OIDC_ISSUER_URL")]
    oidc_issuer_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_CLIENT_ID")]
    oidc_client_id: Option<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_CLIENT_SECRET")]
    oidc_client_secret: Option<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_REDIRECT_URL")]
    oidc_redirect_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_SCOPES", value_delimiter = ',', default_values_t = vec!["openid".to_string(), "profile".to_string(), "email".to_string()])]
    oidc_scopes: Vec<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_DISPLAY_NAME", default_value = "OIDC")]
    oidc_display_name: String,
    #[arg(long, env = "RSANDBOXD_OIDC_DISABLE_TOKEN_LOGIN", default_value_t = false, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    oidc_disable_token_login: bool,
    #[arg(long, env = "RSANDBOXD_OIDC_SESSION_TTL_SECS", default_value_t = DEFAULT_OIDC_SESSION_TTL_SECS)]
    oidc_session_ttl_secs: u64,
    #[arg(long, env = "RSANDBOXD_OIDC_SESSION_SECRET")]
    oidc_session_secret: Option<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_COOKIE_SECURE", value_enum, default_value_t = OidcCookieSecure::Auto)]
    oidc_cookie_secure: OidcCookieSecure,
    #[arg(long, env = "RSANDBOXD_OIDC_CA_CERT")]
    oidc_ca_cert: Option<PathBuf>,
    #[arg(long, env = "RSANDBOXD_OIDC_ALLOW_INSECURE_HTTP", default_value_t = false, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    oidc_allow_insecure_http: bool,
    #[arg(long, env = "RSANDBOXD_OIDC_FETCH_USERINFO", value_enum, default_value_t = OidcUserInfoMode::Auto)]
    oidc_fetch_userinfo: OidcUserInfoMode,
    #[arg(long, env = "RSANDBOXD_OIDC_END_SESSION_LOGOUT", default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    oidc_end_session_logout: bool,
    #[arg(long, env = "RSANDBOXD_OIDC_GROUPS_CLAIM", default_value = "groups")]
    oidc_groups_claim: String,
    #[arg(long = "oidc-admin-groups", env = "RSANDBOXD_OIDC_ADMIN_GROUPS", value_delimiter = ',')]
    oidc_admin_groups: Vec<String>,
    #[arg(long = "oidc-viewer-groups", env = "RSANDBOXD_OIDC_VIEWER_GROUPS", value_delimiter = ',')]
    oidc_viewer_groups: Vec<String>,
    #[arg(long = "oidc-admin-emails", env = "RSANDBOXD_OIDC_ADMIN_EMAILS", value_delimiter = ',')]
    oidc_admin_emails: Vec<String>,
    #[arg(long = "oidc-viewer-emails", env = "RSANDBOXD_OIDC_VIEWER_EMAILS", value_delimiter = ',')]
    oidc_viewer_emails: Vec<String>,
    #[arg(long = "oidc-admin-subjects", env = "RSANDBOXD_OIDC_ADMIN_SUBJECTS", value_delimiter = ',')]
    oidc_admin_subjects: Vec<String>,
    #[arg(long = "oidc-viewer-subjects", env = "RSANDBOXD_OIDC_VIEWER_SUBJECTS", value_delimiter = ',')]
    oidc_viewer_subjects: Vec<String>,
    #[arg(long = "oidc-allowed-email-domains", env = "RSANDBOXD_OIDC_ALLOWED_EMAIL_DOMAINS", value_delimiter = ',')]
    oidc_allowed_email_domains: Vec<String>,
    #[arg(long, env = "RSANDBOXD_OIDC_REQUIRE_EMAIL_VERIFIED", default_value_t = false, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    oidc_require_email_verified: bool,
    #[arg(long, env = "RSANDBOXD_OIDC_DEFAULT_ROLE", value_enum, default_value_t = OidcDefaultRole::Deny)]
    oidc_default_role: OidcDefaultRole,
}

impl OidcArgs {
    fn is_enabled(&self) -> bool {
        self.oidc_issuer_url.as_deref().is_some_and(|s| !s.trim().is_empty())
    }

    fn has_orphan_flags(&self) -> bool {
        let non_empty = |v: &Option<String>| v.as_deref().is_some_and(|s| !s.trim().is_empty());
        !self.is_enabled()
            && (non_empty(&self.oidc_client_id)
                || non_empty(&self.oidc_client_secret)
                || non_empty(&self.oidc_redirect_url)
                || non_empty(&self.oidc_session_secret)
                || self.oidc_ca_cert.is_some()
                || self.oidc_disable_token_login
                || self.oidc_require_email_verified
                || self.oidc_default_role != OidcDefaultRole::Deny
                || !self.oidc_admin_groups.is_empty()
                || !self.oidc_viewer_groups.is_empty()
                || !self.oidc_admin_emails.is_empty()
                || !self.oidc_viewer_emails.is_empty()
                || !self.oidc_admin_subjects.is_empty()
                || !self.oidc_viewer_subjects.is_empty()
                || !self.oidc_allowed_email_domains.is_empty())
    }

    fn to_config(&self, client_secret: Option<zeroize::Zeroizing<String>>) -> Result<OidcConfig> {
        let issuer_url = self.oidc_issuer_url.clone().unwrap_or_default();
        let client_id = self
            .oidc_client_id
            .clone()
            .ok_or_else(|| OrchError::bad_request("--oidc-issuer-url requires --oidc-client-id"))?;
        Ok(OidcConfig {
            issuer_url,
            client_id,
            client_secret,
            redirect_url: self.oidc_redirect_url.clone(),
            scopes: self.oidc_scopes.clone(),
            display_name: self.oidc_display_name.clone(),
            disable_token_login: self.oidc_disable_token_login,
            session_ttl_secs: self.oidc_session_ttl_secs,
            cookie_secure: self.oidc_cookie_secure,
            ca_cert: self.oidc_ca_cert.clone(),
            allow_insecure_http: self.oidc_allow_insecure_http,
            fetch_userinfo: self.oidc_fetch_userinfo,
            end_session_logout: self.oidc_end_session_logout,
            rbac: OidcRbacConfig {
                groups_claim: self.oidc_groups_claim.clone(),
                admin_groups: self.oidc_admin_groups.clone(),
                viewer_groups: self.oidc_viewer_groups.clone(),
                admin_emails: self.oidc_admin_emails.clone(),
                viewer_emails: self.oidc_viewer_emails.clone(),
                admin_subjects: self.oidc_admin_subjects.clone(),
                viewer_subjects: self.oidc_viewer_subjects.clone(),
                allowed_email_domains: self.oidc_allowed_email_domains.clone(),
                require_email_verified: self.oidc_require_email_verified,
                default_role: self.oidc_default_role,
            },
        })
    }
}

#[derive(Debug, Args)]
struct CommonControllerArgs {
    #[arg(long, default_value = "127.0.0.1:8080")] listen: SocketAddr,
    #[arg(long, env = "RSANDBOXD_API_TOKEN")] api_token: Option<String>,
    #[arg(long, env = "RSANDBOXD_MCP_TOKEN")] mcp_token: Option<String>,
    #[arg(long, env = "RSANDBOX_KEY_FILE")] key_file: Option<PathBuf>,
    #[arg(long, env = "RSANDBOX_VAULT_DEFAULT_KEY_REF")] vault_default_key_ref: Option<String>,
    #[arg(long, env = "RSANDBOX_VAULT_DEFAULT_KEYCHAIN_KEY_REF")] vault_default_keychain_key_ref: Option<String>,
    #[arg(long, env = "RSANDBOX_VAULT_KMS_PREFIX")] vault_kms_prefix: Option<String>,
    #[arg(long, env = "RSANDBOX_VAULT_KMS_FIELD", default_value = DEFAULT_VAULT_KMS_FIELD)] vault_kms_field: String,
    #[arg(long = "vault-kms-allowed-prefix", env = "RSANDBOX_VAULT_KMS_ALLOWED_PREFIXES", value_delimiter = ',')]
    vault_kms_allowed_prefixes: Vec<String>,
    #[arg(long, env = "RSANDBOX_VAULT_KMS_STALE_GRACE_SECS", default_value_t = DEFAULT_VAULT_KMS_STALE_GRACE_SECS)]
    vault_kms_stale_grace_secs: u64,
    #[arg(long = "vault-oci-allowed-prefix", env = "RSANDBOX_VAULT_OCI_ALLOWED_PREFIXES", value_delimiter = ',')]
    vault_oci_allowed_prefixes: Vec<String>,
    #[arg(long, default_value_t = 2)] reconcile_interval_secs: u64,
    #[arg(long, env = "RSANDBOXD_MAX_RUNNING_SANDBOXES")] max_running_sandboxes: Option<usize>,
    #[arg(long, env = "RSANDBOXD_DEFAULT_IDLE_TTL_SECS")] default_idle_ttl_secs: Option<u64>,
    #[arg(long, env = "RSANDBOXD_DATABASE_URL")] database_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_DATABASE_PASSWORD")] database_password: Option<String>,
    #[arg(long, env = "RSANDBOXD_DB_MAX_CONNECTIONS", default_value_t = 16)] db_max_connections: usize,
    #[arg(long, env = "RSANDBOXD_CONTROLLER_ID")] controller_id: Option<String>,
    #[arg(long, default_value_t = 6)] controller_lease_ttl_secs: u64,
    #[arg(long, env = "RSANDBOXD_UI_ENABLED", default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    ui_enabled: bool,
    #[arg(long, env = "RSANDBOXD_UI_DIR")] ui_dir: Option<PathBuf>,
    #[command(flatten)] oidc: OidcArgs,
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
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN")] cluster_token: Option<String>,
    #[arg(long, default_value_t = 30)] node_timeout_secs: u64,
}

#[derive(Debug, Args)]
struct WorkerArgs {
    #[arg(long)] node_id: String,
    #[arg(long, default_value = "127.0.0.1:8081")] listen: SocketAddr,
    #[arg(long)] advertise_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_CONTROLLER_URL")] controller_url: String,
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN")] cluster_token: Option<String>,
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
    #[arg(long, env = "RSANDBOXD_DATABASE_URL")] database_url: Option<String>,
    #[arg(long, env = "RSANDBOXD_DATABASE_PASSWORD")] database_password: Option<String>,
    #[arg(long, env = "RSANDBOXD_CLUSTER_TOKEN")] cluster_token: Option<String>,
    #[arg(long, env = "RSANDBOX_KEY_FILE")] key_file: Option<PathBuf>,
    #[arg(long, env = "RSANDBOX_VAULT_DEFAULT_KEY_REF")] vault_default_key_ref: Option<String>,
    #[arg(long, env = "RSANDBOX_VAULT_DEFAULT_KEYCHAIN_KEY_REF")] vault_default_keychain_key_ref: Option<String>,
}

fn main() {
    let cli = Cli::parse();
    let resolver = match SecretResolver::from_cli_args(&cli.vault) {
        Ok(r) => Arc::new(r),
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let res = match cli.command {
        DaemonCommand::Ctl(args) => run_sync_with_obs(&cli.obs, &resolver, "rsandboxd-ctl", || run_ctl_with_resolver(args, &resolver)),
        DaemonCommand::McpStdio(args) => run_sync_with_obs(&cli.obs, &resolver, "rsandboxd-mcp-stdio", || run_mcp_stdio_with_resolver(args, &resolver)),
        async_cmd => match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => {
                let out = rt.block_on(dispatch_async(cli.obs, resolver, async_cmd));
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

fn run_sync_with_obs(obs: &ObservabilityArgs, resolver: &SecretResolver, service: &str, f: impl FnOnce() -> Result<()>) -> Result<()> {
    let guard = init_tracing(&obs.to_config(service, "warn", false, resolver)?).map_err(OrchError::from)?;
    let res = f();
    guard.shutdown();
    res
}

async fn dispatch_async(obs: ObservabilityArgs, resolver: Arc<SecretResolver>, cmd: DaemonCommand) -> Result<()> {
    let default_service = match &cmd {
        DaemonCommand::Standalone(_) => "rsandboxd-standalone",
        DaemonCommand::Controller(_) => "rsandboxd-controller",
        DaemonCommand::Worker(_) => "rsandboxd-worker",
        DaemonCommand::MigrateState(_) => "rsandboxd-migrate",
        DaemonCommand::Ctl(_) | DaemonCommand::McpStdio(_) => unreachable!(),
    };
    let obs_cfg = obs.to_config(default_service, DEFAULT_LOG_LEVEL, true, &resolver)?;
    let _ = rsandbox_orch::telemetry::init_prometheus_recorder(obs_cfg.metrics_enabled);
    let telemetry_guard = init_tracing(&obs_cfg).map_err(OrchError::from)?;

    let res = match cmd {
        DaemonCommand::Standalone(args) => run_standalone(args, resolver).await,
        DaemonCommand::Controller(args) => run_controller(args, resolver).await,
        DaemonCommand::Worker(args) => run_worker(args, resolver).await,
        DaemonCommand::MigrateState(args) => run_migrate_state(args, resolver).await,
        DaemonCommand::Ctl(_) | DaemonCommand::McpStdio(_) => unreachable!(),
    };
    if tokio::time::timeout(OTLP_SHUTDOWN_TIMEOUT, tokio::task::spawn_blocking(move || telemetry_guard.shutdown())).await.is_err() {
        eprintln!("warn: OTLP telemetry shutdown exceeded {}s timeout", OTLP_SHUTDOWN_TIMEOUT.as_secs());
    }
    res
}

async fn run_blocking<T: Send + 'static>(label: &'static str, f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await.map_err(|e| OrchError::internal(format!("{label} join error: {e}")))?
}

async fn resolve_cluster_token_opt(resolver: &Arc<SecretResolver>, raw: Option<String>) -> Result<Option<String>> {
    let r = Arc::clone(resolver);
    run_blocking("cluster_token resolve", move || {
        Ok(r.resolve_optional(raw.as_deref(), "cluster_token").map_err(OrchError::from)?.map(|z| z.to_string()))
    }).await
}

async fn resolve_store_async(store: &CommonStoreArgs, resolver: &Arc<SecretResolver>) -> Result<ResolvedStoreMaterial> {
    let (st, r) = (store.clone(), Arc::clone(resolver));
    run_blocking("store resolve", move || resolve_store_material(&st, &r)).await
}

async fn has_database_url_async(explicit: Option<&str>, resolver: &Arc<SecretResolver>) -> Result<bool> {
    if explicit.is_some_and(|s| !s.trim().is_empty()) { return Ok(true); }
    let r = Arc::clone(resolver);
    Ok(run_blocking("database_url bundle check", move || r.resolve_bundle_str("database_url").map_err(OrchError::from)).await?.is_some())
}

fn is_dynamic_secret_spec(raw: Option<&str>, resolver: &SecretResolver) -> bool {
    raw.is_some_and(|s| is_vault_ref_str(s) || is_file_ref_str(s))
        || (raw.is_none_or(|s| s.trim().is_empty()) && resolver.has_bundle_source())
}

fn build_controller_kms(
    key_file: Option<&std::path::Path>,
    vault_default_key_ref: Option<&str>,
    vault_kms_prefix: Option<&str>,
    vault_kms_field: &str,
    vault_kms_allowed_prefixes: &[String],
    vault_kms_stale_grace_secs: u64,
    resolver: &Arc<SecretResolver>,
) -> Result<Arc<dyn KeyProvider>> {
    let env_master = std::env::var("RSANDBOX_MASTER_KEY").ok().filter(|s| !s.trim_end_matches(['\r', '\n']).is_empty());
    let env_is_external = env_master.as_deref().is_some_and(|s| is_vault_ref_str(s) || is_file_ref_str(s));
    let local_env_key = (!env_is_external).then_some(env_master.as_deref()).flatten();
    let local = LocalKeyProvider::from_sources(key_file, local_env_key)?;

    let effective_default_ref = vault_default_key_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| env_is_external.then(|| env_master.clone()).flatten());

    let needs_vault_kms = effective_default_ref.is_some()
        || vault_kms_prefix.is_some_and(|s| !s.trim().is_empty())
        || !vault_kms_allowed_prefixes.is_empty()
        || resolver.has_bundle_source();

    let vault_kms = if needs_vault_kms {
        Some(VaultKeyProvider::new(
            Arc::clone(resolver),
            VaultKmsConfig {
                default_key_ref: effective_default_ref,
                kms_prefix: vault_kms_prefix.map(str::to_string),
                kms_field: vault_kms_field.to_string(),
                kms_allowed_prefixes: vault_kms_allowed_prefixes.to_vec(),
                stale_grace: Duration::from_secs(vault_kms_stale_grace_secs),
            },
        )?)
    } else {
        None
    };

    Ok(Arc::new(CompositeKeyProvider::new(local, vault_kms)))
}

struct ResolvedStoreMaterial {
    resolved_store: CommonStoreArgs,
    s3_session_token: Option<String>,
    s3_creds_provider: Option<S3CredentialsProvider>,
}

fn resolve_s3_creds_once(store: &CommonStoreArgs, resolver: &SecretResolver) -> Result<(Option<String>, Option<String>, Option<String>)> {
    if !store.store_url.as_deref().is_some_and(|u| u.trim().starts_with("s3://")) {
        return Ok((store.s3_access_key.clone(), store.s3_secret_key.clone(), store.s3_session_token.clone()));
    }
    let resolve_or_aws = |explicit: Option<&str>, bundle_key: &str, aws_env: &str| -> Result<Option<String>> {
        if let Some(v) = resolver.resolve_optional(explicit, bundle_key).map_err(OrchError::from)? {
            return Ok(Some(v.to_string()));
        }
        if let Ok(raw) = std::env::var(aws_env) && !raw.trim().is_empty() {
            return Ok(Some(resolver.resolve_str(&raw).map_err(OrchError::from)?.to_string()));
        }
        Ok(None)
    };
    let ak = resolve_or_aws(store.s3_access_key.as_deref(), "s3_access_key", "AWS_ACCESS_KEY_ID")?;
    let sk = resolve_or_aws(store.s3_secret_key.as_deref(), "s3_secret_key", "AWS_SECRET_ACCESS_KEY")?;
    let st = resolve_or_aws(store.s3_session_token.as_deref(), "s3_session_token", "AWS_SESSION_TOKEN")?;
    Ok((ak, sk, st))
}

fn resolve_store_material(store: &CommonStoreArgs, resolver: &Arc<SecretResolver>) -> Result<ResolvedStoreMaterial> {
    let (ak, sk, st) = resolve_s3_creds_once(store, resolver)?;
    let mut resolved_store = store.clone();
    resolved_store.s3_access_key = ak;
    resolved_store.s3_secret_key = sk;
    resolved_store.s3_session_token = st.clone();

    let is_s3 = store.store_url.as_deref().is_some_and(|u| u.trim().starts_with("s3://"));
    let has_dynamic = is_s3
        && (is_dynamic_secret_spec(store.s3_access_key.as_deref(), resolver)
            || is_dynamic_secret_spec(store.s3_secret_key.as_deref(), resolver)
            || is_dynamic_secret_spec(store.s3_session_token.as_deref(), resolver));
    let s3_creds_provider = has_dynamic.then(|| {
        let store_spec = store.clone();
        let res = Arc::clone(resolver);
        let provider: S3CredentialsProvider = Arc::new(move || {
            let (ak, sk, st) = resolve_s3_creds_once(&store_spec, &res)
                .map_err(|e| rsandbox::error::SandboxError::vault(e.message))?;
            Ok(S3Credentials {
                access_key: ak.unwrap_or_default(),
                secret_key: sk.unwrap_or_default(),
                session_token: st,
            })
        });
        provider
    });
    Ok(ResolvedStoreMaterial { resolved_store, s3_session_token: st, s3_creds_provider })
}

fn validate_listener(
    listen: SocketAddr,
    cluster_token: &str,
    management: Option<(Option<&str>, Option<&str>, bool, bool)>,
) -> Result<()> {
    if cluster_token.trim().is_empty() {
        return Err(OrchError::bad_request("--cluster-token cannot be empty or whitespace-only"));
    }
    let is_default_cluster = matches!(cluster_token, "rsandbox-cluster-secret" | "rsandbox-standalone-secret");
    if !listen.ip().is_loopback() && is_default_cluster {
        return Err(OrchError::bad_request("a non-loopback listener requires a private --cluster-token"));
    }
    if let Some((admin, mcp, oidc_enabled, has_oidc_session_secret)) = management {
        if admin.is_some_and(|a| a.trim().is_empty()) {
            return Err(OrchError::bad_request("--api-token cannot be empty or whitespace-only"));
        }
        if !listen.ip().is_loopback() && admin.is_none_or(|s| s.trim().is_empty()) && !oidc_enabled {
            return Err(OrchError::bad_request("a non-loopback management listener requires --api-token or --oidc-issuer-url"));
        }
        if (admin.is_some() || mcp.is_some()) && is_default_cluster {
            return Err(OrchError::bad_request("configuring --api-token or --mcp-token requires a private --cluster-token (not the hardcoded default)"));
        }
        if oidc_enabled && !has_oidc_session_secret && is_default_cluster {
            return Err(OrchError::bad_request("configuring OIDC without --oidc-session-secret requires a private --cluster-token (not the hardcoded default)"));
        }
        if admin == Some(cluster_token) {
            return Err(OrchError::bad_request("use separate administrative and cluster credentials"));
        }
        if let Some(tools) = mcp {
            let bad_mcp = tools.trim().is_empty()
                || tools == cluster_token
                || admin == Some(tools)
                || (!oidc_enabled && admin.is_none());
            if bad_mcp {
                return Err(OrchError::bad_request("--mcp-token requires distinct administrative, cluster and MCP credentials"));
            }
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

struct AuthRefreshCtx {
    resolver: Arc<SecretResolver>,
    live_auth: Arc<LiveAuthTokens>,
    oidc: Option<Arc<OidcManager>>,
    has_oidc_session_secret: bool,
    listen: SocketAddr,
    cluster_token: String,
    raw_api_token: Option<String>,
    raw_mcp_token: Option<String>,
    raw_oidc_client_secret: Option<String>,
    refresh_tokens: bool,
    refresh_oidc_secret: bool,
}

#[allow(clippy::too_many_arguments)]
async fn boot_and_serve_controller(
    mut common: CommonControllerArgs,
    state_dir: PathBuf,
    cluster_token: String,
    node_timeout_secs: u64,
    embedded_worker: Option<Arc<WorkerEngine>>,
    advertise_url: Option<String>,
    resolver: Arc<SecretResolver>,
    store_mat: ResolvedStoreMaterial,
) -> Result<()> {
    validate_controller_timings(node_timeout_secs, common.default_idle_ttl_secs, common.controller_lease_ttl_secs, common.db_max_connections)?;
    if common.oidc.has_orphan_flags() {
        return Err(OrchError::bad_request("OIDC client options require --oidc-issuer-url"));
    }
    let oidc_enabled = common.oidc.is_enabled();

    // Fail-fast Vault startup authentication when any Vault feature is explicitly active on the controller.
    let vault_features_active = resolver.has_bundle_source()
        || !resolver.keychain_allowed_prefixes().is_empty()
        || common.vault_kms_prefix.as_deref().is_some_and(|s| !s.trim().is_empty())
        || !common.vault_kms_allowed_prefixes.is_empty()
        || !common.vault_oci_allowed_prefixes.is_empty()
        || common.vault_default_key_ref.as_deref().is_some_and(is_vault_ref_str)
        || common.vault_default_keychain_key_ref.as_deref().is_some_and(is_vault_ref_str)
        || common.api_token.as_deref().is_some_and(is_vault_ref_str)
        || common.mcp_token.as_deref().is_some_and(is_vault_ref_str)
        || common.oidc.oidc_client_secret.as_deref().is_some_and(is_vault_ref_str)
        || common.oidc.oidc_session_secret.as_deref().is_some_and(is_vault_ref_str)
        || common.database_url.as_deref().is_some_and(is_vault_ref_str)
        || common.database_password.as_deref().is_some_and(is_vault_ref_str);
    if vault_features_active && resolver.is_vault_configured() {
        let r = Arc::clone(&resolver);
        run_blocking("Vault warm auth", move || r.warm_auth().map_err(OrchError::from)).await?;
    }

    let (raw_api_token, raw_mcp_token) = (common.api_token.clone(), common.mcp_token.clone());
    let (raw_oidc_client_secret, raw_oidc_session_secret) = (
        common.oidc.oidc_client_secret.clone(),
        common.oidc.oidc_session_secret.clone(),
    );
    let refresh_tokens = is_dynamic_secret_spec(raw_api_token.as_deref(), &resolver)
        || is_dynamic_secret_spec(raw_mcp_token.as_deref(), &resolver);
    let refresh_oidc_secret = oidc_enabled && is_dynamic_secret_spec(raw_oidc_client_secret.as_deref(), &resolver);

    let (resolved_api, resolved_mcp, resolved_oidc_client_secret, resolved_oidc_session_secret) = {
        let (r, a, m, ocs, oss) = (
            Arc::clone(&resolver),
            raw_api_token.clone(),
            raw_mcp_token.clone(),
            raw_oidc_client_secret.clone(),
            raw_oidc_session_secret.clone(),
        );
        run_blocking("auth token resolve", move || {
            let api = r.resolve_optional(a.as_deref(), "api_token").map_err(OrchError::from)?.map(|z| z.to_string());
            let mcp = r.resolve_optional(m.as_deref(), "mcp_token").map_err(OrchError::from)?.map(|z| z.to_string());
            let oidc_cs = if oidc_enabled {
                r.resolve_optional(ocs.as_deref(), "oidc_client_secret").map_err(OrchError::from)?
            } else {
                None
            };
            let oidc_ss = if oidc_enabled {
                r.resolve_optional(oss.as_deref(), "oidc_session_secret").map_err(OrchError::from)?
            } else {
                None
            };
            Ok((api, mcp, oidc_cs, oidc_ss))
        }).await?
    };
    common.api_token = resolved_api.clone();
    common.mcp_token = resolved_mcp.clone();
    common.store = store_mat.resolved_store;
    if oidc_enabled
        && raw_oidc_client_secret.is_some()
        && resolved_oidc_client_secret.as_deref().is_none_or(|s| s.trim().is_empty())
    {
        return Err(OrchError::bad_request("--oidc-client-secret cannot be empty or whitespace-only"));
    }
    if oidc_enabled
        && raw_oidc_session_secret.is_some()
        && resolved_oidc_session_secret.as_deref().is_none_or(|s| s.trim().is_empty())
    {
        return Err(OrchError::bad_request("--oidc-session-secret cannot be empty or whitespace-only"));
    }
    let has_oidc_session_secret = resolved_oidc_session_secret.is_some();

    validate_listener(
        common.listen,
        &cluster_token,
        Some((common.api_token.as_deref(), common.mcp_token.as_deref(), oidc_enabled, has_oidc_session_secret)),
    )?;

    let oidc_mgr: Option<Arc<OidcManager>> = if oidc_enabled {
        let cookie_secret = resolved_oidc_session_secret
            .as_deref()
            .map(String::as_str)
            .unwrap_or(&cluster_token);
        let oidc_cfg = common.oidc.to_config(resolved_oidc_client_secret)?;
        let mgr = Arc::new(OidcManager::new(
            oidc_cfg,
            cookie_secret.as_bytes(),
            common.listen.ip().is_loopback(),
        )?);
        let warm_mgr = Arc::clone(&mgr);
        if let Err(e) = run_blocking("OIDC discovery warm", move || warm_mgr.warm_discovery()).await {
            tracing::warn!(error = %e, "OIDC discovery warm fetch failed at startup (will retry lazily on first login)");
        }
        Some(mgr)
    } else {
        None
    };

    let kms = build_controller_kms(
        common.key_file.as_deref(),
        common.vault_default_key_ref.as_deref(),
        common.vault_kms_prefix.as_deref(),
        &common.vault_kms_field,
        &common.vault_kms_allowed_prefixes,
        common.vault_kms_stale_grace_secs,
        &resolver,
    )?;

    let ext_kc_kek = {
        let (r, kref, grace) = (
            Arc::clone(&resolver),
            common.vault_default_keychain_key_ref.clone(),
            Duration::from_secs(common.vault_kms_stale_grace_secs),
        );
        run_blocking("default keychain KEK resolve", move || resolve_external_keychain_kek_b64(kref.as_deref(), &r, grace)).await?
    };

    let has_pg_dsn = has_database_url_async(common.database_url.as_deref(), &resolver).await?;
    let pg_dsn_provider = has_pg_dsn.then(|| {
        Arc::new(PgDsnProvider::from_resolver(
            common.database_url.clone(),
            common.database_password.clone(),
            Arc::clone(&resolver),
        ))
    });

    let live_auth = Arc::new(LiveAuthTokens::new(resolved_api, resolved_mcp));
    let oci_allowed_prefixes: Vec<String> = common
        .vault_oci_allowed_prefixes
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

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
    let vault_opts = ControllerVaultOptions {
        secret_resolver: Some(Arc::clone(&resolver)),
        oci_allowed_prefixes,
        s3_session_token: store_mat.s3_session_token,
        s3_creds_provider: store_mat.s3_creds_provider,
        pg_dsn_provider,
        external_default_keychain_kek_b64: ext_kc_kek,
        live_auth: Some(Arc::clone(&live_auth)),
        oidc: oidc_mgr.clone(),
    };
    let ctrl = ControllerEngine::new_async_with_options(
        common.into_config(state_dir, cluster_token.clone(), node_timeout_secs, direct_url),
        kms,
        embedded_worker.as_ref().map(Arc::clone),
        vault_opts,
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
    if resolver.is_vault_configured() || refresh_tokens || refresh_oidc_secret {
        let auth_ctx = Arc::new(AuthRefreshCtx {
            resolver: Arc::clone(&resolver),
            live_auth: Arc::clone(&live_auth),
            oidc: oidc_mgr.clone(),
            has_oidc_session_secret,
            listen,
            cluster_token,
            raw_api_token,
            raw_mcp_token,
            raw_oidc_client_secret,
            refresh_tokens,
            refresh_oidc_secret,
        });
        bg_handles.push(spawn_periodic_loop(bg_sd_rx.clone(), VAULT_MAINTAIN_INTERVAL, auth_ctx, |ctx| async move {
            let res = tokio::task::spawn_blocking(move || {
                if let Err(e) = ctx.resolver.maintain_auth() {
                    tracing::warn!(error = %e, "Vault token maintenance tick failed");
                }
                if ctx.refresh_tokens {
                    let api_res = ctx.resolver.resolve_optional(ctx.raw_api_token.as_deref(), "api_token");
                    let mcp_res = ctx.resolver.resolve_optional(ctx.raw_mcp_token.as_deref(), "mcp_token");
                    match (api_res, mcp_res) {
                        (Ok(api_opt), Ok(mcp_opt)) => {
                            let api_s = api_opt.map(|z| z.to_string());
                            let mcp_s = mcp_opt.map(|z| z.to_string());
                            let _ = apply_refreshed_auth_tokens(
                                &ctx.live_auth,
                                ctx.listen,
                                &ctx.cluster_token,
                                ctx.oidc.is_some(),
                                ctx.has_oidc_session_secret,
                                api_s,
                                mcp_s,
                            );
                        }
                        (Err(e), _) | (_, Err(e)) => {
                            tracing::warn!(error = %e, "failed refreshing api_token/mcp_token from Vault/file; preserving previous tokens");
                        }
                    }
                }
                if ctx.refresh_oidc_secret && let Some(ref oidc) = ctx.oidc {
                    match ctx.resolver.resolve_optional(ctx.raw_oidc_client_secret.as_deref(), "oidc_client_secret") {
                        Ok(Some(secret)) if !secret.trim().is_empty() => oidc.update_client_secret(Some(secret)),
                        Ok(_) => tracing::warn!("refreshed oidc_client_secret resolved to empty; preserving previous secret"),
                        Err(e) => tracing::warn!(error = %e, "failed refreshing oidc_client_secret from Vault/file; preserving previous secret"),
                    }
                }
            }).await;
            if let Err(e) = res {
                tracing::warn!(error = %e, "Vault maintenance task join error");
            }
        }));
    }
    if let Some(ref w) = embedded_worker {
        bg_handles.push(spawn_periodic_loop(bg_sd_rx, interval, Arc::clone(w), |w| async move { w.run_checkpoint_tick().await; }));
    }

    let ui_url = ui_enabled.then(|| format!("http://{listen}/ui/"));
    tracing::info!(listen = %listen, metrics_enabled = ctrl.metrics_enabled(), ui_enabled, ui_url = ui_url.as_deref().unwrap_or("disabled"), "{banner}");
    let app = build_controller_router_with_options(Arc::clone(&ctrl), ControllerRouterOptions {
        expose_mcp: listen.ip().is_loopback() || ctrl.live_auth.snapshot().mcp_token.is_some(), ui_enabled, ui_dir,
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

async fn run_standalone(args: StandaloneArgs, resolver: Arc<SecretResolver>) -> Result<()> {
    let resolved_cluster_tok = resolve_cluster_token_opt(&resolver, args.cluster_token).await?;
    let has_db = has_database_url_async(args.common.database_url.as_deref(), &resolver).await?;
    let cluster_token = match resolved_cluster_tok {
        Some(t) => t,
        None if has_db => {
            return Err(OrchError::bad_request("standalone with --database-url requires an explicit shared --cluster-token"));
        }
        None => rsandbox::crypto::random_token_hex(32)
            .map_err(|e| OrchError::internal(format!("failed generating random standalone cluster token: {e}")))?,
    };
    let store_mat = resolve_store_async(&args.common.store, &resolver).await?;
    let base_dir = args.data_dir.unwrap_or_else(|| rsandbox::config::default_home_dir().join("orch-standalone"));
    let worker_cfg = args.worker_runtime.into_worker_config(
        args.node_id, base_dir.join("worker"), &store_mat.resolved_store, args.max_cache_mb, 0,
    )?;
    let worker = Arc::new(WorkerEngine::new_with_s3_options(
        worker_cfg,
        store_mat.s3_session_token.clone(),
        store_mat.s3_creds_provider.clone(),
    )?);
    boot_and_serve_controller(args.common, base_dir.join("controller"), cluster_token, 30, Some(worker), args.advertise_url, resolver, store_mat).await
}

async fn run_controller(args: ControllerArgs, resolver: Arc<SecretResolver>) -> Result<()> {
    let cluster_token = resolve_cluster_token_opt(&resolver, args.cluster_token).await?
        .unwrap_or_else(|| DEFAULT_CLUSTER_TOKEN.to_string());
    let store_mat = resolve_store_async(&args.common.store, &resolver).await?;
    let state_dir = args.state_dir.unwrap_or_else(|| rsandbox::config::default_home_dir().join("orch-controller"));
    boot_and_serve_controller(args.common, state_dir, cluster_token, args.node_timeout_secs, None, None, resolver, store_mat).await
}

struct WorkerHeartbeatLoopCtx {
    worker: Arc<WorkerEngine>,
    ctrl_pool: Arc<EndpointPool>,
    cluster_token: String,
    reg_template: WorkerRegisterRequest,
}

async fn run_worker(args: WorkerArgs, resolver: Arc<SecretResolver>) -> Result<()> {
    let worker_vault_active = resolver.has_bundle_source()
        || args.cluster_token.as_deref().is_some_and(is_vault_ref_str)
        || args.store.s3_access_key.as_deref().is_some_and(is_vault_ref_str)
        || args.store.s3_secret_key.as_deref().is_some_and(is_vault_ref_str)
        || args.store.s3_session_token.as_deref().is_some_and(is_vault_ref_str);
    if worker_vault_active && resolver.is_vault_configured() {
        let r = Arc::clone(&resolver);
        run_blocking("Vault warm auth", move || r.warm_auth().map_err(OrchError::from)).await?;
    }

    let cluster_token = resolve_cluster_token_opt(&resolver, args.cluster_token).await?
        .unwrap_or_else(|| DEFAULT_CLUSTER_TOKEN.to_string());
    validate_listener(args.listen, &cluster_token, None)?;
    if args.heartbeat_interval_secs < 1 || args.heartbeat_interval_secs >= args.lease_ttl_secs {
        return Err(OrchError::bad_request(format!(
            "--heartbeat-interval-secs ({}) must be >= 1 and strictly less than --lease-ttl-secs ({})",
            args.heartbeat_interval_secs, args.lease_ttl_secs
        )));
    }
    let store_mat = resolve_store_async(&args.store, &resolver).await?;
    let home_dir = args.home_dir.unwrap_or_else(|| rsandbox::config::default_home_dir().join(format!("worker-{}", args.node_id)));
    let worker_cfg = args.worker_runtime.into_worker_config(
        args.node_id.clone(), home_dir, &store_mat.resolved_store, args.max_cache_mb, args.lease_ttl_secs,
    )?;
    let worker = Arc::new(WorkerEngine::new_with_s3_options(
        worker_cfg,
        store_mat.s3_session_token,
        store_mat.s3_creds_provider,
    )?);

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
    register_with_retry(&ctrl_pool, &cluster_token, &reg_req).await?;

    let (http_sd_tx, http_sd_rx) = tokio::sync::watch::channel(false);
    let (ckpt_sd_tx, ckpt_sd_rx) = tokio::sync::watch::channel(false);
    let (bg_sd_tx, bg_sd_rx) = tokio::sync::watch::channel(false);
    let hb_interval = Duration::from_secs(args.heartbeat_interval_secs.max(1));
    let hb_ctx = Arc::new(WorkerHeartbeatLoopCtx {
        worker: Arc::clone(&worker), ctrl_pool: Arc::clone(&ctrl_pool),
        cluster_token: cluster_token.clone(), reg_template: reg_req,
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
    let checkpoint_handle = spawn_periodic_loop(ckpt_sd_rx, hb_interval, Arc::clone(&worker), |w| async move { w.run_checkpoint_tick().await; });
    let mut bg_handles = vec![hb_handle, watchdog_handle];
    if worker_vault_active && resolver.is_vault_configured() {
        bg_handles.push(spawn_periodic_loop(bg_sd_rx, VAULT_MAINTAIN_INTERVAL, Arc::clone(&resolver), |r| async move {
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(e) = r.maintain_auth() {
                    tracing::warn!(error = %e, "worker Vault token maintenance tick failed");
                }
            }).await;
        }));
    }

    tracing::info!(node_id = %args.node_id, advertise_url = %advertise, controller_url = %args.controller_url, metrics_enabled = worker.metrics_enabled(), "rsandboxd worker listening");
    let signer = TicketSigner::new(&cluster_token);
    let app = build_worker_router_with_shutdown(Arc::clone(&worker), cluster_token, signer, http_sd_rx);
    serve_http_with_limits(listener, app, async move { shutdown_signal().await; let _ = http_sd_tx.send(true); }).await?;
    // Stop periodic checkpoints first, keep heartbeats and self-fence watchdog running while
    // `graceful_drain_all()` flushes all sandboxes, then stop the remaining background loops.
    let _ = ckpt_sd_tx.send(true);
    join_handles_bounded(vec![checkpoint_handle]).await;
    let drain_res = worker.graceful_drain_all().await;
    let _ = bg_sd_tx.send(true);
    join_handles_bounded(bg_handles).await;
    drain_res
}

async fn run_migrate_state(args: MigrateStateArgs, resolver: Arc<SecretResolver>) -> Result<()> {
    let state_file = args.from_state_dir.join("state.json");
    if !state_file.is_file() {
        return Err(OrchError::not_found(format!(
            "state file '{}' not found; refusing to migrate an uninitialized directory", state_file.display()
        )));
    }
    let loaded = StateStore::new(&args.from_state_dir)?.export_state()?;
    let local_kek = read_keychain_kek_b64_if_exists(&args.from_state_dir.join(".keychain_master.key"))?;
    let kms = build_controller_kms(
        args.key_file.as_deref(),
        args.vault_default_key_ref.as_deref(),
        None,
        DEFAULT_VAULT_KMS_FIELD,
        &[],
        0,
        &resolver,
    )?;
    let explicit_kek = {
        let k = Arc::clone(&kms);
        run_blocking("KMS resolve", move || k.resolve_key_b64(None)).await?
    };
    let ext_kc_kek = {
        let (r, kref) = (Arc::clone(&resolver), args.vault_default_keychain_key_ref.clone());
        run_blocking("keychain KEK resolve", move || resolve_external_keychain_kek_b64(kref.as_deref(), &r, Duration::ZERO)).await?
    };
    let cluster_token = resolve_cluster_token_opt(&resolver, args.cluster_token).await?
        .unwrap_or_else(|| DEFAULT_CLUSTER_TOKEN.to_string());
    let dsn_provider = Arc::new(PgDsnProvider::from_resolver(
        args.database_url,
        args.database_password,
        Arc::clone(&resolver),
    ));
    let (mcp_tx, _) = tokio::sync::broadcast::channel(16);
    let (pg, _) = PgStore::connect_and_init_with_provider(
        dsn_provider, 4, format!("migrate-{}", std::process::id()), None, 6, &cluster_token,
        explicit_kek.as_deref().map(String::as_str), local_kek.as_deref().map(String::as_str),
        ext_kc_kek.as_deref().map(String::as_str), mcp_tx,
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

fn apply_refreshed_auth_tokens(
    live_auth: &LiveAuthTokens,
    listen: SocketAddr,
    cluster_token: &str,
    oidc_enabled: bool,
    has_oidc_session_secret: bool,
    api_s: Option<String>,
    mcp_s: Option<String>,
) -> bool {
    let prev = live_auth.snapshot();
    if prev.api_token.is_some() && api_s.as_deref().is_none_or(|s| s.trim().is_empty()) {
        tracing::error!("refreshed Vault/file bundle omitted previously configured api_token; refusing to fail open and preserving previous tokens");
        return false;
    }
    if prev.mcp_token.is_some() && mcp_s.as_deref().is_none_or(|s| s.trim().is_empty()) {
        tracing::error!("refreshed Vault/file bundle omitted previously configured mcp_token; preserving previous tokens");
        return false;
    }
    match validate_listener(
        listen,
        cluster_token,
        Some((api_s.as_deref(), mcp_s.as_deref(), oidc_enabled, has_oidc_session_secret)),
    ) {
        Ok(()) => {
            live_auth.update(api_s, mcp_s);
            true
        }
        Err(e) => {
            tracing::error!(error = %e, "refreshed Vault api_token/mcp_token failed listener validation; preserving previous tokens");
            false
        }
    }
}

fn shared_heartbeat_agent() -> &'static ureq::Agent {
    static AGENT: OnceLock<ureq::Agent> = OnceLock::new();
    AGENT.get_or_init(|| {
        rsandbox_orch::endpoint_pool::build_ureq_agent(rsandbox_orch::endpoint_pool::UreqAgentOptions {
            timeout_connect: Some(Duration::from_secs(2)),
            timeout: Some(Duration::from_secs(4)),
            max_idle_connections: Some(16),
            max_idle_connections_per_host: Some(8),
            ..Default::default()
        })
        .expect("default heartbeat ureq agent")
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

#[cfg(test)]
mod auth_refresh_tests {
    use super::*;

    #[test]
    fn dynamic_auth_refresh_never_fails_open_or_drops_mcp_token() {
        let loopback: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let non_loopback: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let cluster = "private-cluster-secret-123";

        // 1. Loopback listener with api_token: omitting api_token MUST preserve prior token (no fail-open to local-dev Admin).
        let live = LiveAuthTokens::new(Some("api-v1".into()), None);
        assert!(!apply_refreshed_auth_tokens(&live, loopback, cluster, false, false, None, None));
        assert_eq!(live.snapshot().api_token.as_deref().map(String::as_str), Some("api-v1"));

        // 2. Active mcp_token on any listener: omitting mcp_token MUST preserve both prior tokens.
        let live2 = LiveAuthTokens::new(Some("api-v1".into()), Some("mcp-v1".into()));
        assert!(!apply_refreshed_auth_tokens(&live2, non_loopback, cluster, false, false, Some("api-v2".into()), None));
        let snap = live2.snapshot();
        assert_eq!(snap.api_token.as_deref().map(String::as_str), Some("api-v1"));
        assert_eq!(snap.mcp_token.as_deref().map(String::as_str), Some("mcp-v1"));

        // 3. Valid rotation succeeds and updates both tokens atomically.
        assert!(apply_refreshed_auth_tokens(&live2, non_loopback, cluster, false, false, Some("api-v2".into()), Some("mcp-v2".into())));
        let snap2 = live2.snapshot();
        assert_eq!(snap2.api_token.as_deref().map(String::as_str), Some("api-v2"));
        assert_eq!(snap2.mcp_token.as_deref().map(String::as_str), Some("mcp-v2"));
    }
}
