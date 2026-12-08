use crate::config::{CgroupMode, NetworkPolicy, StorageDriverKind, SyncMode};
use crate::telemetry::{LogFormat, OtlpProtocol};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(name = "rsandbox", version, about = "Daemonless rootless Linux sandbox with 1:1 object-store storage and per-CLI network whitelisting")]
pub struct Cli {
    #[arg(long, global = true, env = "RSANDBOX_HOME")] pub home: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_STORE_URL")] pub store_url: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_SYNC_MODE")] pub sync_mode: Option<SyncMode>,
    #[arg(long, global = true, env = "RSANDBOX_S3_ENDPOINT")] pub s3_endpoint: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_S3_REGION", default_value = "us-east-1")] pub s3_region: String,
    #[arg(long, global = true, env = "RSANDBOX_S3_ACCESS_KEY")] pub s3_access_key: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_S3_SECRET_KEY")] pub s3_secret_key: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_S3_SESSION_TOKEN")] pub s3_session_token: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_S3_PATH_STYLE", default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    pub s3_path_style: bool,
    #[arg(long, global = true, env = "RSANDBOX_KEY_FILE")] pub key_file: Option<PathBuf>,
    #[arg(long, global = true, env = "RSANDBOX_KEY_REF")] pub key_ref: Option<String>,
    #[arg(long, global = true)] pub key_fd: Option<i32>,
    #[command(flatten)] pub vault: crate::secret::VaultCliArgs,
    #[arg(long, global = true)] pub json: bool,
    #[arg(long, global = true, env = "RSANDBOX_LOG_ENABLED", num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    pub log_enabled: Option<bool>,
    #[arg(long, global = true, env = "RSANDBOX_LOG_LEVEL")] pub log_level: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_LOG_FORMAT", value_enum, default_value_t = LogFormat::Text)] pub log_format: LogFormat,
    #[arg(long, global = true, env = "RSANDBOX_OTLP_ENABLED", default_value_t = false, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
    pub otlp_enabled: bool,
    #[arg(long, global = true, env = "RSANDBOX_OTLP_ENDPOINT")] pub otlp_endpoint: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_OTLP_PROTOCOL", value_enum, default_value_t = OtlpProtocol::HttpProtobuf)] pub otlp_protocol: OtlpProtocol,
    #[arg(long, global = true, env = "RSANDBOX_OTLP_SERVICE_NAME")] pub otlp_service_name: Option<String>,
    #[arg(long, global = true, env = "RSANDBOX_OTLP_SAMPLE_RATIO", default_value_t = 1.0)] pub otlp_sample_ratio: f64,
    #[arg(long = "otlp-header", global = true)] pub otlp_headers: Vec<String>,
    #[command(subcommand)] pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    Image { #[command(subcommand)] sub: ImageSubcommand },
    Create(CreateArgs),
    Fork {
        sandbox: String,
        #[arg(long)] name: Option<String>,
        #[arg(long)] from_snapshot: Option<String>,
        #[arg(long)] copy_keychain: bool,
        #[arg(long)] quota_mb: Option<u64>,
    },
    List { #[arg(long)] remote: bool },
    Inspect { sandbox: String },
    Destroy { sandbox: String, #[arg(long)] keep_remote: bool },
    Cli { #[command(subcommand)] sub: CliPolicySubcommand },
    Cmds { sandbox: String },
    Exec(ExecArgs),
    Fs { #[command(subcommand)] sub: FsSubcommand },
    Db { #[command(subcommand)] sub: DbSubcommand },
    Keychain { #[command(subcommand)] sub: KeychainSubcommand },
    Sync { #[command(subcommand)] sub: SyncSubcommand },
    Snapshot { #[command(subcommand)] sub: SnapshotSubcommand },
    Reset { sandbox: String },
    KeyRotate {
        sandbox: String,
        #[arg(long)] new_key_file: Option<PathBuf>,
        #[arg(long)] new_key_ref: Option<String>,
    },
    ToolSchema {
        #[arg(long, value_enum, default_value_t = SchemaFormat::Openai)] format: SchemaFormat,
        #[arg(long, default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
        agent_safe: bool,
        #[arg(long)] include_admin: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SchemaFormat { Openai, Mcp }

#[derive(Debug, Subcommand)]
pub enum ImageSubcommand {
    Bootstrap { #[arg(default_value = "default")] name: String, #[arg(long)] busybox: Option<PathBuf>, #[arg(long)] url: Option<String>, #[arg(long)] force: bool },
    Pull {
        reference: String,
        #[arg(long = "as", visible_alias = "name")] name: Option<String>,
        #[arg(long)] platform: Option<String>,
        #[arg(long, env = "RSANDBOX_OCI_USERNAME")] username: Option<String>,
        #[arg(long, env = "RSANDBOX_OCI_PASSWORD")] password: Option<String>,
        #[arg(long)] password_stdin: bool,
        #[arg(long, env = "RSANDBOX_OCI_TOKEN")] registry_token: Option<String>,
        #[arg(long, env = "RSANDBOX_OCI_AUTH_FILE")] auth_file: Option<PathBuf>,
        #[arg(long)] no_docker_config: bool,
        #[arg(long)] insecure_http: bool,
        #[arg(long, default_value_t = 2048)] max_unpacked_mb: u64,
        #[arg(long)] no_cache: bool,
        #[arg(long)] force: bool,
    },
    Import { name: String, #[arg(long)] from: PathBuf, #[arg(long)] force: bool },
    List,
    Rm { name: String },
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    #[arg(long)] pub name: Option<String>,
    #[arg(long, default_value = "default")] pub image: String,
    #[arg(long)] pub writable_rootfs: bool,
    #[arg(long)] pub sync_rootfs_upper: bool,
    #[arg(long)] pub sync_sealed_bins: bool,
    #[arg(long, value_enum, default_value_t = StorageDriverKind::Auto)] pub storage_driver: StorageDriverKind,
    #[arg(long, value_delimiter = ',')] pub allow_cmds: Option<Vec<String>>,
    #[arg(long, value_enum)] pub net: Option<NetworkPolicy>,
    #[arg(long = "bind-cli-net")] pub bind_cli_net: Vec<String>,
    #[arg(long, default_value_t = 64)] pub max_net_mb: u64,
    #[arg(long)] pub allow_private_net: bool,
    #[arg(long)] pub limits_json: Option<String>,
    #[arg(long, default_value_t = 512)] pub quota_mb: u64,
    #[arg(long, default_value_t = 30_000)] pub timeout_ms: u64,
    #[arg(long)] pub memory_mb: Option<u64>,
    #[arg(long)] pub memory_high_mb: Option<u64>,
    #[arg(long)] pub memory_swap_mb: Option<u64>,
    #[arg(long)] pub address_space_mb: Option<u64>,
    #[arg(long)] pub cpu_cores: Option<f64>,
    #[arg(long)] pub cpu_weight: Option<u32>,
    #[arg(long)] pub pids_max: Option<u64>,
    #[arg(long, value_enum, default_value_t = CgroupMode::Auto)] pub cgroup_mode: CgroupMode,
    #[arg(long)] pub encrypted: bool,
    #[arg(long = "env")] pub env: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum CliPolicySubcommand {
    List { sandbox: String },
    Install {
        sandbox: String, host_binary: PathBuf,
        #[arg(long = "as")] dest_path: Option<String>,
        #[arg(long = "allow-net")] allow_net: Vec<String>,
        #[arg(long, default_value_t = 64)] max_net_mb: u64,
        #[arg(long, default_value_t = 16)] max_conns: usize,
        #[arg(long)] allow_private_net: bool,
    },
    BindNet {
        sandbox: String, cli_path: String,
        #[arg(long = "allow", required = true)] allow: Vec<String>,
        #[arg(long)] max_net_mb: Option<u64>,
        #[arg(long)] max_net_bytes: Option<u64>,
        #[arg(long, default_value_t = 16)] max_conns: usize,
        #[arg(long)] allow_private_net: bool,
    },
    RevokeNet { sandbox: String, cli_path: String, rules: Vec<String> },
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    #[arg(long)] pub keychain_keys_json: Option<String>,
    pub sandbox: String,
    #[arg(long, default_value = "/workspace")] pub workdir: String,
    #[arg(long = "env")] pub env: Vec<String>,
    #[arg(long)] pub timeout_ms: Option<u64>,
    #[arg(long)] pub max_output_bytes: Option<usize>,
    #[arg(long)] pub stdin: Option<String>,
    #[arg(long)] pub stdin_file: Option<PathBuf>,
    #[arg(long)] pub pass_stdin: bool,
    #[arg(long = "mount")] pub mounts: Vec<String>,
    #[arg(long)] pub stream_stdio: bool,
    #[arg(long)] pub tty: bool,
    #[arg(long, hide = true)] pub interactive: bool,
    #[arg(long, hide = true)] pub sync_ctrl_fd: Option<i32>,
    #[arg(long, hide = true)] pub keychain_fd: Option<i32>,
    #[arg(long, env = "RSANDBOX_CGROUP_ROOT")] pub cgroup_root: Option<PathBuf>,
    #[arg(long, env = "RSANDBOX_CGROUP_LEAF", hide = true)] pub cgroup_leaf: Option<PathBuf>,
    #[arg(long, value_enum)] pub cgroup_mode: Option<CgroupMode>,
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)] pub command: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum FsSubcommand {
    Ls { sandbox: String, #[arg(default_value = "/workspace")] path: String },
    Stat { sandbox: String, path: String },
    Mkdir { sandbox: String, path: String },
    Read { sandbox: String, path: String, #[arg(long, default_value_t = 4 * 1024 * 1024)] max_bytes: usize, #[arg(long)] start_line: Option<usize>, #[arg(long)] end_line: Option<usize> },
    Write {
        sandbox: String, path: String,
        #[arg(long)] content: Option<String>,
        #[arg(long)] stdin: bool,
        #[arg(long)] base64: bool,
        #[arg(long)] append: bool,
        #[arg(long, default_value_t = true, num_args = 0..=1, require_equals = true, default_missing_value = "true", action = clap::ArgAction::Set)]
        mkdirs: bool,
        #[arg(long)] mode: Option<String>,
    },
    Patch {
        sandbox: String, path: String, #[arg(long)] payload_stdin: bool, #[arg(long)] old: Option<String>,
        #[arg(long)] new: Option<String>, #[arg(long)] replace_all: bool, #[arg(long)] diff: Option<String>, #[arg(long)] dry_run: bool,
    },
    Glob { sandbox: String, pattern: String, #[arg(long)] base_path: Option<String>, #[arg(long)] include_dirs: bool, #[arg(long, default_value_t = 500)] max_results: usize },
    Grep {
        sandbox: String, pattern: String,
        #[arg(short = 'F', long)] fixed_strings: bool,
        #[arg(short = 'i', long)] case_insensitive: bool,
        #[arg(long)] base_path: Option<String>,
        #[arg(long)] glob: Option<String>,
        #[arg(short = 'B', long, default_value_t = 0)] context_before: usize,
        #[arg(short = 'A', long, default_value_t = 0)] context_after: usize,
        #[arg(long, default_value_t = 100)] max_matches: usize,
        #[arg(long, default_value_t = 2 * 1024 * 1024)] max_file_bytes: usize,
    },
    Rm { sandbox: String, path: String, #[arg(short, long)] recursive: bool },
    CpIn { sandbox: String, host_src: PathBuf, sandbox_dst: String },
    CpOut { sandbox: String, sandbox_src: String, host_dst: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum DbSubcommand {
    Query {
        sandbox: String, #[arg(long, default_value = "/workspace/data.db")] db: String, #[arg(long)] sql: Option<String>,
        #[arg(long)] params: Option<String>, #[arg(long, default_value_t = 500)] max_rows: usize, #[arg(long)] timeout_ms: Option<u64>, #[arg(long)] payload_stdin: bool,
    },
    Exec {
        sandbox: String, #[arg(long, default_value = "/workspace/data.db")] db: String, #[arg(long)] sql: Option<String>,
        #[arg(long)] params: Option<String>, #[arg(long)] timeout_ms: Option<u64>, #[arg(long)] payload_stdin: bool,
    },
    Schema { sandbox: String, #[arg(long, default_value = "/workspace/data.db")] db: String },
}

#[derive(Debug, Subcommand)]
pub enum KeychainSubcommand {
    Set {
        sandbox: String,
        key: String,
        #[arg(long)] value: Option<String>,
        #[arg(long)] value_stdin: bool,
        #[arg(long)] vault_ref: Option<String>,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
    },
    Get {
        sandbox: String,
        key: String,
        #[arg(long)] raw: bool,
        #[arg(long)] raw_ref: bool,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
    },
    List { sandbox: String, #[arg(long, default_value = "/workspace/data.db")] db: String },
    Rm { sandbox: String, key: String, #[arg(long, default_value = "/workspace/data.db")] db: String },
    GetMany {
        sandbox: String,
        #[arg(required = true)] keys: Vec<String>,
        #[arg(long)] raw_ref: bool,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SyncSubcommand {
    Status { sandbox: String },
    Push { sandbox: String, #[arg(long)] force: bool, #[arg(long)] lease_epoch: Option<u64> },
    Pull { sandbox: String, #[arg(long)] force: bool },
    Evict { sandbox: String },
}

#[derive(Debug, Subcommand)]
pub enum SnapshotSubcommand {
    Create { sandbox: String, name: String },
    List { sandbox: String },
    Restore { sandbox: String, name: String },
    Rm { sandbox: String, name: String },
}
