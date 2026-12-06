use crate::config::{CgroupMode, NetworkPolicy, StorageDriverKind, SyncMode};
use crate::telemetry::{LogFormat, OtlpProtocol};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "rsandbox",
    version,
    about = "Daemonless rootless Linux sandbox with 1:1 object-store storage and per-CLI network whitelisting"
)]
pub struct Cli {
    /// Local POSIX staging & runtime directory
    #[arg(long, global = true, env = "RSANDBOX_HOME")]
    pub home: Option<PathBuf>,

    /// Remote object store root URL (e.g. s3://bucket/prefix or file:///path/to/bucket)
    #[arg(long, global = true, env = "RSANDBOX_STORE_URL")]
    pub store_url: Option<String>,

    /// Object store synchronization mode (defaults to 'auto' when --store-url is set, else 'off')
    #[arg(long, global = true, env = "RSANDBOX_SYNC_MODE")]
    pub sync_mode: Option<SyncMode>,

    /// S3 custom endpoint URL (e.g. http://127.0.0.1:9000 for MinIO or OSS endpoint)
    #[arg(long, global = true, env = "RSANDBOX_S3_ENDPOINT")]
    pub s3_endpoint: Option<String>,

    /// S3 region
    #[arg(long, global = true, env = "RSANDBOX_S3_REGION", default_value = "us-east-1")]
    pub s3_region: String,

    /// S3 access key ID (falls back to AWS_ACCESS_KEY_ID)
    #[arg(long, global = true, env = "RSANDBOX_S3_ACCESS_KEY")]
    pub s3_access_key: Option<String>,

    /// S3 secret access key (falls back to AWS_SECRET_ACCESS_KEY)
    #[arg(long, global = true, env = "RSANDBOX_S3_SECRET_KEY")]
    pub s3_secret_key: Option<String>,

    /// S3 path-style addressing (recommended for MinIO / self-hosted S3; pass --s3-path-style=false for virtual-hosted)
    #[arg(
        long,
        global = true,
        env = "RSANDBOX_S3_PATH_STYLE",
        default_value_t = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    pub s3_path_style: bool,

    /// Path to file containing master encryption key (KEK) for `--encrypted` sandboxes (or set RSANDBOX_MASTER_KEY)
    #[arg(long, global = true, env = "RSANDBOX_KEY_FILE")]
    pub key_file: Option<PathBuf>,

    /// Inherited pipe file descriptor (> 2) supplying master encryption key (KEK) without touching disk or environ
    #[arg(long, global = true)]
    pub key_fd: Option<i32>,

    /// Emit deterministic JSON envelope output for AI Agents
    #[arg(long, global = true)]
    pub json: bool,

    /// Enable structured logging to stderr (defaults to true; defaults to false for `exec --stream-stdio`)
    #[arg(
        long,
        global = true,
        env = "RSANDBOX_LOG_ENABLED",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    pub log_enabled: Option<bool>,

    /// Structured log level written to stderr (default: info; honors RUST_LOG if set)
    #[arg(long, global = true, env = "RSANDBOX_LOG_LEVEL")]
    pub log_level: Option<String>,

    /// Structured log format (`text` or `json`, written to stderr)
    #[arg(long, global = true, env = "RSANDBOX_LOG_FORMAT", value_enum, default_value_t = LogFormat::Text)]
    pub log_format: LogFormat,

    /// Enable OpenTelemetry OTLP distributed tracing export (disabled by default)
    #[arg(
        long,
        global = true,
        env = "RSANDBOX_OTLP_ENABLED",
        default_value_t = false,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set
    )]
    pub otlp_enabled: bool,

    /// OTLP collector endpoint URL (e.g. http://127.0.0.1:4318/v1/traces)
    #[arg(long, global = true, env = "RSANDBOX_OTLP_ENDPOINT")]
    pub otlp_endpoint: Option<String>,

    /// OTLP transport protocol (`http-protobuf`, `http-json`, or `grpc`)
    #[arg(long, global = true, env = "RSANDBOX_OTLP_PROTOCOL", value_enum, default_value_t = OtlpProtocol::HttpProtobuf)]
    pub otlp_protocol: OtlpProtocol,

    /// OpenTelemetry `service.name` resource attribute (defaults to OTEL_SERVICE_NAME or "rsandbox")
    #[arg(long, global = true, env = "RSANDBOX_OTLP_SERVICE_NAME")]
    pub otlp_service_name: Option<String>,

    /// OTLP parent-based trace sampling ratio (`0.0..=1.0`, default 1.0)
    #[arg(long, global = true, env = "RSANDBOX_OTLP_SAMPLE_RATIO", default_value_t = 1.0)]
    pub otlp_sample_ratio: f64,

    /// Additional OTLP exporter headers (`KEY=VALUE`, repeatable)
    #[arg(long = "otlp-header", global = true)]
    pub otlp_headers: Vec<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage independent base rootfs / command images
    Image {
        #[command(subcommand)]
        sub: ImageSubcommand,
    },
    /// Create a new isolated sandbox instance
    Create(CreateArgs),
    /// Fork (CoW clone / freshly re-encrypt) an existing sandbox or snapshot into a new sandbox
    Fork {
        /// Source sandbox ID or name
        sandbox: String,
        /// Optional alias name for the forked child sandbox
        #[arg(long)]
        name: Option<String>,
        /// Optional point-in-time snapshot name on the source sandbox to fork from
        #[arg(long)]
        from_snapshot: Option<String>,
        /// Copy parent keychain secrets into the forked child (re-encrypted under child identity; default: false)
        #[arg(long)]
        copy_keychain: bool,
        /// Optional storage quota override in MiB
        #[arg(long)]
        quota_mb: Option<u64>,
    },
    /// List sandbox instances
    List {
        /// Also query remote object storage for uncached sandboxes
        #[arg(long)]
        remote: bool,
    },
    /// Inspect detailed sandbox metadata, quota usage, and per-CLI network bindings
    Inspect {
        /// Sandbox ID or name
        sandbox: String,
    },
    /// Destroy a sandbox instance and its storage
    Destroy {
        /// Sandbox ID or name
        sandbox: String,
        /// Keep remote object storage data (only delete local cache)
        #[arg(long)]
        keep_remote: bool,
    },
    /// Manage independent CLI binaries inside a sandbox and their bound network whitelists
    Cli {
        #[command(subcommand)]
        sub: CliPolicySubcommand,
    },
    /// Alias for `rsandbox cli list <sandbox>` (enumerate available commands in sandbox)
    Cmds {
        /// Sandbox ID or name
        sandbox: String,
    },
    /// Execute a command inside the isolated Linux sandbox
    Exec(ExecArgs),
    /// Direct host-side safe file operations on sandbox storage (/workspace)
    Fs {
        #[command(subcommand)]
        sub: FsSubcommand,
    },
    /// Built-in SQLite database operations on sandbox storage (/workspace/*.db)
    Db {
        #[command(subcommand)]
        sub: DbSubcommand,
    },
    /// Encrypted per-sandbox secret keychain (private metadata by default, explicit --db selects a workspace database)
    Keychain {
        #[command(subcommand)]
        sub: KeychainSubcommand,
    },
    /// Object storage synchronization and cache lifecycle management
    Sync {
        #[command(subcommand)]
        sub: SyncSubcommand,
    },
    /// Manage point-in-time storage snapshots
    Snapshot {
        #[command(subcommand)]
        sub: SnapshotSubcommand,
    },
    /// Reset sandbox writable storage (/workspace and upper layer) back to clean initial state
    Reset {
        /// Sandbox ID or name
        sandbox: String,
    },
    /// Rotate master encryption key (KEK) for an encrypted sandbox without re-encrypting stored files
    KeyRotate {
        /// Sandbox ID or name
        sandbox: String,
        /// Path to file containing the new master encryption key (KEK)
        #[arg(long)]
        new_key_file: PathBuf,
    },
    /// Export JSON tool definitions for LLM Agent integration
    ToolSchema {
        #[arg(long, value_enum, default_value_t = SchemaFormat::Openai)]
        format: SchemaFormat,
        /// Export only Agent-safe runtime tools (excludes policy/network privilege escalation commands)
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        agent_safe: bool,
        /// Include privileged host admin commands in exported schema
        #[arg(long)]
        include_admin: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SchemaFormat {
    Openai,
    Mcp,
}

#[derive(Debug, Subcommand)]
pub enum ImageSubcommand {
    /// Bootstrap a minimal independent command rootfs (Alpine minirootfs or local static BusyBox)
    Bootstrap {
        /// Image name
        #[arg(default_value = "default")]
        name: String,
        /// Build rootfs offline from a local static busybox binary
        #[arg(long)]
        busybox: Option<PathBuf>,
        /// Custom rootfs .tar.gz download URL
        #[arg(long)]
        url: Option<String>,
        /// Overwrite image if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Pull an OCI / Docker image directly from a registry without Docker daemon
    Pull {
        /// OCI image reference (e.g. oci://python:3.12-slim, ghcr.io/org/tool:v1, ubuntu:24.04@sha256:...)
        reference: String,
        /// Local image name alias (optional; derived automatically from reference when omitted)
        #[arg(long = "as", visible_alias = "name")]
        name: Option<String>,
        /// Target platform in os/arch[/variant] form (defaults to linux/<host_arch>)
        #[arg(long)]
        platform: Option<String>,
        /// Registry username for private repositories
        #[arg(long, env = "RSANDBOX_OCI_USERNAME")]
        username: Option<String>,
        /// Registry password (prefer --password-stdin or RSANDBOX_OCI_PASSWORD over CLI arg)
        #[arg(long, env = "RSANDBOX_OCI_PASSWORD")]
        password: Option<String>,
        /// Read registry password from stdin
        #[arg(long)]
        password_stdin: bool,
        /// Registry bearer/identity token for private repositories
        #[arg(long, env = "RSANDBOX_OCI_TOKEN")]
        registry_token: Option<String>,
        /// Path to Docker/OCI auth config.json (defaults to $DOCKER_CONFIG/config.json or ~/.docker/config.json)
        #[arg(long, env = "RSANDBOX_OCI_AUTH_FILE")]
        auth_file: Option<PathBuf>,
        /// Disable automatic credential lookup from ~/.docker/config.json
        #[arg(long)]
        no_docker_config: bool,
        /// Allow plain HTTP registries (e.g. local/air-gapped dev registries; disabled by default)
        #[arg(long)]
        insecure_http: bool,
        /// Maximum cumulative unpacked rootfs size in MiB (default: 2048, hard cap: 8192)
        #[arg(long, default_value_t = 2048)]
        max_unpacked_mb: u64,
        /// Bypass local OCI layer blob cache
        #[arg(long)]
        no_cache: bool,
        /// Overwrite local image if it already exists
        #[arg(long)]
        force: bool,
    },
    /// Import an independent rootfs image from a local .tar/.tar.gz archive or directory
    Import {
        /// Image name
        name: String,
        /// Path to tarball or rootfs directory
        #[arg(long)]
        from: PathBuf,
        /// Overwrite image if it already exists
        #[arg(long)]
        force: bool,
    },
    /// List available local (and remote) images
    List,
    /// Remove a local image
    Rm {
        name: String,
    },
}

#[derive(Debug, Args)]
pub struct CreateArgs {
    /// Optional human-friendly unique name alias
    #[arg(long)]
    pub name: Option<String>,

    /// Base command image to use
    #[arg(long, default_value = "default")]
    pub image: String,

    /// Allow persistent writes to system rootfs '/' via OverlayFS upperdir (default: '/' is read-only and '/workspace' is persistent R/W)
    #[arg(long)]
    pub writable_rootfs: bool,

    /// Opt-in: also sync OverlayFS rootfs upper layer (`upper.tar.gz` / `upper.enc`) to S3/Object Storage (default: false; only `/workspace` files & SQLite DBs sync)
    #[arg(long)]
    pub sync_rootfs_upper: bool,

    /// Opt-in: also sync `sealed_bins` executables to S3/Object Storage (default: false; only `/workspace` files & SQLite DBs sync)
    #[arg(long)]
    pub sync_sealed_bins: bool,

    /// Backing storage driver
    #[arg(long, value_enum, default_value_t = StorageDriverKind::Auto)]
    pub storage_driver: StorageDriverKind,

    /// Restrict visible commands inside sandbox to a comma-separated allowlist (e.g. sh,ls,cat,grep,wget)
    #[arg(long, value_delimiter = ',')]
    pub allow_cmds: Option<Vec<String>>,

    /// Base network mode (auto-switches to cli_bound when --bind-cli-net is supplied)
    #[arg(long, value_enum)]
    pub net: Option<NetworkPolicy>,

    /// Bind specific sandbox CLI binary to L7 HTTP/HTTPS (or tcp://) network whitelist:
    /// `<cli_path>=<rule1>[;<rule2>]` (e.g. `/usr/bin/curl=www.google.com;https://*.github.com`)
    #[arg(long = "bind-cli-net")]
    pub bind_cli_net: Vec<String>,

    /// Default per-CLI network transfer cap in MiB for initial CLI bindings
    #[arg(long, default_value_t = 64)]
    pub max_net_mb: u64,

    /// Allow bound CLIs to connect to private/loopback IPs (disabled by default for SSRF protection)
    #[arg(long)]
    pub allow_private_net: bool,

    /// Complete execution limits, in bytes and milliseconds (overrides quota and timeout flags).
    #[arg(long)]
    pub limits_json: Option<String>,

    /// Sandbox storage quota in MiB
    #[arg(long, default_value_t = 512)]
    pub quota_mb: u64,

    /// Default execution timeout in milliseconds
    #[arg(long, default_value_t = 30_000)]
    pub timeout_ms: u64,

    /// Hard physical RAM limit in MiB (enforced via cgroups v2 `memory.max`; falls back to `RLIMIT_AS` only when cgroups v2 memory is unavailable)
    #[arg(long)]
    pub memory_mb: Option<u64>,

    /// Soft memory throttle threshold in MiB (cgroups v2 `memory.high`)
    #[arg(long)]
    pub memory_high_mb: Option<u64>,

    /// Swap hard cap in MiB (cgroups v2 `memory.swap.max`; defaults to 0 when --memory-mb is set)
    #[arg(long)]
    pub memory_swap_mb: Option<u64>,

    /// Optional explicit per-process virtual address space limit in MiB (`RLIMIT_AS`)
    #[arg(long)]
    pub address_space_mb: Option<u64>,

    /// Fractional CPU core quota (e.g. `0.5`, `1.5`, `2.0`; maps to cgroups v2 `cpu.max`)
    #[arg(long)]
    pub cpu_cores: Option<f64>,

    /// Relative CPU scheduling weight (`1..=10000`; maps to cgroups v2 `cpu.weight`)
    #[arg(long)]
    pub cpu_weight: Option<u32>,

    /// Maximum concurrent tasks/threads across the sandbox process tree (`pids.max`; `0` = unlimited, default 256)
    #[arg(long)]
    pub pids_max: Option<u64>,

    /// Linux cgroups v2 enforcement mode (`auto` | `required` | `off`)
    #[arg(long, value_enum, default_value_t = CgroupMode::Auto)]
    pub cgroup_mode: CgroupMode,

    /// Enable end-to-end AEAD encryption at rest (0 plaintext on host disk & object storage; decrypted only in isolated tmpfs RAM)
    #[arg(long)]
    pub encrypted: bool,

    /// Persistent environment variables (`KEY=VALUE`)
    #[arg(long = "env")]
    pub env: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum CliPolicySubcommand {
    /// List independent CLI commands inside the sandbox and their network bindings
    List {
        sandbox: String,
    },
    /// Install a standalone compiled ELF CLI into the sandbox's sealed read-only command layer
    Install {
        /// Sandbox ID or name
        sandbox: String,
        /// Host path to compiled Linux ELF binary
        host_binary: PathBuf,
        /// Destination path inside sandbox (e.g. /usr/local/bin/my-cli)
        #[arg(long = "as")]
        dest_path: Option<String>,
        /// Optional network whitelist rules to bind immediately
        #[arg(long = "allow-net")]
        allow_net: Vec<String>,
        /// Max network traffic in MiB per execution for this CLI
        #[arg(long, default_value_t = 64)]
        max_net_mb: u64,
        /// Max concurrent connections for this CLI
        #[arg(long, default_value_t = 16)]
        max_conns: usize,
        /// Allow connecting to private/loopback IPs (for local/LAN service testing)
        #[arg(long)]
        allow_private_net: bool,
    },
    /// Bind or update network whitelist permissions for a specific CLI inside the sandbox
    BindNet {
        /// Sandbox ID or name
        sandbox: String,
        /// Absolute path of CLI inside sandbox (e.g. /usr/bin/wget or /usr/local/bin/gh)
        cli_path: String,
        /// Allowed network targets (`www.google.com`, `https://www.google.com`, `http://api.local:8080`, `*.domain`, `tcp://host:port`, `cidr:port`)
        #[arg(long = "allow", required = true)]
        allow: Vec<String>,
        /// Max network traffic in MiB per execution
        #[arg(long)]
        max_net_mb: Option<u64>,
        /// Max network traffic in exact bytes (overrides --max-net-mb if set)
        #[arg(long)]
        max_net_bytes: Option<u64>,
        /// Max concurrent outbound connections
        #[arg(long, default_value_t = 16)]
        max_conns: usize,
        /// Allow connecting to private/loopback IPs
        #[arg(long)]
        allow_private_net: bool,
    },
    /// Revoke specific rules or all network permissions from a sandbox CLI
    RevokeNet {
        /// Sandbox ID or name
        sandbox: String,
        /// Absolute path of CLI inside sandbox
        cli_path: String,
        /// Specific raw rule strings to remove (if omitted, revokes all network access for this CLI)
        rules: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct ExecArgs {
    /// Restrict guest keychain lookup to these keys (JSON array, [] disables access).
    #[arg(long)]
    pub keychain_keys_json: Option<String>,
    /// Sandbox ID or name
    pub sandbox: String,

    /// Working directory inside sandbox
    #[arg(long, default_value = "/workspace")]
    pub workdir: String,

    /// Extra environment variables (`KEY=VALUE`) for this execution
    #[arg(long = "env")]
    pub env: Vec<String>,

    /// Execution timeout in milliseconds (overrides sandbox default)
    #[arg(long)]
    pub timeout_ms: Option<u64>,

    /// Maximum captured bytes per output stream (stdout / stderr)
    #[arg(long)]
    pub max_output_bytes: Option<usize>,

    /// Optional literal string to pass to child stdin
    #[arg(long)]
    pub stdin: Option<String>,

    /// Read child stdin from a host file (supports arbitrarily large payloads beyond Linux 128KiB MAX_ARG_STRLEN)
    #[arg(long)]
    pub stdin_file: Option<PathBuf>,

    /// Read child stdin from the host `rsandbox` process's standard input
    #[arg(long)]
    pub pass_stdin: bool,

    /// Extra data volume mounts (`<host_dir>:/data/<name>[:ro|rw[,exec][,enc=<vol_id>]]`)
    #[arg(long = "mount")]
    pub mounts: Vec<String>,

    /// Stream child stdout/stderr directly to host stdout/stderr in real time as bytes arrive
    #[arg(long)]
    pub stream_stdio: bool,

    /// Attach to an interactive PTY inherited on host stdin/stdout/stderr (requires Linux)
    #[arg(long)]
    pub tty: bool,

    /// Internal: inherit raw streaming pipes on host stdin/stdout/stderr for persistent REPL sessions (requires Linux)
    #[arg(long, hide = true)]
    pub interactive: bool,

    /// Internal: inherited Unix socketpair FD (> 2) for Stage 1 live flush/sync/signal control
    #[arg(long, hide = true)]
    pub sync_ctrl_fd: Option<i32>,

    /// Explicit delegated Linux cgroups v2 root directory (auto-discovered from `/proc/self/cgroup` when omitted)
    #[arg(long, env = "RSANDBOX_CGROUP_ROOT")]
    pub cgroup_root: Option<PathBuf>,

    /// Pre-created cgroups v2 leaf directory managed by an external orchestrator (e.g. `rsandboxd` Worker)
    #[arg(long, env = "RSANDBOX_CGROUP_LEAF", hide = true)]
    pub cgroup_leaf: Option<PathBuf>,

    /// Override Linux cgroups v2 enforcement mode for this execution (`auto` | `required` | `off`)
    #[arg(long, value_enum)]
    pub cgroup_mode: Option<CgroupMode>,

    /// Command and arguments inside the sandbox
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum FsSubcommand {
    /// List directory entries inside sandbox /workspace
    Ls {
        sandbox: String,
        #[arg(default_value = "/workspace")]
        path: String,
    },
    /// Query metadata & SHA-256 of a path inside sandbox /workspace
    Stat {
        sandbox: String,
        path: String,
    },
    /// Create a directory hierarchy inside sandbox /workspace
    Mkdir {
        sandbox: String,
        path: String,
    },
    /// Read a file (or 1-based line range) from sandbox /workspace
    Read {
        sandbox: String,
        path: String,
        #[arg(long, default_value_t = 4 * 1024 * 1024)]
        max_bytes: usize,
        /// Optional 1-based inclusive start line
        #[arg(long)]
        start_line: Option<usize>,
        /// Optional 1-based inclusive end line
        #[arg(long)]
        end_line: Option<usize>,
    },
    /// Write a file into sandbox /workspace safely without shell escaping
    Write {
        sandbox: String,
        path: String,
        #[arg(long)]
        content: Option<String>,
        /// Read file content from host stdin
        #[arg(long)]
        stdin: bool,
        /// Treat input content as Base64-encoded binary bytes
        #[arg(long)]
        base64: bool,
        /// Append instead of overwriting
        #[arg(long)]
        append: bool,
        /// Create parent directories automatically
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true",
            action = clap::ArgAction::Set
        )]
        mkdirs: bool,
        /// Optional octal file mode (e.g. 0755 or 755)
        #[arg(long)]
        mode: Option<String>,
    },
    /// Atomically patch a UTF-8 file inside /workspace (search/replace or unified diff JSON payload)
    Patch {
        sandbox: String,
        path: String,
        /// Read FsPatchSpec JSON from stdin
        #[arg(long)]
        payload_stdin: bool,
        /// Exact string to replace (shortcut for single search_replace edit)
        #[arg(long)]
        old: Option<String>,
        /// Replacement string (paired with --old)
        #[arg(long)]
        new: Option<String>,
        /// Replace all occurrences (paired with --old/--new)
        #[arg(long)]
        replace_all: bool,
        /// Unified diff text (alternative to --old/--new)
        #[arg(long)]
        diff: Option<String>,
        /// Validate and preview patch without modifying the file
        #[arg(long)]
        dry_run: bool,
    },
    /// Fast host-confined glob search inside sandbox /workspace
    Glob {
        sandbox: String,
        /// Glob pattern (e.g. "**/*.rs", "src/*.py")
        pattern: String,
        /// Base directory inside /workspace
        #[arg(long)]
        base_path: Option<String>,
        /// Include directories in output
        #[arg(long)]
        include_dirs: bool,
        /// Maximum number of entries returned
        #[arg(long, default_value_t = 500)]
        max_results: usize,
    },
    /// Fast host-confined regex / fixed-string grep inside sandbox /workspace
    Grep {
        sandbox: String,
        /// Search pattern (regex by default, or literal with --fixed-strings)
        pattern: String,
        /// Treat pattern as literal text instead of regex
        #[arg(short = 'F', long)]
        fixed_strings: bool,
        /// Case-insensitive matching
        #[arg(short = 'i', long)]
        case_insensitive: bool,
        /// Base directory inside /workspace
        #[arg(long)]
        base_path: Option<String>,
        /// Optional file glob filter (e.g. "*.py")
        #[arg(long)]
        glob: Option<String>,
        /// Context lines before each match (0..=5)
        #[arg(short = 'B', long, default_value_t = 0)]
        context_before: usize,
        /// Context lines after each match (0..=5)
        #[arg(short = 'A', long, default_value_t = 0)]
        context_after: usize,
        /// Maximum matches returned
        #[arg(long, default_value_t = 100)]
        max_matches: usize,
        /// Maximum individual file size scanned in bytes
        #[arg(long, default_value_t = 2 * 1024 * 1024)]
        max_file_bytes: usize,
    },
    /// Remove a file or directory inside sandbox /workspace
    Rm {
        sandbox: String,
        path: String,
        #[arg(short, long)]
        recursive: bool,
    },
    /// Copy a file or directory from host into sandbox /workspace
    CpIn {
        sandbox: String,
        host_src: PathBuf,
        sandbox_dst: String,
    },
    /// Copy a file or directory from sandbox /workspace out to host
    CpOut {
        sandbox: String,
        sandbox_src: String,
        host_dst: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum DbSubcommand {
    /// Execute a strictly read-only parameterized SQL query against a sandbox SQLite DB
    Query {
        sandbox: String,
        /// Database path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
        /// Parameterized SQL SELECT query (or pass --payload-stdin)
        #[arg(long)]
        sql: Option<String>,
        /// Optional JSON array (positional) or JSON object (named) SQL parameters
        #[arg(long)]
        params: Option<String>,
        /// Maximum returned rows (capped at 5000)
        #[arg(long, default_value_t = 500)]
        max_rows: usize,
        /// Wall-clock query timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Read full JSON SqlitePayload from stdin (avoids exposing SQL/params in argv)
        #[arg(long)]
        payload_stdin: bool,
    },
    /// Execute parameterized SQLite write statement(s) / atomic transaction inside /workspace
    Exec {
        sandbox: String,
        /// Database path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
        /// Parameterized SQL statement (or pass --payload-stdin)
        #[arg(long)]
        sql: Option<String>,
        /// Optional JSON array (positional) or JSON object (named) SQL parameters
        #[arg(long)]
        params: Option<String>,
        /// Wall-clock execution timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Read full JSON SqlitePayload from stdin (supports multi-statement transactions)
        #[arg(long)]
        payload_stdin: bool,
    },
    /// Inspect tables, views, columns, and indexes of a sandbox SQLite DB
    Schema {
        sandbox: String,
        /// Database path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeychainSubcommand {
    /// Store or update a secret key in the sandbox keychain (AES-256-GCM encrypted)
    Set {
        sandbox: String,
        /// Keychain key name (e.g. gitlab.password, aws/prod/token)
        key: String,
        /// Secret value (prefer --value-stdin to avoid exposing secrets in process argv)
        #[arg(long)]
        value: Option<String>,
        /// Read raw secret value from host stdin
        #[arg(long)]
        value_stdin: bool,
        /// Backing SQLite DB path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Retrieve and decrypt a secret key from the sandbox keychain
    Get {
        sandbox: String,
        /// Keychain key name
        key: String,
        /// Print raw secret value only (when --json is not set)
        #[arg(long)]
        raw: bool,
        /// Backing SQLite DB path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// List keychain key names and update timestamps (never returns secret values)
    List {
        sandbox: String,
        /// Backing SQLite DB path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Delete a secret key from the sandbox keychain
    Rm {
        sandbox: String,
        /// Keychain key name
        key: String,
        /// Backing SQLite DB path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Batch-retrieve multiple secret keys in a single SQLite open/decrypt pass
    GetMany {
        sandbox: String,
        /// One or more keychain key names
        #[arg(required = true)]
        keys: Vec<String>,
        /// Backing SQLite DB path inside /workspace (default: /workspace/data.db)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SyncSubcommand {
    /// Inspect local vs remote object storage revision and pending workspace changes
    Status {
        sandbox: String,
    },
    /// Push local sandbox state and 1:1 /workspace objects to remote object storage
    Push {
        sandbox: String,
        /// Overwrite remote even if remote revision is ahead
        #[arg(long)]
        force: bool,
        /// Expected orchestrator lease epoch verified against remote `_meta/fence.json` before committing
        #[arg(long)]
        lease_epoch: Option<u64>,
    },
    /// Hydrate / pull sandbox state and /workspace objects from remote object storage
    Pull {
        sandbox: String,
        /// Discard unsynced local modifications
        #[arg(long)]
        force: bool,
    },
    /// Safely delete local POSIX cache once verified synced with remote object storage
    Evict {
        sandbox: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum SnapshotSubcommand {
    /// Create an atomic point-in-time snapshot of sandbox storage
    Create {
        sandbox: String,
        name: String,
    },
    /// List snapshots for a sandbox
    List {
        sandbox: String,
    },
    /// Restore sandbox storage to a snapshot
    Restore {
        sandbox: String,
        name: String,
    },
    /// Delete a snapshot
    Rm {
        sandbox: String,
        name: String,
    },
}
