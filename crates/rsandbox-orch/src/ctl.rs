use crate::endpoint_pool::{
    EndpointPool, MAX_HTTP_BODY_BYTES, encode_path_segment, percent_encode, read_bounded_line,
    read_ureq_body_bounded,
};
use crate::error::{OrchError, Result};
use crate::model::{
    CreateSandboxRequest, DbExecRequest, DbQueryRequest, DbSchemaRequest, ExecRequest,
    ExecStreamEvent, FsReadRequest, FsWriteRequest, KeychainSetRequest, LeaseTicketRequest,
    MigrateSandboxRequest, PullImageRequest, SandboxProfile, SandboxType, ShutdownMode,
    ShutdownSandboxRequest, StartSandboxRequest, SyncStrategy, TypeSessionMode,
    UpdateSandboxRequest, VolumeKind, VolumeMountRequest,
};
use clap::{Args, Subcommand, ValueEnum};
use rsandbox::config::{
    CgroupMode, MountAccessMode, NetworkPolicy, ResourceLimits, StorageDriverKind,
    cpu_cores_to_quota_us,
};
use rsandbox::telemetry::{
    HEADER_REQUEST_ID, inject_current_trace_headers, sanitize_or_generate_request_id,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufReader, Read, Write};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const MAX_KEYCHAIN_STDIN_BYTES: u64 = 256 * 1024;
const MAX_CTL_STREAM_LINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Args)]
pub struct CtlArgs {
    /// Controller / Standalone HTTP base URL (or comma-separated failover URLs)
    #[arg(
        long,
        env = "RSANDBOXD_URL",
        default_value = "http://127.0.0.1:8080"
    )]
    pub url: String,

    /// Optional API Bearer token
    #[arg(long, env = "RSANDBOXD_API_TOKEN")]
    pub token: Option<String>,

    #[command(subcommand)]
    pub command: CtlCommand,
}

#[derive(Debug, Subcommand)]
pub enum CtlCommand {
    /// Manage cluster/standalone OCI images (pull, list)
    Image {
        #[command(subcommand)]
        sub: CtlImageCmd,
    },
    /// Manage Sandbox Profiles (templates)
    Profile {
        #[command(subcommand)]
        sub: CtlProfileCmd,
    },
    /// Manage Sandbox Types and their MCP business tool catalogs
    Type {
        #[command(subcommand)]
        sub: CtlTypeCmd,
    },
    /// Manage Sandbox dynamic lifecycle (up, start, exec, shutdown, migrate, etc.)
    Sandbox {
        #[command(subcommand)]
        sub: CtlSandboxCmd,
    },
    /// Manage cluster Worker nodes
    Node {
        #[command(subcommand)]
        sub: CtlNodeCmd,
    },
    /// Query cluster/standalone operational metrics
    Metrics,
    /// Query Controller HA readiness status (`/v1/readyz`)
    Ready,
}

#[derive(Debug, Subcommand)]
pub enum CtlImageCmd {
    /// Pull an OCI / Docker image via the Controller (no Docker daemon required)
    Pull {
        /// OCI image reference (e.g. oci://python:3.12-slim, ghcr.io/org/tool:v1)
        reference: String,
        /// Local/cluster image alias (optional; derived automatically from reference when omitted)
        #[arg(long = "as", visible_alias = "name")]
        name: Option<String>,
        /// Target platform in os/arch[/variant] form (defaults to linux/<host_arch>)
        #[arg(long)]
        platform: Option<String>,
        /// Registry username for private repositories
        #[arg(long, env = "RSANDBOX_OCI_USERNAME")]
        username: Option<String>,
        /// Registry password (prefer --password-stdin or RSANDBOX_OCI_PASSWORD)
        #[arg(long, env = "RSANDBOX_OCI_PASSWORD")]
        password: Option<String>,
        /// Read registry password from stdin
        #[arg(long)]
        password_stdin: bool,
        /// Registry bearer/identity token
        #[arg(long, env = "RSANDBOX_OCI_TOKEN")]
        registry_token: Option<String>,
        /// Allow plain HTTP registries (disabled by default)
        #[arg(long)]
        insecure_http: bool,
        /// Maximum cumulative unpacked rootfs size in MiB (default: 2048, hard cap: 8192)
        #[arg(long)]
        max_unpacked_mb: Option<u64>,
        /// Bypass local OCI layer blob cache
        #[arg(long)]
        no_cache: bool,
        /// Overwrite existing image alias
        #[arg(long)]
        force: bool,
        /// HTTP timeout in seconds for the remote pull request (default: 600)
        #[arg(long, default_value_t = 600)]
        timeout_secs: u64,
    },
    /// List published images available on the Controller / Standalone node
    List,
}

#[derive(Debug, Args)]
pub struct CtlProfileApplyArgs {
    /// Optional JSON file containing full SandboxProfile
    #[arg(long)]
    pub file: Option<PathBuf>,
    /// Profile name (required unless --file is provided)
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long, default_value = "default")]
    pub image: String,
    #[arg(long)]
    pub encrypted: bool,
    #[arg(long)]
    pub writable_rootfs: bool,
    #[arg(long, value_delimiter = ',')]
    pub allow_cmds: Option<Vec<String>>,
    #[arg(long = "bind-cli-net")]
    pub bind_cli_net: Vec<String>,
    /// Idle auto-hibernation timeout in seconds (0 disables; omitted inherits Controller default)
    #[arg(long)]
    pub idle_ttl_secs: Option<u64>,
    #[arg(long, default_value_t = 0)]
    pub min_warm_pool: usize,
    #[arg(long, default_value_t = 30)]
    pub checkpoint_interval_secs: u64,
    #[arg(long, value_enum, default_value_t = CliSyncStrategy::WriteBack)]
    pub sync_strategy: CliSyncStrategy,
    /// Hard physical RAM limit in MiB (cgroups v2 `memory.max`)
    #[arg(long)]
    pub memory_mb: Option<u64>,
    /// Soft memory throttle threshold in MiB (cgroups v2 `memory.high`)
    #[arg(long)]
    pub memory_high_mb: Option<u64>,
    /// Swap hard cap in MiB (cgroups v2 `memory.swap.max`; defaults to 0 when --memory-mb is set)
    #[arg(long)]
    pub memory_swap_mb: Option<u64>,
    /// Optional explicit per-process virtual address space cap in MiB (`RLIMIT_AS`)
    #[arg(long)]
    pub address_space_mb: Option<u64>,
    /// Fractional CPU core quota (e.g. `0.5`, `2.0`; maps to cgroups v2 `cpu.max`)
    #[arg(long)]
    pub cpu_cores: Option<f64>,
    /// Relative CPU scheduling weight (`1..=10000`; maps to cgroups v2 `cpu.weight`)
    #[arg(long)]
    pub cpu_weight: Option<u32>,
    /// Maximum concurrent tasks/threads across the sandbox process tree (`pids.max`; `0` = unlimited)
    #[arg(long)]
    pub pids_max: Option<u64>,
    /// Linux cgroups v2 enforcement mode (`auto` | `required` | `off`)
    #[arg(long, value_enum, default_value_t = CgroupMode::Auto)]
    pub cgroup_mode: CgroupMode,
}

#[derive(Debug, Subcommand)]
pub enum CtlProfileCmd {
    /// Apply (create or update) a Sandbox Profile from flags or a JSON file
    Apply(Box<CtlProfileApplyArgs>),
    List,
    Rm {
        name: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSessionMode {
    Stateful,
    Ephemeral,
}

impl From<CliSessionMode> for TypeSessionMode {
    fn from(m: CliSessionMode) -> Self {
        match m {
            CliSessionMode::Stateful => TypeSessionMode::Stateful,
            CliSessionMode::Ephemeral => TypeSessionMode::Ephemeral,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CtlTypeCmd {
    /// Apply (create or update) a SandboxType & its MCP tool catalog from a JSON file
    Apply {
        #[arg(long)]
        file: PathBuf,
    },
    /// Register the standard built-in /workspace (+ SQLite) MCP SandboxType
    /// (fs_list, fs_read, fs_write, fs_delete + sqlite_schema, sqlite_query, sqlite_exec)
    InitStandard {
        /// SandboxType name (e.g. standard_workspace)
        #[arg(long, default_value = "standard_workspace")]
        name: String,
        /// Referenced SandboxProfile name
        #[arg(long)]
        profile: String,
        /// SQLite database path inside /workspace (ignored when --no-sqlite is set)
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
        /// Session binding mode (stateful or ephemeral)
        #[arg(long, value_enum, default_value_t = CliSessionMode::Stateful)]
        session_mode: CliSessionMode,
        /// Expose only read-only MCP tools (fs_list, fs_read, sqlite_schema, sqlite_query)
        #[arg(long)]
        read_only: bool,
        /// Omit SQLite tools (expose only /workspace file MCP tools)
        #[arg(long)]
        no_sqlite: bool,
    },
    /// Register the standard built-in SQLite MCP SandboxType (sqlite_schema, sqlite_query, sqlite_exec)
    InitSqlite {
        /// SandboxType name (e.g. sqlite_workspace)
        #[arg(long, default_value = "sqlite_workspace")]
        name: String,
        /// Referenced SandboxProfile name
        #[arg(long)]
        profile: String,
        /// SQLite database path inside /workspace
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
        /// Session binding mode (stateful or ephemeral)
        #[arg(long, value_enum, default_value_t = CliSessionMode::Stateful)]
        session_mode: CliSessionMode,
        /// Expose only read-only MCP tools (sqlite_schema + sqlite_query; omit sqlite_exec)
        #[arg(long)]
        read_only: bool,
    },
    List,
    Inspect {
        name: String,
    },
    Rm {
        name: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSyncStrategy {
    WriteBack,
    WriteThrough,
}

impl From<CliSyncStrategy> for SyncStrategy {
    fn from(s: CliSyncStrategy) -> Self {
        match s {
            CliSyncStrategy::WriteBack => SyncStrategy::WriteBack,
            CliSyncStrategy::WriteThrough => SyncStrategy::WriteThrough,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliShutdownMode {
    Hibernate,
    Stop,
    Destroy,
}

impl From<CliShutdownMode> for ShutdownMode {
    fn from(m: CliShutdownMode) -> Self {
        match m {
            CliShutdownMode::Hibernate => ShutdownMode::Hibernate,
            CliShutdownMode::Stop => ShutdownMode::Stop,
            CliShutdownMode::Destroy => ShutdownMode::Destroy,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CtlSandboxCmd {
    /// Create and optionally start/mount a sandbox from a Profile or SandboxType
    Up {
        #[arg(long)]
        profile: Option<String>,
        /// Registered SandboxType name (binds this sandbox to that type's MCP tools)
        #[arg(long = "type")]
        sandbox_type: Option<String>,
        #[arg(long)]
        name: Option<String>,
        /// Volume mount spec: `<kind>:<name>:<source>[:ro|rw]` where kind is `ro_store|rw_store|host`
        #[arg(long = "mount")]
        mounts: Vec<String>,
        #[arg(long = "env")]
        env: Vec<String>,
        #[arg(long)]
        idle_ttl_secs: Option<u64>,
        #[arg(long)]
        no_start: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Fork (CoW clone / freshly re-encrypt) an existing sandbox or snapshot into a new sandbox
    Fork {
        /// Source sandbox ID or name
        sandbox: String,
        #[arg(long)]
        name: Option<String>,
        /// Optional point-in-time snapshot name to fork from
        #[arg(long)]
        from_snapshot: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long = "type")]
        sandbox_type: Option<String>,
        /// Copy parent keychain secrets into the forked child (default: false)
        #[arg(long)]
        copy_keychain: bool,
        #[arg(long)]
        no_start: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Start or wake a sandbox (optionally updating mounts or target node)
    Start {
        sandbox: String,
        #[arg(long = "mount")]
        mounts: Vec<String>,
        #[arg(long)]
        node: Option<String>,
    },
    /// Execute a command inside a sandbox (supports --stream real-time NDJSON)
    Exec {
        sandbox: String,
        #[arg(long, default_value = "/workspace")]
        workdir: String,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        stdin: Option<String>,
        #[arg(long)]
        stream: bool,
        #[arg(long)]
        no_auto_wake: bool,
        /// Optional ephemeral data volume mounts attached only for this execution
        #[arg(long = "mount")]
        mounts: Vec<String>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Kill a specific running exec_id inside a sandbox
    ExecKill {
        sandbox: String,
        exec_id: String,
    },
    /// Read a file inside sandbox /workspace
    FsRead {
        sandbox: String,
        path: String,
    },
    /// Write a file inside sandbox /workspace
    FsWrite {
        sandbox: String,
        path: String,
        #[arg(long)]
        content: String,
    },
    /// Execute a strictly read-only parameterized SQLite query inside sandbox /workspace
    DbQuery {
        sandbox: String,
        #[arg(long)]
        sql: String,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
        #[arg(long)]
        params: Option<String>,
        #[arg(long, default_value_t = 500)]
        max_rows: usize,
    },
    /// Execute a parameterized SQLite write statement inside sandbox /workspace
    DbExec {
        sandbox: String,
        #[arg(long)]
        sql: String,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
        #[arg(long)]
        params: Option<String>,
    },
    /// Inspect SQLite tables, views, columns, and indexes inside sandbox /workspace
    DbSchema {
        sandbox: String,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Store or update a secret key in the sandbox keychain (non-MCP REST API)
    KeychainSet {
        sandbox: String,
        key: String,
        #[arg(long)]
        value: Option<String>,
        /// Read raw secret value from stdin
        #[arg(long)]
        value_stdin: bool,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Retrieve and decrypt a secret key from the sandbox keychain (non-MCP REST API)
    KeychainGet {
        sandbox: String,
        key: String,
        /// Print raw secret value only
        #[arg(long)]
        raw: bool,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// List sandbox keychain key names & timestamps (never returns values)
    KeychainLs {
        sandbox: String,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Delete a secret key from the sandbox keychain
    KeychainRm {
        sandbox: String,
        key: String,
        #[arg(long, default_value = "/workspace/data.db")]
        db: String,
    },
    /// Trigger an immediate checkpoint flush to Object Storage
    Checkpoint {
        sandbox: String,
    },
    /// Issue a short-lived direct Worker HMAC Lease Ticket
    LeaseTicket {
        sandbox: String,
        #[arg(long, default_value_t = 60)]
        ttl_secs: u64,
    },
    /// Dynamically shut down a sandbox (`hibernate`, `stop`, or `destroy`)
    Shutdown {
        sandbox: String,
        #[arg(long, value_enum, default_value_t = CliShutdownMode::Hibernate)]
        mode: CliShutdownMode,
        #[arg(long, default_value_t = 5_000)]
        grace_ms: u64,
    },
    /// Migrate a sandbox to another healthy cluster node
    Migrate {
        sandbox: String,
        #[arg(long)]
        to_node: Option<String>,
    },
    /// Update mutable runtime settings on a sandbox (e.g. idle auto-hibernation TTL)
    Update {
        sandbox: String,
        /// Idle auto-hibernation timeout in seconds (`0` disables auto-hibernation)
        #[arg(long)]
        idle_ttl_secs: Option<u64>,
    },
    Ls,
    Inspect {
        sandbox: String,
    },
    Rm {
        sandbox: String,
        #[arg(long)]
        keep_remote: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum CtlNodeCmd {
    Ls,
    Drain { node_id: String },
    Uncordon { node_id: String },
}

struct CtlClient {
    pool: EndpointPool,
    agent: ureq::Agent,
    stream_agent: ureq::Agent,
    token: Option<String>,
}

impl CtlClient {
    fn new(raw_urls: &str, token: Option<String>) -> Result<Self> {
        let token = token.and_then(|t| (!t.trim().is_empty()).then_some(t));
        let pool = EndpointPool::parse(raw_urls)?;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(180))
            .build();
        let stream_agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .build();
        Ok(Self {
            pool,
            agent,
            stream_agent,
            token,
        })
    }

    fn request_json_with_timeout<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        body: Option<&T>,
        idempotency_key: Option<&str>,
        idempotent: bool,
        timeout_secs: Option<u64>,
    ) -> Result<Value> {
        let payload_opt = match body {
            Some(b) => Some(serde_json::to_string(b)?),
            None => None,
        };
        let req_id = sanitize_or_generate_request_id(None);
        let mut trace_headers = Vec::with_capacity(2);
        inject_current_trace_headers(&mut trace_headers);
        let call = |base_url: &str| {
            let target = format!("{}{path}", base_url.trim_end_matches('/'));
            let mut r = self
                .agent
                .request(method, &target)
                .set(HEADER_REQUEST_ID, &req_id);
            if let Some(secs) = timeout_secs {
                r = r.timeout(Duration::from_secs(secs.max(1)));
            }
            for (hk, hv) in &trace_headers {
                r = r.set(hk, hv);
            }
            if let Some(ref t) = self.token {
                r = r.set("Authorization", &format!("Bearer {t}"));
            }
            if let Some(ik) = idempotency_key {
                r = r.set("Idempotency-Key", ik);
            }
            if let Some(ref raw_json) = payload_opt {
                r.set("Content-Type", "application/json")
                    .send_string(raw_json)
                    .map_err(Box::new)
            } else {
                r.call().map_err(Box::new)
            }
        };
        let resp = if idempotent || idempotency_key.is_some() {
            self.pool.execute_ureq(call)
        } else {
            self.pool.execute_ureq_non_idempotent(call)
        };
        match resp {
            Ok(ok) => {
                let bytes = read_ureq_body_bounded(ok, MAX_HTTP_BODY_BYTES, path)?;
                let text = String::from_utf8_lossy(&bytes);
                Ok(serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text.into_owned())))
            }
            Err(err) => Err(decode_ctl_ureq_err(*err)),
        }
    }

    fn request_json<T: Serialize>(
        &self,
        method: &str,
        path: &str,
        body: Option<&T>,
        idempotency_key: Option<&str>,
        idempotent: bool,
    ) -> Result<Value> {
        self.request_json_with_timeout(method, path, body, idempotency_key, idempotent, None)
    }

    fn get(&self, path: &str) -> Result<Value> {
        self.request_json::<Value>("GET", path, None, None, true)
    }

    fn delete(&self, path: &str) -> Result<Value> {
        self.request_json::<Value>("DELETE", path, None, None, true)
    }

    fn put<T: Serialize>(&self, path: &str, body: &T) -> Result<Value> {
        self.request_json("PUT", path, Some(body), None, true)
    }

    fn patch<T: Serialize>(&self, path: &str, body: &T) -> Result<Value> {
        self.request_json("PATCH", path, Some(body), None, true)
    }

    fn post_idempotent<T: Serialize>(&self, path: &str, body: &T) -> Result<Value> {
        self.request_json("POST", path, Some(body), None, true)
    }

    fn post_mut<T: Serialize>(
        &self,
        path: &str,
        body: &T,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        self.request_json("POST", path, Some(body), idempotency_key, false)
    }

    fn post_mut_with_timeout<T: Serialize>(
        &self,
        path: &str,
        body: &T,
        timeout_secs: u64,
    ) -> Result<Value> {
        self.request_json_with_timeout("POST", path, Some(body), None, false, Some(timeout_secs))
    }

    fn stream_exec_ndjson(&self, path: &str, body: &ExecRequest) -> Result<()> {
        let payload = serde_json::to_string(body)?;
        let req_id = sanitize_or_generate_request_id(None);
        let mut trace_headers = Vec::with_capacity(2);
        inject_current_trace_headers(&mut trace_headers);
        let resp = self
            .pool
            .execute_ureq_non_idempotent(|base_url| {
                let target = format!("{}{path}", base_url.trim_end_matches('/'));
                let mut r = self
                    .stream_agent
                    .post(&target)
                    .set("Content-Type", "application/json")
                    .set(HEADER_REQUEST_ID, &req_id);
                for (hk, hv) in &trace_headers {
                    r = r.set(hk, hv);
                }
                if let Some(ref t) = self.token {
                    r = r.set("Authorization", &format!("Bearer {t}"));
                }
                r.send_string(&payload).map_err(Box::new)
            })
            .map_err(|e| decode_ctl_ureq_err(*e))?;

        let mut reader = BufReader::new(resp.into_reader());
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let mut exit_status: Option<(Option<i32>, Option<i32>, bool, bool)> = None;
        let mut line_buf = Vec::with_capacity(4096);
        while let Some(exceeded) =
            read_bounded_line(&mut reader, &mut line_buf, MAX_CTL_STREAM_LINE_BYTES)
                .map_err(|e| OrchError::worker_unavailable(format!("stream read error: {e}")))?
        {
            if exceeded {
                return Err(OrchError::internal(format!(
                    "exec stream line exceeded {MAX_CTL_STREAM_LINE_BYTES}-byte limit"
                )));
            }
            let Ok(line) = std::str::from_utf8(&line_buf) else {
                continue;
            };
            let t = line.trim();
            if t.is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<ExecStreamEvent>(t) {
                match ev {
                    ExecStreamEvent::Stdout { data } => {
                        stdout.write_all(data.as_bytes())?;
                        stdout.flush()?;
                    }
                    ExecStreamEvent::Stderr { data } => {
                        stderr.write_all(data.as_bytes())?;
                        stderr.flush()?;
                    }
                    ExecStreamEvent::Error { code, message } => {
                        return Err(OrchError::internal(format!("[{code}] {message}")));
                    }
                    ExecStreamEvent::Exit {
                        exit_code,
                        signal,
                        timed_out,
                        oom_killed,
                        ..
                    } => {
                        exit_status = Some((exit_code, signal, timed_out, oom_killed));
                    }
                    ExecStreamEvent::Started { .. } => {}
                }
            }
        }
        let Some((exit_code, signal, timed_out, oom_killed)) = exit_status else {
            return Err(OrchError::worker_unavailable(
                "exec stream ended unexpectedly before Exit event",
            ));
        };
        if timed_out {
            return Err(OrchError::timeout("sandbox exec timed out"));
        }
        if oom_killed {
            return Err(OrchError::internal(
                "sandbox exec terminated by cgroups v2 OOM killer",
            ));
        }
        if let Some(sig) = signal {
            return Err(OrchError::internal(format!(
                "sandbox exec terminated by signal {sig}"
            )));
        }
        if let Some(code) = exit_code
            && code != 0
        {
            return Err(OrchError::internal(format!(
                "sandbox exec exited with non-zero status {code}"
            )));
        }
        Ok(())
    }
}

fn decode_ctl_ureq_err(err: ureq::Error) -> OrchError {
    match err {
        ureq::Error::Status(code, err_resp) => {
            let bytes = read_ureq_body_bounded(err_resp, 1024 * 1024, "ctl").unwrap_or_default();
            if let Ok(env) = serde_json::from_slice::<crate::error::ApiErrorEnvelope>(&bytes) {
                return OrchError::new(env.error.code, env.error.message);
            }
            let text = String::from_utf8_lossy(&bytes);
            OrchError::internal(format!("HTTP {code}: {text}"))
        }
        ureq::Error::Transport(t) => OrchError::worker_unavailable(t.to_string()),
    }
}

fn emit_pretty(v: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn encode_keychain_key_path(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

pub fn run_ctl(args: CtlArgs) -> Result<()> {
    let client = CtlClient::new(&args.url, args.token)?;

    match args.command {
        CtlCommand::Metrics => emit_pretty(&client.get("/v1/metrics")?)?,
        CtlCommand::Ready => emit_pretty(&client.get("/v1/readyz")?)?,
        CtlCommand::Image { sub } => match sub {
            CtlImageCmd::Pull {
                reference,
                name,
                platform,
                username,
                password,
                password_stdin,
                registry_token,
                insecure_http,
                max_unpacked_mb,
                no_cache,
                force,
                timeout_secs,
            } => {
                if password_stdin && password.is_some() {
                    return Err(OrchError::bad_request(
                        "cannot specify both --password and --password-stdin",
                    ));
                }
                let resolved_password = if password_stdin {
                    let mut buf = zeroize::Zeroizing::new(Vec::new());
                    std::io::stdin()
                        .take(4097)
                        .read_to_end(&mut buf)?;
                    if buf.len() > 4096 {
                        return Err(OrchError::bad_request(
                            "registry password stdin exceeds 4096 bytes",
                        ));
                    }
                    let s = zeroize::Zeroizing::new(
                        String::from_utf8(std::mem::take(&mut *buf)).map_err(|e| {
                            OrchError::bad_request(format!(
                                "registry password stdin is not valid UTF-8: {e}"
                            ))
                        })?,
                    );
                    Some(s.trim_end_matches(&['\r', '\n'][..]).to_string())
                } else {
                    password
                };
                let req = PullImageRequest {
                    reference,
                    name,
                    platform,
                    username,
                    password: resolved_password,
                    registry_token,
                    insecure_http,
                    max_unpacked_mb,
                    use_blob_cache: !no_cache,
                    force,
                };
                let resp = client.post_mut_with_timeout(
                    "/v1/images/pull",
                    &req,
                    timeout_secs.max(10),
                )?;
                emit_pretty(&resp)?;
            }
            CtlImageCmd::List => emit_pretty(&client.get("/v1/images")?)?,
        },
        CtlCommand::Profile { sub } => match sub {
            CtlProfileCmd::Apply(args) => {
                let CtlProfileApplyArgs {
                    file,
                    name,
                    image,
                    encrypted,
                    writable_rootfs,
                    allow_cmds,
                    bind_cli_net,
                    idle_ttl_secs,
                    min_warm_pool,
                    checkpoint_interval_secs,
                    sync_strategy,
                    memory_mb,
                    memory_high_mb,
                    memory_swap_mb,
                    address_space_mb,
                    cpu_cores,
                    cpu_weight,
                    pids_max,
                    cgroup_mode,
                } = *args;
                let body_val: Value = if let Some(path) = file {
                    let raw = std::fs::read_to_string(&path)?;
                    serde_json::from_str(&raw)?
                } else {
                    let pname = name.ok_or_else(|| {
                        OrchError::bad_request("either --file or --name must be provided")
                    })?;
                    let net_policy = if !bind_cli_net.is_empty() {
                        NetworkPolicy::CliBound
                    } else {
                        NetworkPolicy::Isolated
                    };
                    let mut limits = ResourceLimits {
                        cgroup_mode,
                        ..ResourceLimits::default()
                    };
                    if let Some(mb) = memory_mb {
                        limits.memory_limit_bytes = Some(mb.saturating_mul(1024 * 1024));
                    }
                    if let Some(mb) = memory_high_mb {
                        limits.memory_high_bytes = Some(mb.saturating_mul(1024 * 1024));
                    }
                    if let Some(mb) = memory_swap_mb {
                        limits.memory_swap_max_bytes = Some(mb.saturating_mul(1024 * 1024));
                    }
                    if let Some(mb) = address_space_mb {
                        limits.address_space_limit_bytes = Some(mb.saturating_mul(1024 * 1024));
                    }
                    if let Some(cores) = cpu_cores {
                        limits.cpu_quota_us =
                            Some(cpu_cores_to_quota_us(cores, limits.cpu_period_us)?);
                    }
                    if let Some(w) = cpu_weight {
                        limits.cpu_weight = Some(w);
                    }
                    if let Some(p) = pids_max {
                        limits.pids_max = if p == 0 { None } else { Some(p) };
                    }
                    limits.validate()?;
                    let profile = SandboxProfile {
                        name: pname,
                        image,
                        writable_rootfs,
                        storage_driver: StorageDriverKind::Auto,
                        allow_cmds,
                        network_policy: net_policy,
                        bind_cli_net,
                        max_net_mb: 64,
                        allow_private_net: false,
                        limits,
                        encrypted,
                        key_ref: None,
                        sync_strategy: sync_strategy.into(),
                        checkpoint_interval_secs,
                        idle_ttl_secs: idle_ttl_secs.unwrap_or(300),
                        min_warm_pool,
                        env: BTreeMap::new(),
                        default_mounts: Vec::new(),
                        node_selector: BTreeMap::new(),
                        updated_at: chrono::Utc::now(),
                    };
                    let mut val = serde_json::to_value(&profile)?;
                    if idle_ttl_secs.is_none()
                        && let Some(obj) = val.as_object_mut()
                    {
                        obj.remove("idle_ttl_secs");
                    }
                    val
                };
                emit_pretty(&client.post_idempotent("/v1/profiles", &body_val)?)?;
            }
            CtlProfileCmd::List => emit_pretty(&client.get("/v1/profiles")?)?,
            CtlProfileCmd::Rm { name } => {
                let p = format!("/v1/profiles/{}", encode_path_segment(&name));
                emit_pretty(&client.delete(&p)?)?;
            }
        },
        CtlCommand::Type { sub } => match sub {
            CtlTypeCmd::Apply { file } => {
                let raw = std::fs::read_to_string(&file)?;
                let stype: SandboxType = serde_json::from_str(&raw)?;
                emit_pretty(&client.post_idempotent("/v1/types", &stype)?)?;
            }
            CtlTypeCmd::InitStandard {
                name,
                profile,
                db,
                session_mode,
                read_only,
                no_sqlite,
            } => {
                let stype = SandboxType::standard_workspace(
                    name,
                    profile,
                    session_mode.into(),
                    read_only,
                    !no_sqlite,
                    db,
                );
                emit_pretty(&client.post_idempotent("/v1/types", &stype)?)?;
            }
            CtlTypeCmd::InitSqlite {
                name,
                profile,
                db,
                session_mode,
                read_only,
            } => {
                let stype =
                    SandboxType::standard_sqlite(name, profile, db, session_mode.into(), read_only);
                emit_pretty(&client.post_idempotent("/v1/types", &stype)?)?;
            }
            CtlTypeCmd::List => emit_pretty(&client.get("/v1/types")?)?,
            CtlTypeCmd::Inspect { name } => {
                let p = format!("/v1/types/{}", encode_path_segment(&name));
                emit_pretty(&client.get(&p)?)?;
            }
            CtlTypeCmd::Rm { name, force } => {
                let enc = encode_path_segment(&name);
                let p = if force {
                    format!("/v1/types/{enc}?force=true")
                } else {
                    format!("/v1/types/{enc}")
                };
                emit_pretty(&client.delete(&p)?)?;
            }
        },
        CtlCommand::Sandbox { sub } => match sub {
            CtlSandboxCmd::Up {
                profile,
                sandbox_type,
                name,
                mounts,
                env,
                idle_ttl_secs,
                no_start,
                idempotency_key,
            } => {
                if profile.is_none() && sandbox_type.is_none() {
                    return Err(OrchError::bad_request(
                        "either --profile or --type must be provided",
                    ));
                }
                let parsed_mounts = parse_cli_mounts(&mounts)?;
                let mut env_map = BTreeMap::new();
                for pair in env {
                    let (k, v) = pair.split_once('=').ok_or_else(|| {
                        OrchError::bad_request(format!("invalid --env '{pair}': expected KEY=VALUE"))
                    })?;
                    env_map.insert(k.to_string(), v.to_string());
                }
                let body = CreateSandboxRequest {
                    profile: profile.unwrap_or_default(),
                    sandbox_type,
                    name,
                    mounts: parsed_mounts,
                    env: env_map,
                    idle_ttl_secs,
                    auto_start: !no_start,
                    node_selector: BTreeMap::new(),
                    require_linux_exec: false,
                };
                emit_pretty(&client.post_mut(
                    "/v1/sandboxes",
                    &body,
                    idempotency_key.as_deref(),
                )?)?;
            }
            CtlSandboxCmd::Fork {
                sandbox,
                name,
                from_snapshot,
                profile,
                sandbox_type,
                copy_keychain,
                no_start,
                idempotency_key,
            } => {
                let body = crate::model::ForkSandboxRequest {
                    name,
                    from_snapshot,
                    profile,
                    sandbox_type,
                    start: !no_start,
                    copy_keychain,
                    mounts: None,
                    env: BTreeMap::new(),
                    idle_ttl_secs: None,
                    node_selector: BTreeMap::new(),
                    require_linux_exec: false,
                };
                let p = format!("/v1/sandboxes/{}/fork", encode_path_segment(&sandbox));
                emit_pretty(&client.post_mut(&p, &body, idempotency_key.as_deref())?)?;
            }
            CtlSandboxCmd::Start {
                sandbox,
                mounts,
                node,
            } => {
                let parsed = if mounts.is_empty() {
                    None
                } else {
                    Some(parse_cli_mounts(&mounts)?)
                };
                let body = StartSandboxRequest {
                    mounts: parsed,
                    target_node: node,
                    require_linux_exec: false,
                };
                let p = format!("/v1/sandboxes/{}/start", encode_path_segment(&sandbox));
                emit_pretty(&client.post_idempotent(&p, &body)?)?;
            }
            CtlSandboxCmd::Exec {
                sandbox,
                workdir,
                timeout_ms,
                stdin,
                stream,
                no_auto_wake,
                mounts,
                command,
            } => {
                let extra_mounts = parse_cli_mounts(&mounts)?;
                let body = ExecRequest {
                    keychain_keys: None,
                    command,
                    workdir,
                    env: BTreeMap::new(),
                    stdin,
                    timeout_ms,
                    max_output_bytes: None,
                    auto_wake: !no_auto_wake,
                    extra_mounts,
                };
                let enc = encode_path_segment(&sandbox);
                if stream {
                    client.stream_exec_ndjson(&format!("/v1/sandboxes/{enc}/exec/stream"), &body)?;
                } else {
                    let exec_http_timeout_secs = timeout_ms
                        .map(|ms| (ms / 1000).saturating_add(60))
                        .unwrap_or(180);
                    let v = client.post_mut_with_timeout(
                        &format!("/v1/sandboxes/{enc}/exec"),
                        &body,
                        exec_http_timeout_secs,
                    )?;
                    emit_pretty(&v)?;
                }
            }
            CtlSandboxCmd::ExecKill { sandbox, exec_id } => {
                let p = format!(
                    "/v1/sandboxes/{}/execs/{}/kill",
                    encode_path_segment(&sandbox),
                    encode_path_segment(&exec_id)
                );
                emit_pretty(&client.post_idempotent(&p, &json!({}))?)?;
            }
            CtlSandboxCmd::FsRead { sandbox, path } => {
                let body = FsReadRequest {
                    path,
                    max_bytes: 4 * 1024 * 1024,
                    auto_wake: true,
                };
                let p = format!("/v1/sandboxes/{}/fs/read", encode_path_segment(&sandbox));
                emit_pretty(&client.post_idempotent(&p, &body)?)?;
            }
            CtlSandboxCmd::FsWrite {
                sandbox,
                path,
                content,
            } => {
                let body = FsWriteRequest {
                    path,
                    content,
                    encoding: rsandbox::storage::patch::FsContentEncoding::Utf8,
                    append: false,
                    auto_wake: true,
                };
                let p = format!("/v1/sandboxes/{}/fs/write", encode_path_segment(&sandbox));
                emit_pretty(&client.post_mut(&p, &body, None)?)?;
            }
            CtlSandboxCmd::DbQuery {
                sandbox,
                sql,
                db,
                params,
                max_rows,
            } => {
                let parsed_params = parse_optional_json_params(params.as_deref())?;
                let body = DbQueryRequest {
                    db_path: db,
                    sql,
                    params: parsed_params,
                    max_rows,
                    timeout_ms: None,
                    auto_wake: true,
                };
                let p = format!("/v1/sandboxes/{}/db/query", encode_path_segment(&sandbox));
                emit_pretty(&client.post_idempotent(&p, &body)?)?;
            }
            CtlSandboxCmd::DbExec {
                sandbox,
                sql,
                db,
                params,
            } => {
                let parsed_params = parse_optional_json_params(params.as_deref())?;
                let body = DbExecRequest {
                    db_path: db,
                    sql: Some(sql),
                    params: parsed_params,
                    statements: Vec::new(),
                    timeout_ms: None,
                    auto_wake: true,
                };
                let p = format!("/v1/sandboxes/{}/db/exec", encode_path_segment(&sandbox));
                emit_pretty(&client.post_mut(&p, &body, None)?)?;
            }
            CtlSandboxCmd::DbSchema { sandbox, db } => {
                let body = DbSchemaRequest {
                    db_path: db,
                    auto_wake: true,
                };
                let p = format!("/v1/sandboxes/{}/db/schema", encode_path_segment(&sandbox));
                emit_pretty(&client.post_idempotent(&p, &body)?)?;
            }
            CtlSandboxCmd::KeychainSet {
                sandbox,
                key,
                value,
                value_stdin,
                db,
            } => {
                if value.is_some() && value_stdin {
                    return Err(OrchError::bad_request(
                        "keychain-set accepts either --value or --value-stdin, not both",
                    ));
                }
                let secret: Zeroizing<String> = if value_stdin {
                    let mut raw = Zeroizing::new(String::new());
                    let mut limited = std::io::stdin().take(MAX_KEYCHAIN_STDIN_BYTES + 1);
                    limited.read_to_string(&mut raw)?;
                    if (raw.len() as u64) > MAX_KEYCHAIN_STDIN_BYTES {
                        return Err(OrchError::bad_request(format!(
                            "keychain secret from stdin exceeds limit ({MAX_KEYCHAIN_STDIN_BYTES} bytes)"
                        )));
                    }
                    raw
                } else {
                    Zeroizing::new(value.ok_or_else(|| {
                        OrchError::bad_request("keychain-set requires --value or --value-stdin")
                    })?)
                };
                let body = KeychainSetRequest {
                    value: secret.to_string(),
                    db_path: db,
                    auto_wake: true,
                };
                let p = format!(
                    "/v1/sandboxes/{}/keychain/{}",
                    encode_path_segment(&sandbox),
                    encode_keychain_key_path(&key)
                );
                emit_pretty(&client.put(&p, &body)?)?;
            }
            CtlSandboxCmd::KeychainGet {
                sandbox,
                key,
                raw,
                db,
            } => {
                let q = db_query_suffix(&db);
                let p = format!(
                    "/v1/sandboxes/{}/keychain/{}{q}",
                    encode_path_segment(&sandbox),
                    encode_keychain_key_path(&key)
                );
                let v = client.get(&p)?;
                if raw {
                    if let Some(s) = v.get("value").and_then(|x| x.as_str()) {
                        print!("{s}");
                    } else {
                        emit_pretty(&v)?;
                    }
                } else {
                    emit_pretty(&v)?;
                }
            }
            CtlSandboxCmd::KeychainLs { sandbox, db } => {
                let q = db_query_suffix(&db);
                let p = format!(
                    "/v1/sandboxes/{}/keychain{q}",
                    encode_path_segment(&sandbox)
                );
                emit_pretty(&client.get(&p)?)?;
            }
            CtlSandboxCmd::KeychainRm { sandbox, key, db } => {
                let q = db_query_suffix(&db);
                let p = format!(
                    "/v1/sandboxes/{}/keychain/{}{q}",
                    encode_path_segment(&sandbox),
                    encode_keychain_key_path(&key)
                );
                emit_pretty(&client.delete(&p)?)?;
            }
            CtlSandboxCmd::Checkpoint { sandbox } => {
                let p = format!("/v1/sandboxes/{}/checkpoint", encode_path_segment(&sandbox));
                emit_pretty(&client.post_idempotent(&p, &json!({}))?)?;
            }
            CtlSandboxCmd::LeaseTicket { sandbox, ttl_secs } => {
                let body = LeaseTicketRequest { ttl_secs };
                let p = format!(
                    "/v1/sandboxes/{}/lease-ticket",
                    encode_path_segment(&sandbox)
                );
                emit_pretty(&client.post_idempotent(&p, &body)?)?;
            }
            CtlSandboxCmd::Shutdown {
                sandbox,
                mode,
                grace_ms,
            } => {
                let body = ShutdownSandboxRequest {
                    mode: mode.into(),
                    grace_ms,
                    keep_remote: false,
                };
                let p = format!("/v1/sandboxes/{}/shutdown", encode_path_segment(&sandbox));
                emit_pretty(&client.post_mut(&p, &body, None)?)?;
            }
            CtlSandboxCmd::Migrate { sandbox, to_node } => {
                let body = MigrateSandboxRequest {
                    target_node: to_node,
                    grace_ms: 5_000,
                };
                let p = format!("/v1/sandboxes/{}/migrate", encode_path_segment(&sandbox));
                emit_pretty(&client.post_mut(&p, &body, None)?)?;
            }
            CtlSandboxCmd::Update {
                sandbox,
                idle_ttl_secs,
            } => {
                let body = UpdateSandboxRequest { idle_ttl_secs };
                let p = format!("/v1/sandboxes/{}", encode_path_segment(&sandbox));
                emit_pretty(&client.patch(&p, &body)?)?;
            }
            CtlSandboxCmd::Ls => emit_pretty(&client.get("/v1/sandboxes")?)?,
            CtlSandboxCmd::Inspect { sandbox } => {
                let p = format!("/v1/sandboxes/{}", encode_path_segment(&sandbox));
                emit_pretty(&client.get(&p)?)?;
            }
            CtlSandboxCmd::Rm {
                sandbox,
                keep_remote,
            } => {
                let p = format!(
                    "/v1/sandboxes/{}?keep_remote={keep_remote}",
                    encode_path_segment(&sandbox)
                );
                emit_pretty(&client.delete(&p)?)?;
            }
        },
        CtlCommand::Node { sub } => match sub {
            CtlNodeCmd::Ls => emit_pretty(&client.get("/v1/nodes")?)?,
            CtlNodeCmd::Drain { node_id } => {
                let p = format!("/v1/nodes/{}/drain", encode_path_segment(&node_id));
                emit_pretty(&client.post_idempotent(&p, &json!({}))?)?;
            }
            CtlNodeCmd::Uncordon { node_id } => {
                let p = format!("/v1/nodes/{}/uncordon", encode_path_segment(&node_id));
                emit_pretty(&client.post_idempotent(&p, &json!({}))?)?;
            }
        },
    }
    Ok(())
}

fn parse_cli_mounts(raw: &[String]) -> Result<Vec<VolumeMountRequest>> {
    raw.iter().map(|m| parse_cli_volume_mount(m)).collect()
}

fn parse_optional_json_params(raw: Option<&str>) -> Result<Value> {
    match raw {
        Some(s) if !s.trim().is_empty() => Ok(serde_json::from_str(s)?),
        _ => Ok(Value::Null),
    }
}

fn db_query_suffix(db: &str) -> String {
    if db == rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH {
        return String::new();
    }
    format!("?db_path={}", percent_encode(db, true, false))
}

fn parse_cli_volume_mount(raw: &str) -> Result<VolumeMountRequest> {
    let (kind_raw, rest) = raw.split_once(':').ok_or_else(|| {
        OrchError::bad_request(format!(
            "invalid --mount '{raw}': expected '<ro_store|rw_store|host>:<name>:<source>[:ro|rw]'"
        ))
    })?;
    let (name_raw, source_and_mode) = rest.split_once(':').ok_or_else(|| {
        OrchError::bad_request(format!(
            "invalid --mount '{raw}': expected '<ro_store|rw_store|host>:<name>:<source>[:ro|rw]'"
        ))
    })?;
    let kind = match kind_raw {
        "ro_store" | "object_store_ro" => VolumeKind::ObjectStoreRo,
        "rw_store" | "object_store_rw" => VolumeKind::ObjectStoreRw,
        "host" | "host_path" => VolumeKind::HostPath,
        other => {
            return Err(OrchError::bad_request(format!(
                "unknown mount kind '{other}': expected ro_store, rw_store, or host"
            )));
        }
    };
    let (source, mode) = if let Some(src) = source_and_mode.strip_suffix(":ro") {
        (src, Some(MountAccessMode::Ro))
    } else if let Some(src) = source_and_mode.strip_suffix(":rw") {
        (src, Some(MountAccessMode::Rw))
    } else {
        (source_and_mode, None)
    };
    if name_raw.trim().is_empty() || source.trim().is_empty() {
        return Err(OrchError::bad_request(format!(
            "invalid --mount '{raw}': mount name and source cannot be empty"
        )));
    }
    Ok(VolumeMountRequest {
        name: name_raw.to_string(),
        kind,
        source: source.to_string(),
        target: None,
        mode,
        allow_exec: false,
        plaintext: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_volume_mount_preserves_colons_in_source() {
        let m = parse_cli_volume_mount("host:docs:/data/a:b:ro").unwrap();
        assert_eq!(m.name, "docs");
        assert_eq!(m.source, "/data/a:b");
        assert_eq!(m.mode, Some(MountAccessMode::Ro));

        let m2 = parse_cli_volume_mount("ro_store:kb:datasets/v1:2026").unwrap();
        assert_eq!(m2.source, "datasets/v1:2026");
        assert_eq!(m2.mode, None);

        assert!(parse_cli_volume_mount("host::/tmp:ro").is_err());
        assert!(parse_cli_volume_mount("host:name::ro").is_err());
    }

    #[test]
    fn encode_keychain_key_path_preserves_slashes_and_encodes_segments() {
        assert_eq!(encode_keychain_key_path("/aws/prod/key"), "aws/prod/key");
        assert_eq!(
            encode_keychain_key_path("org/my key+1"),
            "org/my%20key%2B1"
        );
    }
}
