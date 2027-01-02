use crate::endpoint_pool::{
    EndpointPool, MAX_HTTP_BODY_BYTES, UreqAgentOptions, build_ureq_agent, encode_path_segment,
    percent_encode, read_bounded_line, read_ureq_body_bounded, validate_path_segment,
};
use crate::error::{OrchError, OrchErrorCode, Result};
use crate::model::{
    CreateSandboxRequest, DbExecRequest, DbQueryRequest, DbSchemaRequest, ExecRequest,
    ExecStreamEvent, ForkSandboxRequest, FsReadRequest, FsWriteRequest, KeychainSetRequest,
    LeaseTicketRequest, MigrateSandboxRequest, PullImageRequest, SandboxProfile, SandboxType,
    ShutdownMode, ShutdownSandboxRequest, StartSandboxRequest, SyncStrategy, TypeSessionMode,
    UpdateSandboxRequest, VolumeKind, VolumeMountRequest,
};
use clap::{Args, Subcommand, ValueEnum};
use rsandbox::config::{
    CgroupMode, MountAccessMode, NetworkPolicy, ResourceLimits, StorageDriverKind,
    cpu_cores_to_quota_us,
};
use rsandbox::secret::{SecretResolver, is_vault_ref_str};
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
    #[arg(long, env = "RSANDBOXD_URL", default_value = "http://127.0.0.1:8080")]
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
    Image { #[command(subcommand)] sub: CtlImageCmd },
    /// Manage Sandbox Profiles (templates)
    Profile { #[command(subcommand)] sub: CtlProfileCmd },
    /// Manage Sandbox Types and their MCP business tool catalogs
    Type { #[command(subcommand)] sub: CtlTypeCmd },
    /// Manage Sandbox dynamic lifecycle (up, start, exec, shutdown, migrate, etc.)
    Sandbox { #[command(subcommand)] sub: CtlSandboxCmd },
    /// Manage cluster Worker nodes
    Node { #[command(subcommand)] sub: CtlNodeCmd },
    /// Query cluster/standalone operational metrics
    Metrics,
    /// Query Controller HA readiness status (`/v1/readyz`)
    Ready,
}

#[derive(Debug, Subcommand)]
pub enum CtlImageCmd {
    /// Pull an OCI / Docker image via the Controller (no Docker daemon required)
    Pull {
        reference: String,
        #[arg(long = "as", visible_alias = "name")] name: Option<String>,
        #[arg(long)] platform: Option<String>,
        #[arg(long, env = "RSANDBOX_OCI_USERNAME")] username: Option<String>,
        #[arg(long, env = "RSANDBOX_OCI_PASSWORD")] password: Option<String>,
        #[arg(long)] password_stdin: bool,
        #[arg(long, env = "RSANDBOX_OCI_TOKEN")] registry_token: Option<String>,
        #[arg(long)] insecure_http: bool,
        #[arg(long)] max_unpacked_mb: Option<u64>,
        #[arg(long)] no_cache: bool,
        #[arg(long)] force: bool,
        #[arg(long, default_value_t = 600)] timeout_secs: u64,
    },
    /// List published images available on the Controller / Standalone node
    List,
}

#[derive(Debug, Args)]
pub struct CtlProfileApplyArgs {
    #[arg(long)] pub file: Option<PathBuf>,
    #[arg(long)] pub name: Option<String>,
    #[arg(long, default_value = "default")] pub image: String,
    #[arg(long)] pub encrypted: bool,
    #[arg(long)] pub key_ref: Option<String>,
    #[arg(long)] pub writable_rootfs: bool,
    #[arg(long, value_delimiter = ',')] pub allow_cmds: Option<Vec<String>>,
    #[arg(long = "bind-cli-net")] pub bind_cli_net: Vec<String>,
    #[arg(long)] pub idle_ttl_secs: Option<u64>,
    #[arg(long, default_value_t = 0)] pub min_warm_pool: usize,
    #[arg(long, default_value_t = 30)] pub checkpoint_interval_secs: u64,
    #[arg(long, value_enum, default_value_t = CliSyncStrategy::WriteBack)] pub sync_strategy: CliSyncStrategy,
    #[arg(long)] pub memory_mb: Option<u64>,
    #[arg(long)] pub memory_high_mb: Option<u64>,
    #[arg(long)] pub memory_swap_mb: Option<u64>,
    #[arg(long)] pub address_space_mb: Option<u64>,
    #[arg(long)] pub cpu_cores: Option<f64>,
    #[arg(long)] pub cpu_weight: Option<u32>,
    #[arg(long)] pub pids_max: Option<u64>,
    #[arg(long, value_enum, default_value_t = CgroupMode::Auto)] pub cgroup_mode: CgroupMode,
}

#[derive(Debug, Subcommand)]
pub enum CtlProfileCmd {
    Apply(Box<CtlProfileApplyArgs>),
    List,
    Rm { name: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSessionMode { Stateful, Ephemeral }
impl From<CliSessionMode> for TypeSessionMode {
    fn from(m: CliSessionMode) -> Self {
        match m { CliSessionMode::Stateful => Self::Stateful, CliSessionMode::Ephemeral => Self::Ephemeral }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliSyncStrategy { WriteBack, WriteThrough }
impl From<CliSyncStrategy> for SyncStrategy {
    fn from(s: CliSyncStrategy) -> Self {
        match s { CliSyncStrategy::WriteBack => Self::WriteBack, CliSyncStrategy::WriteThrough => Self::WriteThrough }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliShutdownMode { Hibernate, Stop, Destroy }
impl From<CliShutdownMode> for ShutdownMode {
    fn from(m: CliShutdownMode) -> Self {
        match m {
            CliShutdownMode::Hibernate => Self::Hibernate,
            CliShutdownMode::Stop => Self::Stop,
            CliShutdownMode::Destroy => Self::Destroy,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum CtlTypeCmd {
    Apply { #[arg(long)] file: PathBuf },
    InitStandard {
        #[arg(long, default_value = "standard_workspace")] name: String,
        #[arg(long)] profile: String,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
        #[arg(long, value_enum, default_value_t = CliSessionMode::Stateful)] session_mode: CliSessionMode,
        #[arg(long)] read_only: bool,
        #[arg(long)] no_sqlite: bool,
    },
    InitSqlite {
        #[arg(long, default_value = "sqlite_workspace")] name: String,
        #[arg(long)] profile: String,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
        #[arg(long, value_enum, default_value_t = CliSessionMode::Stateful)] session_mode: CliSessionMode,
        #[arg(long)] read_only: bool,
    },
    List,
    Inspect { name: String },
    Rm { name: String, #[arg(long)] force: bool },
}

#[derive(Debug, Subcommand)]
pub enum CtlSandboxCmd {
    Up {
        #[arg(long)] profile: Option<String>,
        #[arg(long = "type")] sandbox_type: Option<String>,
        #[arg(long)] name: Option<String>,
        #[arg(long = "mount")] mounts: Vec<String>,
        #[arg(long = "env")] env: Vec<String>,
        #[arg(long)] idle_ttl_secs: Option<u64>,
        #[arg(long)] no_start: bool,
        #[arg(long)] idempotency_key: Option<String>,
    },
    Fork {
        sandbox: String,
        #[arg(long)] name: Option<String>,
        #[arg(long)] from_snapshot: Option<String>,
        #[arg(long)] profile: Option<String>,
        #[arg(long = "type")] sandbox_type: Option<String>,
        #[arg(long)] copy_keychain: bool,
        #[arg(long)] no_start: bool,
        #[arg(long)] idempotency_key: Option<String>,
    },
    Start {
        sandbox: String,
        #[arg(long = "mount")] mounts: Vec<String>,
        #[arg(long)] node: Option<String>,
    },
    Exec {
        sandbox: String,
        #[arg(long, default_value = "/workspace")] workdir: String,
        #[arg(long)] timeout_ms: Option<u64>,
        #[arg(long)] stdin: Option<String>,
        #[arg(long)] stream: bool,
        #[arg(long)] no_auto_wake: bool,
        #[arg(long = "mount")] mounts: Vec<String>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)] command: Vec<String>,
    },
    ExecKill { sandbox: String, exec_id: String },
    FsRead { sandbox: String, path: String },
    FsWrite { sandbox: String, path: String, #[arg(long)] content: String },
    DbQuery {
        sandbox: String,
        #[arg(long)] sql: String,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
        #[arg(long)] params: Option<String>,
        #[arg(long, default_value_t = 500)] max_rows: usize,
    },
    DbExec {
        sandbox: String,
        #[arg(long)] sql: String,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
        #[arg(long)] params: Option<String>,
    },
    DbSchema { sandbox: String, #[arg(long, default_value = "/workspace/data.db")] db: String },
    KeychainSet {
        sandbox: String,
        key: String,
        #[arg(long)] value: Option<String>,
        #[arg(long)] value_stdin: bool,
        /// Store a dynamic Vault reference (e.g. vault://secret/app#api_key) instead of a literal value
        #[arg(long)] vault_ref: Option<String>,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
    },
    KeychainGet {
        sandbox: String,
        key: String,
        #[arg(long)] raw: bool,
        /// Return the raw vault:// reference URI instead of resolving it from Vault
        #[arg(long)] raw_ref: bool,
        #[arg(long, default_value = "/workspace/data.db")] db: String,
    },
    KeychainLs { sandbox: String, #[arg(long, default_value = "/workspace/data.db")] db: String },
    KeychainRm { sandbox: String, key: String, #[arg(long, default_value = "/workspace/data.db")] db: String },
    Checkpoint { sandbox: String },
    LeaseTicket { sandbox: String, #[arg(long, default_value_t = 60)] ttl_secs: u64 },
    Shutdown {
        sandbox: String,
        #[arg(long, value_enum, default_value_t = CliShutdownMode::Hibernate)] mode: CliShutdownMode,
        #[arg(long, default_value_t = 5_000)] grace_ms: u64,
    },
    Migrate { sandbox: String, #[arg(long)] to_node: Option<String> },
    Update { sandbox: String, #[arg(long)] idle_ttl_secs: Option<u64> },
    Ls,
    Inspect { sandbox: String },
    Rm { sandbox: String, #[arg(long)] keep_remote: bool },
}

#[derive(Debug, Subcommand)]
pub enum CtlNodeCmd { Ls, Drain { node_id: String }, Uncordon { node_id: String } }

struct CtlClient {
    pool: EndpointPool,
    agent: ureq::Agent,
    stream_agent: ureq::Agent,
    token: Option<String>,
}

impl CtlClient {
    fn new(raw_urls: &str, token: Option<String>) -> Result<Self> {
        Ok(Self {
            pool: EndpointPool::parse(raw_urls)?,
            agent: build_ureq_agent(UreqAgentOptions {
                timeout_connect: Some(Duration::from_secs(10)),
                timeout: Some(Duration::from_secs(180)),
                ..Default::default()
            })?,
            stream_agent: build_ureq_agent(UreqAgentOptions {
                timeout_connect: Some(Duration::from_secs(10)),
                ..Default::default()
            })?,
            token: token.filter(|t| !t.trim().is_empty()),
        })
    }

    fn apply_headers(&self, mut r: ureq::Request, req_id: &str, trace: &[(String, String)], ik: Option<&str>) -> ureq::Request {
        r = r.set(HEADER_REQUEST_ID, req_id);
        for (hk, hv) in trace { r = r.set(hk, hv); }
        if let Some(ref t) = self.token { r = r.set("Authorization", &format!("Bearer {t}")); }
        if let Some(ik) = ik { r = r.set("Idempotency-Key", ik); }
        r
    }

    fn request_json_with_timeout<T: Serialize>(
        &self, method: &str, path: &str, body: Option<&T>,
        idempotency_key: Option<&str>, idempotent: bool, timeout_secs: Option<u64>,
    ) -> Result<Value> {
        let payload_opt = body.map(serde_json::to_string).transpose()?;
        let req_id = sanitize_or_generate_request_id(None);
        let mut trace = Vec::with_capacity(2);
        inject_current_trace_headers(&mut trace);
        let call = |base_url: &str| {
            let mut r = self.apply_headers(
                self.agent.request(method, &format!("{}{path}", base_url.trim_end_matches('/'))),
                &req_id, &trace, idempotency_key,
            );
            if let Some(secs) = timeout_secs { r = r.timeout(Duration::from_secs(secs.max(1))); }
            if let Some(ref raw) = payload_opt {
                r.set("Content-Type", "application/json").send_string(raw).map_err(Box::new)
            } else {
                r.call().map_err(Box::new)
            }
        };
        let resp = if idempotent || idempotency_key.is_some() {
            self.pool.execute_ureq(call)
        } else {
            self.pool.execute_ureq_non_idempotent(call)
        }.map_err(|e| decode_ctl_ureq_err(*e))?;
        if (300..400).contains(&resp.status()) {
            return Err(OrchError::new(
                OrchErrorCode::UpstreamError,
                format!("controller returned HTTP {} redirect for {path}; redirects are disabled", resp.status()),
            ));
        }
        let bytes = read_ureq_body_bounded(resp, MAX_HTTP_BODY_BYTES, path)?;
        let text = String::from_utf8_lossy(&bytes);
        Ok(serde_json::from_str(&text).unwrap_or_else(|_| Value::String(text.into_owned())))
    }

    fn get(&self, p: &str) -> Result<Value> { self.request_json_with_timeout::<Value>("GET", p, None, None, true, None) }
    fn delete(&self, p: &str) -> Result<Value> { self.request_json_with_timeout::<Value>("DELETE", p, None, None, true, None) }
    fn put<T: Serialize>(&self, p: &str, b: &T) -> Result<Value> { self.request_json_with_timeout("PUT", p, Some(b), None, true, None) }
    fn patch<T: Serialize>(&self, p: &str, b: &T) -> Result<Value> { self.request_json_with_timeout("PATCH", p, Some(b), None, true, None) }
    fn post_idemp<T: Serialize>(&self, p: &str, b: &T) -> Result<Value> { self.request_json_with_timeout("POST", p, Some(b), None, true, None) }
    fn post_mut<T: Serialize>(&self, p: &str, b: &T, ik: Option<&str>) -> Result<Value> { self.request_json_with_timeout("POST", p, Some(b), ik, false, None) }
    fn post_mut_timeout<T: Serialize>(&self, p: &str, b: &T, s: u64) -> Result<Value> { self.request_json_with_timeout("POST", p, Some(b), None, false, Some(s)) }

    fn stream_exec_ndjson(&self, path: &str, body: &ExecRequest) -> Result<()> {
        let payload = serde_json::to_string(body)?;
        let req_id = sanitize_or_generate_request_id(None);
        let mut trace = Vec::with_capacity(2);
        inject_current_trace_headers(&mut trace);
        let resp = self.pool.execute_ureq_non_idempotent(|base| {
            self.apply_headers(self.stream_agent.post(&format!("{}{path}", base.trim_end_matches('/'))), &req_id, &trace, None)
                .set("Content-Type", "application/json")
                .send_string(&payload).map_err(Box::new)
        }).map_err(|e| decode_ctl_ureq_err(*e))?;
        if (300..400).contains(&resp.status()) {
            return Err(OrchError::new(
                OrchErrorCode::UpstreamError,
                format!("controller returned HTTP {} redirect for {path}; redirects are disabled", resp.status()),
            ));
        }

        let mut reader = BufReader::new(resp.into_reader());
        let (mut stdout, mut stderr) = (std::io::stdout().lock(), std::io::stderr().lock());
        let mut exit_status: Option<(Option<i32>, Option<i32>, bool, bool)> = None;
        let mut line_buf = Vec::with_capacity(4096);
        while let Some(exceeded) = read_bounded_line(&mut reader, &mut line_buf, MAX_CTL_STREAM_LINE_BYTES)
            .map_err(|e| OrchError::worker_unavailable(format!("stream read error: {e}")))?
        {
            if exceeded {
                return Err(OrchError::internal(format!("exec stream line exceeded {MAX_CTL_STREAM_LINE_BYTES}-byte limit")));
            }
            let Ok(line) = std::str::from_utf8(&line_buf) else { continue };
            let t = line.trim();
            if t.is_empty() { continue; }
            if let Ok(ev) = serde_json::from_str::<ExecStreamEvent>(t) {
                match ev {
                    ExecStreamEvent::Stdout { data } => { stdout.write_all(data.as_bytes())?; stdout.flush()?; }
                    ExecStreamEvent::Stderr { data } => { stderr.write_all(data.as_bytes())?; stderr.flush()?; }
                    ExecStreamEvent::Error { code, message } => return Err(OrchError::internal(format!("[{code}] {message}"))),
                    ExecStreamEvent::Exit { exit_code, signal, timed_out, oom_killed, .. } => {
                        exit_status = Some((exit_code, signal, timed_out, oom_killed));
                    }
                    ExecStreamEvent::Started { .. } => {}
                }
            }
        }
        let Some((exit_code, signal, timed_out, oom_killed)) = exit_status else {
            return Err(OrchError::worker_unavailable("exec stream ended unexpectedly before Exit event"));
        };
        if timed_out { return Err(OrchError::timeout("sandbox exec timed out")); }
        if oom_killed { return Err(OrchError::internal("sandbox exec terminated by cgroups v2 OOM killer")); }
        if let Some(sig) = signal { return Err(OrchError::internal(format!("sandbox exec terminated by signal {sig}"))); }
        if let Some(code) = exit_code && code != 0 {
            return Err(OrchError::internal(format!("sandbox exec exited with non-zero status {code}")));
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
            OrchError::internal(format!("HTTP {code}: {}", String::from_utf8_lossy(&bytes)))
        }
        ureq::Error::Transport(t) => OrchError::worker_unavailable(t.to_string()),
    }
}

fn emit_pretty(v: &Value) -> Result<()> {
    emit_stdout(format_args!("{}\n", serde_json::to_string_pretty(v)?))
}

fn emit_stdout(value: std::fmt::Arguments<'_>) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    match stdout.write_fmt(value).and_then(|()| stdout.flush()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        result => Ok(result?),
    }
}

fn sbx_path(sandbox: &str, suffix: &str) -> Result<String> {
    Ok(format!("/v1/sandboxes/{}{suffix}", validate_path_segment(sandbox, "sandbox")?))
}

fn encode_keychain_key_path(key: &str) -> Result<String> {
    let trimmed = key.trim_start_matches('/');
    if trimmed.is_empty() {
        return Err(OrchError::bad_request("keychain key cannot be empty"));
    }
    let mut encoded = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.chars().any(|c| matches!(c, '\\' | '?' | '#' | '%' | '\0') || c.is_control())
        {
            return Err(OrchError::bad_request(format!(
                "invalid keychain key '{key}': contains empty, dot, or forbidden path segment '{seg}'"
            )));
        }
        encoded.push(encode_path_segment(seg));
    }
    Ok(encoded.join("/"))
}

fn read_bounded_stdin_utf8(limit: u64, label: &str) -> Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin().take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(OrchError::bad_request(format!("{label} exceeds limit ({limit} bytes)")));
    }
    let s = String::from_utf8(std::mem::take(&mut *buf))
        .map_err(|e| OrchError::bad_request(format!("{label} is not valid UTF-8: {e}")))?;
    Ok(Zeroizing::new(s))
}

fn resolve_ctl_oci_field(raw: Option<String>, resolver: &SecretResolver) -> Result<Option<String>> {
    let Some(val) = raw else { return Ok(None); };
    // If ctl itself is not configured with Vault, pass vault:// references through so the Controller resolves them.
    if is_vault_ref_str(&val) && !resolver.is_vault_configured() {
        return Ok(Some(val));
    }
    Ok(Some(resolver.resolve_str(&val)?.to_string()))
}

pub fn run_ctl(args: CtlArgs) -> Result<()> {
    run_ctl_with_resolver(args, &SecretResolver::empty())
}

pub fn run_ctl_with_resolver(args: CtlArgs, resolver: &SecretResolver) -> Result<()> {
    let resolved_token = resolver
        .resolve_optional(args.token.as_deref(), "api_token")?
        .map(|z| z.to_string());
    let client = CtlClient::new(&args.url, resolved_token)?;
    let out = match args.command {
        CtlCommand::Metrics => client.get("/v1/metrics")?,
        CtlCommand::Ready => client.get("/v1/readyz")?,
        CtlCommand::Image { sub } => match sub {
            CtlImageCmd::Pull {
                reference, name, platform, username, password, password_stdin,
                registry_token, insecure_http, max_unpacked_mb, no_cache, force, timeout_secs,
            } => {
                if password_stdin && password.is_some() {
                    return Err(OrchError::bad_request("cannot specify both --password and --password-stdin"));
                }
                let resolved_username = resolve_ctl_oci_field(username, resolver)?;
                let resolved_password = if password_stdin {
                    let s = read_bounded_stdin_utf8(4096, "registry password stdin")?;
                    Some(s.trim_end_matches(['\r', '\n']).to_string())
                } else {
                    resolve_ctl_oci_field(password, resolver)?
                };
                let resolved_registry_token = resolve_ctl_oci_field(registry_token, resolver)?;
                let req = PullImageRequest {
                    reference, name, platform, username: resolved_username, password: resolved_password,
                    registry_token: resolved_registry_token,
                    insecure_http, max_unpacked_mb, use_blob_cache: !no_cache, force,
                };
                client.post_mut_timeout("/v1/images/pull", &req, timeout_secs.max(10))?
            }
            CtlImageCmd::List => client.get("/v1/images")?,
        },
        CtlCommand::Profile { sub } => match sub {
            CtlProfileCmd::Apply(a) => {
                let body_val: Value = if let Some(path) = a.file {
                    serde_json::from_str(&std::fs::read_to_string(&path)?)?
                } else {
                    let name = a.name.ok_or_else(|| OrchError::bad_request("either --file or --name must be provided"))?;
                    let mib = |mb: Option<u64>| mb.map(|m| m.saturating_mul(1024 * 1024));
                    let mut limits = ResourceLimits {
                        cgroup_mode: a.cgroup_mode,
                        memory_limit_bytes: mib(a.memory_mb),
                        memory_high_bytes: mib(a.memory_high_mb),
                        memory_swap_max_bytes: mib(a.memory_swap_mb),
                        address_space_limit_bytes: mib(a.address_space_mb),
                        cpu_weight: a.cpu_weight,
                        ..ResourceLimits::default()
                    };
                    if let Some(cores) = a.cpu_cores {
                        limits.cpu_quota_us = Some(cpu_cores_to_quota_us(cores, limits.cpu_period_us)?);
                    }
                    if let Some(p) = a.pids_max { limits.pids_max = (p != 0).then_some(p); }
                    limits.validate()?;
                    let profile = SandboxProfile {
                        name, image: a.image, writable_rootfs: a.writable_rootfs,
                        storage_driver: StorageDriverKind::Auto, allow_cmds: a.allow_cmds,
                        network_policy: if a.bind_cli_net.is_empty() { NetworkPolicy::Isolated } else { NetworkPolicy::CliBound },
                        bind_cli_net: a.bind_cli_net, max_net_mb: 64, allow_private_net: false, limits,
                        encrypted: a.encrypted, key_ref: a.key_ref, sync_strategy: a.sync_strategy.into(),
                        checkpoint_interval_secs: a.checkpoint_interval_secs,
                        idle_ttl_secs: a.idle_ttl_secs.unwrap_or(300), min_warm_pool: a.min_warm_pool,
                        env: BTreeMap::new(), default_mounts: Vec::new(), node_selector: BTreeMap::new(),
                        updated_at: chrono::Utc::now(),
                    };
                    let mut val = serde_json::to_value(&profile)?;
                    if a.idle_ttl_secs.is_none() && let Some(obj) = val.as_object_mut() { obj.remove("idle_ttl_secs"); }
                    val
                };
                client.post_idemp("/v1/profiles", &body_val)?
            }
            CtlProfileCmd::List => client.get("/v1/profiles")?,
            CtlProfileCmd::Rm { name } => client.delete(&format!("/v1/profiles/{}", validate_path_segment(&name, "profile name")?))?,
        },
        CtlCommand::Type { sub } => match sub {
            CtlTypeCmd::Apply { file } => {
                let stype: SandboxType = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
                client.post_idemp("/v1/types", &stype)?
            }
            CtlTypeCmd::InitStandard { name, profile, db, session_mode, read_only, no_sqlite } => {
                let stype = SandboxType::standard_workspace(name, profile, session_mode.into(), read_only, !no_sqlite, db);
                client.post_idemp("/v1/types", &stype)?
            }
            CtlTypeCmd::InitSqlite { name, profile, db, session_mode, read_only } => {
                let stype = SandboxType::standard_sqlite(name, profile, db, session_mode.into(), read_only);
                client.post_idemp("/v1/types", &stype)?
            }
            CtlTypeCmd::List => client.get("/v1/types")?,
            CtlTypeCmd::Inspect { name } => client.get(&format!("/v1/types/{}", validate_path_segment(&name, "type name")?))?,
            CtlTypeCmd::Rm { name, force } => {
                let suffix = if force { "?force=true" } else { "" };
                client.delete(&format!("/v1/types/{}{suffix}", validate_path_segment(&name, "type name")?))?
            }
        },
        CtlCommand::Sandbox { sub } => match sub {
            CtlSandboxCmd::Up { profile, sandbox_type, name, mounts, env, idle_ttl_secs, no_start, idempotency_key } => {
                if profile.is_none() && sandbox_type.is_none() {
                    return Err(OrchError::bad_request("either --profile or --type must be provided"));
                }
                let mut env_map = BTreeMap::new();
                for pair in env {
                    let (k, v) = pair.split_once('=')
                        .ok_or_else(|| OrchError::bad_request(format!("invalid --env '{pair}': expected KEY=VALUE")))?;
                    env_map.insert(k.to_string(), v.to_string());
                }
                let body = CreateSandboxRequest {
                    profile: profile.unwrap_or_default(), sandbox_type, name, mounts: parse_cli_mounts(&mounts)?,
                    env: env_map, idle_ttl_secs, auto_start: !no_start, node_selector: BTreeMap::new(), require_linux_exec: false,
                };
                client.post_mut("/v1/sandboxes", &body, idempotency_key.as_deref())?
            }
            CtlSandboxCmd::Fork { sandbox, name, from_snapshot, profile, sandbox_type, copy_keychain, no_start, idempotency_key } => {
                let body = ForkSandboxRequest {
                    name, from_snapshot, profile, sandbox_type, start: !no_start, copy_keychain,
                    mounts: None, env: BTreeMap::new(), idle_ttl_secs: None, node_selector: BTreeMap::new(), require_linux_exec: false,
                };
                client.post_mut(&sbx_path(&sandbox, "/fork")?, &body, idempotency_key.as_deref())?
            }
            CtlSandboxCmd::Start { sandbox, mounts, node } => {
                let body = StartSandboxRequest {
                    mounts: (!mounts.is_empty()).then(|| parse_cli_mounts(&mounts)).transpose()?,
                    target_node: node, require_linux_exec: false,
                };
                client.post_idemp(&sbx_path(&sandbox, "/start")?, &body)?
            }
            CtlSandboxCmd::Exec { sandbox, workdir, timeout_ms, stdin, stream, no_auto_wake, mounts, command } => {
                let body = ExecRequest {
                    keychain_keys: None, command, workdir, env: BTreeMap::new(), stdin, timeout_ms,
                    max_output_bytes: None, auto_wake: !no_auto_wake, extra_mounts: parse_cli_mounts(&mounts)?,
                };
                if stream {
                    return client.stream_exec_ndjson(&sbx_path(&sandbox, "/exec/stream")?, &body);
                }
                let http_timeout = timeout_ms.map_or(180, |ms| (ms / 1000).saturating_add(60));
                client.post_mut_timeout(&sbx_path(&sandbox, "/exec")?, &body, http_timeout)?
            }
            CtlSandboxCmd::ExecKill { sandbox, exec_id } => {
                client.post_idemp(&sbx_path(&sandbox, &format!("/execs/{}/kill", validate_path_segment(&exec_id, "exec_id")?))?, &json!({}))?
            }
            CtlSandboxCmd::FsRead { sandbox, path } => {
                client.post_idemp(&sbx_path(&sandbox, "/fs/read")?, &FsReadRequest { path, max_bytes: 4 * 1024 * 1024, auto_wake: true })?
            }
            CtlSandboxCmd::FsWrite { sandbox, path, content } => {
                client.post_mut(&sbx_path(&sandbox, "/fs/write")?, &FsWriteRequest {
                    path, content, encoding: rsandbox::storage::patch::FsContentEncoding::Utf8, append: false, create_new: false, auto_wake: true,
                }, None)?
            }
            CtlSandboxCmd::DbQuery { sandbox, sql, db, params, max_rows } => {
                client.post_idemp(&sbx_path(&sandbox, "/db/query")?, &DbQueryRequest {
                    db_path: db, sql, params: parse_optional_json_params(params.as_deref())?, max_rows, timeout_ms: None, auto_wake: true,
                })?
            }
            CtlSandboxCmd::DbExec { sandbox, sql, db, params } => {
                client.post_mut(&sbx_path(&sandbox, "/db/exec")?, &DbExecRequest {
                    db_path: db, sql: Some(sql), params: parse_optional_json_params(params.as_deref())?,
                    statements: Vec::new(), timeout_ms: None, auto_wake: true,
                }, None)?
            }
            CtlSandboxCmd::DbSchema { sandbox, db } => {
                client.post_idemp(&sbx_path(&sandbox, "/db/schema")?, &DbSchemaRequest { db_path: db, auto_wake: true })?
            }
            CtlSandboxCmd::KeychainSet { sandbox, key, value, value_stdin, vault_ref, db } => {
                let modes = usize::from(value.is_some()) + usize::from(value_stdin) + usize::from(vault_ref.is_some());
                if modes != 1 {
                    return Err(OrchError::bad_request("keychain-set requires exactly one of --value, --value-stdin, or --vault-ref"));
                }
                let req = if let Some(vref) = vault_ref {
                    KeychainSetRequest { value: None, vault_ref: Some(vref), db_path: db, auto_wake: true }
                } else {
                    let secret = if value_stdin {
                        read_bounded_stdin_utf8(MAX_KEYCHAIN_STDIN_BYTES, "keychain secret from stdin")?
                    } else {
                        Zeroizing::new(value.unwrap())
                    };
                    KeychainSetRequest { value: Some(secret.to_string()), vault_ref: None, db_path: db, auto_wake: true }
                };
                client.put(&sbx_path(&sandbox, &format!("/keychain/{}", encode_keychain_key_path(&key)?))?, &req)?
            }
            CtlSandboxCmd::KeychainGet { sandbox, key, raw, raw_ref, db } => {
                let v = client.get(&sbx_path(&sandbox, &format!("/keychain/{}{}", encode_keychain_key_path(&key)?, keychain_get_query_suffix(&db, raw_ref)))?)?;
                if raw {
                    let out_str = if raw_ref {
                        v.get("vault_ref").and_then(Value::as_str).or_else(|| v.get("value").and_then(Value::as_str))
                    } else {
                        v.get("value").and_then(Value::as_str)
                    };
                    if let Some(s) = out_str {
                        return emit_stdout(format_args!("{s}"));
                    }
                }
                v
            }
            CtlSandboxCmd::KeychainLs { sandbox, db } => client.get(&sbx_path(&sandbox, &format!("/keychain{}", db_query_suffix(&db)))?)?,
            CtlSandboxCmd::KeychainRm { sandbox, key, db } => {
                client.delete(&sbx_path(&sandbox, &format!("/keychain/{}{}", encode_keychain_key_path(&key)?, db_query_suffix(&db)))?)?
            }
            CtlSandboxCmd::Checkpoint { sandbox } => client.post_idemp(&sbx_path(&sandbox, "/checkpoint")?, &json!({}))?,
            CtlSandboxCmd::LeaseTicket { sandbox, ttl_secs } => client.post_idemp(&sbx_path(&sandbox, "/lease-ticket")?, &LeaseTicketRequest { ttl_secs })?,
            CtlSandboxCmd::Shutdown { sandbox, mode, grace_ms } => {
                client.post_mut(&sbx_path(&sandbox, "/shutdown")?, &ShutdownSandboxRequest { mode: mode.into(), grace_ms, keep_remote: false }, None)?
            }
            CtlSandboxCmd::Migrate { sandbox, to_node } => {
                client.post_mut(&sbx_path(&sandbox, "/migrate")?, &MigrateSandboxRequest { target_node: to_node, grace_ms: 5_000 }, None)?
            }
            CtlSandboxCmd::Update { sandbox, idle_ttl_secs } => client.patch(&sbx_path(&sandbox, "")?, &UpdateSandboxRequest { idle_ttl_secs })?,
            CtlSandboxCmd::Ls => client.get("/v1/sandboxes")?,
            CtlSandboxCmd::Inspect { sandbox } => client.get(&sbx_path(&sandbox, "")?)?,
            CtlSandboxCmd::Rm { sandbox, keep_remote } => client.delete(&sbx_path(&sandbox, &format!("?keep_remote={keep_remote}"))?)?,
        },
        CtlCommand::Node { sub } => match sub {
            CtlNodeCmd::Ls => client.get("/v1/nodes")?,
            CtlNodeCmd::Drain { node_id } => client.post_idemp(&format!("/v1/nodes/{}/drain", validate_path_segment(&node_id, "node_id")?), &json!({}))?,
            CtlNodeCmd::Uncordon { node_id } => client.post_idemp(&format!("/v1/nodes/{}/uncordon", validate_path_segment(&node_id, "node_id")?), &json!({}))?,
        },
    };
    emit_pretty(&out)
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
        String::new()
    } else {
        format!("?db_path={}", percent_encode(db, true, false))
    }
}

fn keychain_get_query_suffix(db: &str, raw_ref: bool) -> String {
    let mut params = Vec::new();
    if db != rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH {
        params.push(format!("db_path={}", percent_encode(db, true, false)));
    }
    if raw_ref {
        params.push("raw_ref=true".to_string());
    }
    if params.is_empty() {
        String::new()
    } else {
        format!("?{}", params.join("&"))
    }
}

fn parse_cli_volume_mount(raw: &str) -> Result<VolumeMountRequest> {
    let bad = || OrchError::bad_request(format!("invalid --mount '{raw}': expected '<ro_store|rw_store|host>:<name>:<source>[:ro|rw]'"));
    let (kind_raw, rest) = raw.split_once(':').ok_or_else(bad)?;
    let (name_raw, source_and_mode) = rest.split_once(':').ok_or_else(bad)?;
    let kind = match kind_raw {
        "ro_store" | "object_store_ro" => VolumeKind::ObjectStoreRo,
        "rw_store" | "object_store_rw" => VolumeKind::ObjectStoreRw,
        "host" | "host_path" => VolumeKind::HostPath,
        other => return Err(OrchError::bad_request(format!("unknown mount kind '{other}': expected ro_store, rw_store, or host"))),
    };
    let (source, mode) = if let Some(s) = source_and_mode.strip_suffix(":ro") {
        (s, Some(MountAccessMode::Ro))
    } else if let Some(s) = source_and_mode.strip_suffix(":rw") {
        (s, Some(MountAccessMode::Rw))
    } else {
        (source_and_mode, None)
    };
    if name_raw.trim().is_empty() || source.trim().is_empty() {
        return Err(OrchError::bad_request(format!("invalid --mount '{raw}': mount name and source cannot be empty")));
    }
    Ok(VolumeMountRequest {
        name: name_raw.to_string(), kind, source: source.to_string(),
        target: None, mode, allow_exec: false, plaintext: false,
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
        assert_eq!(encode_keychain_key_path("/aws/prod/key").unwrap(), "aws/prod/key");
        assert_eq!(encode_keychain_key_path("org/my key+1").unwrap(), "org/my%20key%2B1");
        assert!(encode_keychain_key_path("").is_err());
        assert!(encode_keychain_key_path("..").is_err());
        assert!(encode_keychain_key_path("../../sbx2/keychain/secret").is_err());
        assert!(encode_keychain_key_path("a/./b").is_err());
        assert!(encode_keychain_key_path("a//b").is_err());
        assert!(encode_keychain_key_path("a/b?c=1").is_err());
    }

    #[test]
    fn validate_path_segment_rejects_traversal_and_control_chars() {
        assert_eq!(validate_path_segment("sbx-1", "sandbox").unwrap(), "sbx-1");
        for bad in ["", ".", "..", "a/b", "a\\b", "a?x=1", "a#frag", "a%2fb", "a\nb", "a\0b"] {
            assert!(validate_path_segment(bad, "sandbox").is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn ctl_client_rejects_redirects_without_forwarding_bearer_token() {
        use std::net::TcpListener;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let target_hit = Arc::new(AtomicBool::new(false));
        let target_hit_srv = Arc::clone(&target_hit);
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = target.accept() {
                target_hit_srv.store(true, Ordering::Release);
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            }
        });

        let redir = TcpListener::bind("127.0.0.1:0").unwrap();
        let redir_addr = redir.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = redir.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let client = CtlClient::new(&format!("http://{redir_addr}"), Some("secret-bearer".into())).unwrap();
        let err = client.get("/v1/sandboxes").unwrap_err();
        assert_eq!(err.code, OrchErrorCode::UpstreamError);
        assert!(err.message.contains("redirect"), "unexpected err: {err}");
        std::thread::sleep(Duration::from_millis(50));
        assert!(!target_hit.load(Ordering::Acquire), "ctl must not follow redirects");
    }
}
