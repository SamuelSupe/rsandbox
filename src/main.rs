use base64::Engine;
use clap::Parser;
use rsandbox::cli::{
    Cli, CliPolicySubcommand, Commands, DbSubcommand, FsSubcommand, ImageSubcommand,
    KeychainSubcommand, SnapshotSubcommand, SyncSubcommand,
};
use rsandbox::config::{AppContext, SyncMode, default_home_dir};
use rsandbox::crypto::Kek;
use rsandbox::error::{ErrorCode, Result, SandboxError};
use rsandbox::image::{ImageManager, bootstrap::bootstrap_image, import::import_image, oci::{OciPullOptions, pull_oci_image}};
use rsandbox::output::{emit_error, emit_success};
use rsandbox::runtime::SandboxManager;
use rsandbox::schema::generate_tool_schema;
use rsandbox::secret::SecretResolver;
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::object_store::parse_object_store_config_with_session;
use rsandbox::storage::patch::{FsGlobOptions, FsGrepOptions, FsPatchSpec, SearchReplaceEdit};
use rsandbox::storage::sqlite::SqlitePayload;
use rsandbox::telemetry::{
    DEFAULT_LOG_LEVEL, ObservabilityConfig, env_or_generate_request_id, init_tracing,
    parse_otlp_headers, parse_owner_epoch_env, set_span_parent_from_env,
};
use serde::Serialize;
use serde_json::json;
use std::io::{Read, Write};
use std::sync::Arc;
use zeroize::Zeroizing;

const MAX_FS_WRITE_STDIN_BYTES: usize = 64 * 1024 * 1024;
const MAX_DB_PAYLOAD_STDIN_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEYCHAIN_STDIN_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Emitter<'a> { json: bool, cmd: &'a str }
impl Emitter<'_> {
    fn ok<T: Serialize>(self, id: Option<String>, rev: Option<u64>, data: T, human: impl FnOnce(&T) -> String) {
        emit_success(self.json, self.cmd, id, rev, data, human);
    }
    fn pretty<T: Serialize>(self, id: Option<String>, rev: Option<u64>, data: T) {
        self.ok(id, rev, data, |v| serde_json::to_string_pretty(v).unwrap_or_default());
    }
}

fn flush_stdio() { let _ = std::io::stdout().flush(); let _ = std::io::stderr().flush(); }

fn exit_err(emit: Emitter<'_>, err: &SandboxError) -> ! {
    emit_error(emit.json, emit.cmd, None, err);
    flush_stdio();
    std::process::exit(err.code.exit_code());
}

fn main() {
    let cli = Cli::parse();
    let emit = Emitter { json: cli.json, cmd: command_label(&cli.command) };
    let is_stream = matches!(&cli.command, Commands::Exec(a) if a.stream_stdio || a.tty || a.interactive);
    let log_enabled = cli.log_enabled.unwrap_or(!is_stream || cli.log_level.is_some());
    let resolver = match SecretResolver::from_cli_args(&cli.vault) {
        Ok(r) => Arc::new(r),
        Err(err) => exit_err(emit, &err),
    };
    let env_hdrs = match ObservabilityConfig::resolve_env_otlp_headers("RSANDBOX_OTLP_HEADERS") {
        Some(h) => Some(h),
        None if resolver.has_bundle_source() => match resolver.resolve_bundle_str("otlp_headers") {
            Ok(opt) => opt.map(|z| z.to_string()),
            Err(err) => exit_err(emit, &err),
        },
        None => None,
    };

    let telemetry_guard = match parse_otlp_headers(&cli.otlp_headers, env_hdrs.as_deref()).and_then(|mut otlp_headers| {
        resolver.resolve_otlp_headers_map(&mut otlp_headers)?;
        init_tracing(&ObservabilityConfig {
            service_name: ObservabilityConfig::resolve_service_name(cli.otlp_service_name.as_deref(), "rsandbox"),
            log_enabled, log_level: cli.log_level.clone(), default_log_level: DEFAULT_LOG_LEVEL.to_string(),
            log_format: cli.log_format, metrics_enabled: true, otlp_enabled: cli.otlp_enabled,
            otlp_endpoint: cli.otlp_endpoint.clone(), otlp_protocol: cli.otlp_protocol,
            otlp_sample_ratio: cli.otlp_sample_ratio, otlp_headers, async_runtime: false,
        })
    }) {
        Ok(g) => g,
        Err(err) => exit_err(emit, &err),
    };

    let request_id = env_or_generate_request_id();
    let owner_epoch = match parse_owner_epoch_env() {
        Ok(ep) => ep,
        Err(err) => { telemetry_guard.shutdown(); exit_err(emit, &err); }
    };
    let root_span = tracing::info_span!("rsandbox.cli", request_id = %request_id, command = %emit.cmd, lease_epoch = owner_epoch);
    set_span_parent_from_env(&root_span);
    let _enter = root_span.enter();

    let exit_code = match dispatch(&cli, &resolver, emit, owner_epoch) {
        Ok(code) => code,
        Err(err) => {
            tracing::warn!(error_code = %err.code.as_str(), error = %err.message, "rsandbox command failed");
            emit_error(emit.json, emit.cmd, None, &err);
            err.code.exit_code()
        }
    };
    drop(_enter);
    drop(root_span);
    telemetry_guard.shutdown();
    flush_stdio();
    if exit_code != 0 { std::process::exit(exit_code); }
}

fn build_context(cli: &Cli, resolver: &SecretResolver) -> Result<AppContext> {
    let home_dir = cli.home.clone().unwrap_or_else(default_home_dir);
    let object_store_cfg = cli.store_url.as_deref().filter(|u| !u.trim().is_empty()).map(|url| {
        let is_s3 = url.trim().starts_with("s3://");
        let (ak, sk, st) = if is_s3 {
            let resolve_s3_field = |cli_val: Option<&str>, bundle_key: &str, aws_env: &str| -> Result<Option<String>> {
                if let Some(z) = resolver.resolve_optional(cli_val, bundle_key)? {
                    return Ok(Some(z.to_string()));
                }
                std::env::var(aws_env)
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(|v| resolver.resolve_str(&v).map(|z| z.to_string()))
                    .transpose()
            };
            let ak = resolve_s3_field(cli.s3_access_key.as_deref(), "s3_access_key", "AWS_ACCESS_KEY_ID")?;
            let sk = resolve_s3_field(cli.s3_secret_key.as_deref(), "s3_secret_key", "AWS_SECRET_ACCESS_KEY")?;
            let st = resolve_s3_field(cli.s3_session_token.as_deref(), "s3_session_token", "AWS_SESSION_TOKEN")?;
            (ak, sk, st)
        } else {
            (cli.s3_access_key.clone(), cli.s3_secret_key.clone(), cli.s3_session_token.clone())
        };
        parse_object_store_config_with_session(url, cli.s3_endpoint.clone(), cli.s3_region.clone(), ak, sk, st, cli.s3_path_style)
    }).transpose()?;
    let sync_mode = cli.sync_mode.unwrap_or(if object_store_cfg.is_some() { SyncMode::Auto } else { SyncMode::Off });
    let env_key = std::env::var("RSANDBOX_MASTER_KEY").ok().map(Zeroizing::new);
    let master_kek = Kek::load_from_all_sources_with_resolver(
        cli.key_fd,
        cli.key_file.as_deref(),
        cli.key_ref.as_deref(),
        env_key.as_deref().map(String::as_str),
        resolver,
    )?;
    Ok(AppContext { home_dir, sync_mode, object_store_cfg, master_kek })
}

fn read_stdin_bounded(max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    std::io::stdin().take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes { return Err(SandboxError::invalid_arg(format!("{label} stdin exceeds maximum allowed size of {max_bytes} bytes"))); }
    Ok(buf)
}

fn parse_db_cli_or_stdin(payload_stdin: bool, db: &str, sql: Option<&str>, params: Option<&str>, max_rows: usize, timeout_ms: Option<u64>) -> Result<SqlitePayload> {
    if payload_stdin {
        let raw = String::from_utf8(read_stdin_bounded(MAX_DB_PAYLOAD_STDIN_BYTES, "db payload")?)
            .map_err(|e| SandboxError::invalid_arg(format!("invalid UTF-8 in db payload: {e}")))?;
        let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| SandboxError::invalid_arg(format!("invalid db payload JSON: {e}")))?;
        let has = |k: &str| val.as_object().is_some_and(|m| m.contains_key(k));
        let (has_db, has_max, has_to) = (has("db_path"), has("max_rows"), has("timeout_ms"));
        let mut p: SqlitePayload = serde_json::from_value(val).map_err(|e| SandboxError::invalid_arg(format!("invalid db payload JSON: {e}")))?;
        if !has_db { p.db_path = db.to_string(); }
        if !has_max && max_rows > 0 { p.max_rows = max_rows; }
        if !has_to && timeout_ms.is_some() { p.timeout_ms = timeout_ms; }
        Ok(p)
    } else {
        let parsed_params = match params {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw).map_err(|e| SandboxError::invalid_arg(format!("invalid --params JSON: {e}")))?,
            _ => serde_json::Value::Null,
        };
        Ok(SqlitePayload { db_path: db.to_string(), sql: sql.map(str::to_string), params: parsed_params, statements: Vec::new(), max_rows, timeout_ms })
    }
}

fn validate_distinct_cli_fds(key_fd: Option<i32>, exec_keychain_fd: Option<i32>, exec_sync_ctrl_fd: Option<i32>) -> Result<()> {
    let fds = [
        ("--key-fd", key_fd),
        ("--keychain-fd", exec_keychain_fd),
        ("--sync-ctrl-fd", exec_sync_ctrl_fd),
    ];
    for i in 0..fds.len() {
        let (name_a, Some(fd_a)) = fds[i] else { continue };
        for &(name_b, opt_b) in &fds[i + 1..] {
            if opt_b == Some(fd_a) {
                return Err(SandboxError::invalid_arg(format!(
                    "{name_a} and {name_b} cannot share the same raw file descriptor ({fd_a})"
                )));
            }
        }
    }
    Ok(())
}

fn dispatch(cli: &Cli, resolver: &Arc<SecretResolver>, emit: Emitter<'_>, owner_epoch: Option<u64>) -> Result<i32> {
    if let Commands::ToolSchema { format, agent_safe, include_admin } = &cli.command {
        emit.pretty(None, None, generate_tool_schema(*format, *include_admin || !*agent_safe));
        return Ok(0);
    }
    let (exec_kc_fd, exec_ctrl_fd) = match &cli.command {
        Commands::Exec(args) => (args.keychain_fd, args.sync_ctrl_fd),
        _ => (None, None),
    };
    validate_distinct_cli_fds(cli.key_fd, exec_kc_fd, exec_ctrl_fd)?;
    let mgr = SandboxManager::new(build_context(cli, resolver)?)?
        .with_owner_epoch(owner_epoch)
        .with_secret_resolver(Some(Arc::clone(resolver)));
    match &cli.command {
        Commands::Image { sub } => handle_image(&mgr, resolver, sub, emit)?,
        Commands::Create(args) => {
            let (cfg, rev) = mgr.create(args)?;
            let id = cfg.id.clone();
            emit.ok(Some(id), rev, cfg, |c| format!("created sandbox {} (name={}, image={}, net={:?})", c.id, c.name.as_deref().unwrap_or("-"), c.image, c.network_policy));
        }
        Commands::List { remote } => {
            let list = mgr.list(*remote)?;
            emit.ok(None, None, list, |items| if items.is_empty() { "no sandboxes found".into() } else {
                items.iter().map(|s| format!("{}\t{}\timage={}\tnet={:?}\tbound_clis={}\tcached={}\trev={}",
                    s.id, s.name.as_deref().unwrap_or("-"), s.image, s.network_policy, s.bound_cli_count, s.local_cached,
                    s.sync_revision.map_or_else(|| "-".into(), |r| r.to_string()))).collect::<Vec<_>>().join("\n")
            });
        }
        Commands::Inspect { sandbox } => {
            let info = mgr.inspect(sandbox)?;
            let (id, rev) = (info.config.id.clone(), info.sync_revision);
            emit.pretty(Some(id), rev, info);
        }
        Commands::Destroy { sandbox, keep_remote } => {
            let id = mgr.destroy(sandbox, *keep_remote)?;
            emit.ok(Some(id.clone()), None, json!({ "destroyed": id, "kept_remote": keep_remote }), |_| format!("destroyed sandbox {id}"));
        }
        Commands::Cmds { sandbox } | Commands::Cli { sub: CliPolicySubcommand::List { sandbox } } => {
            let (id, clis) = mgr.cli_list(sandbox)?;
            emit.ok(Some(id), None, clis, |c| c.iter().map(|x| if x.net_bound {
                format!("{}\t{}\tNET_BOUND=[{}]", x.name, x.path, x.allowed_targets.join(", "))
            } else { format!("{}\t{}\toffline", x.name, x.path) }).collect::<Vec<_>>().join("\n"));
        }
        Commands::Cli { sub } => handle_cli_policy(&mgr, sub, emit)?,
        Commands::Exec(args) => {
            if emit.json && (args.stream_stdio || args.tty || args.interactive) {
                return Err(SandboxError::invalid_arg("--stream-stdio/--tty/--interactive cannot be combined with --json (raw child stdio would corrupt JSON output)"));
            }
            let (id, data, rev) = mgr.exec(args)?;
            let (exit_code, timed_out) = (data.exit_code.unwrap_or(128 + data.signal.unwrap_or(9)), data.timed_out);
            if emit.json { emit.ok(Some(id), rev, data, |_| String::new()); }
            else if !args.stream_stdio && !args.tty && !args.interactive { print!("{}", data.stdout); eprint!("{}", data.stderr); }
            return Ok(if timed_out { 124 } else { exit_code });
        }
        Commands::Fs { sub } => handle_fs(&mgr, sub, emit)?,
        Commands::Db { sub } => handle_db(&mgr, sub, emit)?,
        Commands::Keychain { sub } => handle_keychain(&mgr, sub, emit)?,
        Commands::Sync { sub } => handle_sync(&mgr, sub, emit)?,
        Commands::Snapshot { sub } => handle_snapshot(&mgr, sub, emit)?,
        Commands::Reset { sandbox } => {
            let (id, rev) = mgr.reset(sandbox)?;
            emit.ok(Some(id.clone()), rev, json!({ "reset": true }), |_| format!("reset storage for sandbox {id}"));
        }
        Commands::KeyRotate { sandbox, new_key_file, new_key_ref } => {
            let (id, enc, rev) = match (new_key_file.as_deref(), new_key_ref.as_deref()) {
                (Some(_), Some(_)) => {
                    return Err(SandboxError::invalid_arg("key-rotate accepts either --new-key-file or --new-key-ref, not both"));
                }
                (Some(path), None) => mgr.key_rotate(sandbox, path)?,
                (None, Some(kref)) => {
                    let raw = resolver.resolve_bytes(kref)?;
                    let new_kek = Kek::from_raw_material(&raw)?;
                    mgr.key_rotate_with_kek(sandbox, &new_kek)?
                }
                (None, None) => {
                    return Err(SandboxError::invalid_arg("key-rotate requires --new-key-file or --new-key-ref"));
                }
            };
            emit.ok(Some(id), rev, enc, |e| format!("rotated master key (new key_fingerprint={}, algorithm={})", e.key_fingerprint, e.algorithm));
        }
        Commands::Fork { sandbox, name, from_snapshot, copy_keychain, quota_mb } => {
            let quota_bytes_override = quota_mb.map(|m| m.checked_mul(1024 * 1024).ok_or_else(|| SandboxError::invalid_arg("--quota-mb overflows 64-bit byte size"))).transpose()?;
            let opts = ForkOptions { name: name.clone(), from_snapshot: from_snapshot.clone(), copy_keychain: *copy_keychain, quota_bytes_override };
            let (cfg, rev) = mgr.fork(sandbox, &opts)?;
            let id = cfg.id.clone();
            emit.ok(Some(id), rev, cfg, |c| format!("forked sandbox '{}' (id={}, image={}, encrypted={})", c.name.as_deref().unwrap_or(&c.id), c.id, c.image, c.encryption.is_some()));
        }
        Commands::ToolSchema { .. } => unreachable!(),
    }
    Ok(0)
}

fn handle_image(mgr: &SandboxManager, resolver: &SecretResolver, sub: &ImageSubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        ImageSubcommand::Bootstrap { name, busybox, url, force } => {
            let m = bootstrap_image(&mgr.ctx, name, busybox.as_deref(), url.as_deref(), *force, mgr.store_ref())?;
            emit.ok(None, None, m, |m| format!("bootstrapped image '{}' ({} files, {} bytes) from {}", m.name, m.file_count, m.total_bytes, m.source));
        }
        ImageSubcommand::Pull { reference, name, platform, username, password, password_stdin, registry_token, auth_file, no_docker_config, insecure_http, max_unpacked_mb, no_cache, force } => {
            if *password_stdin && password.is_some() {
                return Err(SandboxError::invalid_arg("image pull accepts either --password or --password-stdin, not both"));
            }
            let explicit_creds = username.is_some() || password.is_some() || *password_stdin || registry_token.is_some();
            let resolved_username = if let Some(u) = username.as_deref() {
                Some(resolver.resolve_str(u)?.to_string())
            } else if !explicit_creds {
                resolver.resolve_bundle_str("oci_username")?.map(|z| z.to_string())
            } else {
                None
            };
            let resolved_password = if *password_stdin {
                let raw = Zeroizing::new(read_stdin_bounded(4096, "registry password")?);
                let mut s = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|e| SandboxError::invalid_arg(format!("registry password stdin is not valid UTF-8: {e}")))?);
                while s.ends_with(['\r', '\n']) { s.pop(); }
                Some(s)
            } else if let Some(p) = password.as_deref() {
                Some(resolver.resolve_str(p)?)
            } else if !explicit_creds {
                resolver.resolve_bundle_str("oci_password")?
            } else {
                None
            };
            let resolved_token = if let Some(t) = registry_token.as_deref() {
                Some(resolver.resolve_str(t)?)
            } else if !explicit_creds {
                resolver.resolve_bundle_str("oci_token")?
            } else {
                None
            };
            let max_unpacked_bytes = max_unpacked_mb.checked_mul(1024 * 1024).ok_or_else(|| SandboxError::invalid_arg("--max-unpacked-mb overflow"))?;
            let opts = OciPullOptions {
                reference: reference.clone(), name: name.clone(), platform: platform.clone(), username: resolved_username,
                password: resolved_password, registry_token: resolved_token, auth_file: auth_file.clone(),
                use_docker_config: !*no_docker_config, insecure_http: *insecure_http, max_unpacked_bytes,
                use_blob_cache: !*no_cache, shared_blob_cache_dir: None, pull_timeout: None, force: *force,
            };
            let m = pull_oci_image(&mgr.ctx, &opts, mgr.store_ref())?;
            emit.ok(None, None, m, |m| format!("pulled OCI image '{}' ({} files, {} bytes, platform {}) from {}", m.name, m.file_count, m.total_bytes, m.oci_platform.as_deref().unwrap_or(&m.arch), m.source));
        }
        ImageSubcommand::Import { name, from, force } => {
            let m = import_image(&mgr.ctx, name, from, *force, mgr.store_ref())?;
            emit.ok(None, None, m, |m| format!("imported image '{}' ({} files, {} bytes)", m.name, m.file_count, m.total_bytes));
        }
        ImageSubcommand::List => {
            let images = ImageManager::list(&mgr.ctx)?;
            emit.ok(None, None, images, |list| if list.is_empty() { "no local images installed".into() } else {
                list.iter().map(|m| format!("{}\t{}\t{} bytes\t{}", m.name, m.arch, m.total_bytes, m.source)).collect::<Vec<_>>().join("\n")
            });
        }
        ImageSubcommand::Rm { name } => {
            ImageManager::remove(&mgr.ctx, name)?;
            emit.ok(None, None, json!({ "removed_image": name }), |_| format!("removed image '{name}'"));
        }
    }
    Ok(())
}

fn handle_cli_policy(mgr: &SandboxManager, sub: &CliPolicySubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        CliPolicySubcommand::List { .. } => unreachable!(),
        CliPolicySubcommand::Install { sandbox, host_binary, dest_path, allow_net, max_net_mb, max_conns, allow_private_net } => {
            let (id, info, rev) = mgr.cli_install(sandbox, host_binary, dest_path.as_deref(), allow_net, *max_net_mb, *max_conns, *allow_private_net)?;
            emit.ok(Some(id), rev, info, |i| format!("installed sealed CLI '{}' (sha256={}, net_bound={})", i.path, i.sha256.as_deref().unwrap_or("-"), i.net_bound));
        }
        CliPolicySubcommand::BindNet { sandbox, cli_path, allow, max_net_mb, max_net_bytes, max_conns, allow_private_net } => {
            let (id, binding, rev) = mgr.cli_bind_net(sandbox, cli_path, allow, *max_net_mb, *max_net_bytes, *max_conns, *allow_private_net)?;
            emit.ok(Some(id), rev, binding, |b| format!("bound CLI '{}' (sha256={}) to {} network rule(s)", b.cli_path, b.sha256, b.rules.len()));
        }
        CliPolicySubcommand::RevokeNet { sandbox, cli_path, rules } => {
            let (id, rev) = mgr.cli_revoke_net(sandbox, cli_path, rules)?;
            emit.ok(Some(id), rev, json!({ "cli_path": cli_path, "revoked": true }), |_| format!("revoked network binding for '{cli_path}'"));
        }
    }
    Ok(())
}

fn handle_fs(mgr: &SandboxManager, sub: &FsSubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        FsSubcommand::Ls { sandbox, path } => {
            let (id, entries, rev) = mgr.fs_ls(sandbox, path)?;
            emit.ok(Some(id), rev, entries, |items| items.iter().map(|e| format!("{}\t{}\t{}\t{}", e.mode, e.kind, e.size, e.path)).collect::<Vec<_>>().join("\n"));
        }
        FsSubcommand::Stat { sandbox, path } => { let (id, st, rev) = mgr.fs_stat(sandbox, path)?; emit.pretty(Some(id), rev, st); }
        FsSubcommand::Mkdir { sandbox, path } => {
            let (id, dir, rev) = mgr.fs_mkdir(sandbox, path)?;
            emit.ok(Some(id), rev, json!({ "created_dir": dir }), |_| format!("created directory {dir}"));
        }
        FsSubcommand::Read { sandbox, path, max_bytes, start_line, end_line } => {
            let (id, out, rev) = mgr.fs_read(sandbox, path, *max_bytes, *start_line, *end_line)?;
            emit.ok(Some(id), rev, out, |o| o.content.clone());
        }
        FsSubcommand::Write { sandbox, path, content, stdin, base64, append, mkdirs, mode } => {
            if *stdin && content.is_some() { return Err(SandboxError::invalid_arg("fs write accepts either --content or --stdin, not both")); }
            let raw = if *stdin { read_stdin_bounded(MAX_FS_WRITE_STDIN_BYTES, "fs write")? } else { content.as_deref().unwrap_or("").as_bytes().to_vec() };
            let bytes = if *base64 {
                let b64: String = std::str::from_utf8(&raw).map_err(|e| SandboxError::invalid_arg(format!("base64 input must be UTF-8: {e}")))?
                    .chars().filter(|c| !c.is_ascii_whitespace()).collect();
                base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| SandboxError::invalid_arg(format!("invalid base64 payload: {e}")))?
            } else { raw };
            let (id, out, rev) = mgr.fs_write(sandbox, path, &bytes, *append, *mkdirs, mode.as_deref())?;
            emit.ok(Some(id), rev, out, |o| format!("wrote {} bytes to {}", o.bytes_written, o.path));
        }
        FsSubcommand::Patch { sandbox, path, payload_stdin, old, new, replace_all, diff, dry_run } => {
            let modes = usize::from(*payload_stdin) + usize::from(diff.is_some()) + usize::from(old.is_some() || new.is_some());
            if modes > 1 { return Err(SandboxError::invalid_arg("fs patch accepts only one of --payload-stdin, --diff, or --old/--new")); }
            if new.is_some() && old.is_none() { return Err(SandboxError::invalid_arg("fs patch --new requires --old")); }
            let spec: FsPatchSpec = if *payload_stdin {
                serde_json::from_slice(&read_stdin_bounded(rsandbox::storage::patch::MAX_FS_PATCH_BYTES * 2, "fs patch")?)
                    .map_err(|e| SandboxError::invalid_arg(format!("invalid fs patch JSON payload: {e}")))?
            } else if let Some(d) = diff {
                FsPatchSpec::UnifiedDiff { diff: d.clone() }
            } else if let Some(old_s) = old {
                FsPatchSpec::SearchReplace { edits: vec![SearchReplaceEdit { old_string: old_s.clone(), new_string: new.clone().unwrap_or_default(), replace_all: *replace_all, expected_occurrences: None }] }
            } else {
                return Err(SandboxError::invalid_arg("fs patch requires --payload-stdin, --diff, or --old/--new"));
            };
            let (id, out, rev) = mgr.fs_patch(sandbox, path, &spec, *dry_run)?;
            emit.ok(Some(id), rev, out, |o| {
                let verb = if o.dry_run { "dry-run" } else { "patched" };
                if o.diff_preview.is_empty() { format!("{verb} {} (no changes)", o.path) }
                else { format!("{verb} {} (+{} -{} lines)\n{}", o.path, o.lines_added, o.lines_removed, o.diff_preview) }
            });
        }
        FsSubcommand::Glob { sandbox, pattern, base_path, include_dirs, max_results } => {
            let (id, out, rev) = mgr.fs_glob(sandbox, &FsGlobOptions { pattern: pattern.clone(), base_path: base_path.clone(), include_dirs: *include_dirs, max_results: *max_results })?;
            emit.ok(Some(id), rev, out, |o| o.entries.iter().map(|e| format!("{}\t{}\t{}", e.kind, e.size, e.path)).collect::<Vec<_>>().join("\n"));
        }
        FsSubcommand::Grep { sandbox, pattern, fixed_strings, case_insensitive, base_path, glob, context_before, context_after, max_matches, max_file_bytes } => {
            let opts = FsGrepOptions {
                pattern: pattern.clone(), fixed_strings: *fixed_strings, case_insensitive: *case_insensitive,
                base_path: base_path.clone(), glob: glob.clone(), context_before: *context_before,
                context_after: *context_after, max_matches: *max_matches, max_file_bytes: *max_file_bytes,
            };
            let (id, out, rev) = mgr.fs_grep(sandbox, &opts)?;
            emit.ok(Some(id), rev, out, |o| o.matches.iter().map(|m| format!("{}:{}:{}: {}", m.path, m.line, m.column, m.text)).collect::<Vec<_>>().join("\n"));
        }
        FsSubcommand::Rm { sandbox, path, recursive } => {
            let (id, removed, rev) = mgr.fs_rm(sandbox, path, *recursive)?;
            emit.ok(Some(id), rev, json!({ "removed": removed }), |_| format!("removed {removed}"));
        }
        FsSubcommand::CpIn { sandbox, host_src, sandbox_dst } => {
            let (id, dst, rev) = mgr.fs_cp_in(sandbox, host_src, sandbox_dst)?;
            emit.ok(Some(id), rev, json!({ "copied_to": dst }), |_| format!("copied into {dst}"));
        }
        FsSubcommand::CpOut { sandbox, sandbox_src, host_dst } => {
            let (id, src, rev) = mgr.fs_cp_out(sandbox, sandbox_src, host_dst)?;
            emit.ok(Some(id), rev, json!({ "copied_from": src, "host_dst": host_dst }), |_| format!("exported {src} to {}", host_dst.display()));
        }
    }
    Ok(())
}

fn handle_db(mgr: &SandboxManager, sub: &DbSubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        DbSubcommand::Query { sandbox, db, sql, params, max_rows, timeout_ms, payload_stdin } => {
            let p = parse_db_cli_or_stdin(*payload_stdin, db, sql.as_deref(), params.as_deref(), *max_rows, *timeout_ms)?;
            let q = p.sql.ok_or_else(|| SandboxError::invalid_arg(if *payload_stdin { "db query payload requires 'sql'" } else { "db query requires --sql or --payload-stdin" }))?;
            let (id, out, rev) = mgr.db_query(sandbox, &p.db_path, &q, &p.params, p.max_rows, p.timeout_ms)?;
            emit.pretty(Some(id), rev, out);
        }
        DbSubcommand::Exec { sandbox, db, sql, params, timeout_ms, payload_stdin } => {
            let p = parse_db_cli_or_stdin(*payload_stdin, db, sql.as_deref(), params.as_deref(), 0, *timeout_ms)?;
            let (id, out, rev) = mgr.db_exec(sandbox, &p.db_path, p.sql.as_deref(), &p.params, &p.statements, p.timeout_ms)?;
            emit.pretty(Some(id), rev, out);
        }
        DbSubcommand::Schema { sandbox, db } => { let (id, out, rev) = mgr.db_schema(sandbox, db)?; emit.pretty(Some(id), rev, out); }
    }
    Ok(())
}

fn handle_keychain(mgr: &SandboxManager, sub: &KeychainSubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        KeychainSubcommand::Set { sandbox, key, value, value_stdin, vault_ref, db } => {
            let modes = usize::from(*value_stdin) + usize::from(value.is_some()) + usize::from(vault_ref.is_some());
            if modes != 1 {
                return Err(SandboxError::invalid_arg("keychain set requires exactly one of --value, --value-stdin, or --vault-ref"));
            }
            if let Some(vref) = vault_ref {
                let (id, meta, rev) = mgr.keychain_set_vault_ref(sandbox, db, key, vref)?;
                emit.ok(Some(id), rev, meta, |m| format!("stored keychain Vault reference '{}' (updated_at={})", m.key, m.updated_at));
                return Ok(());
            }
            let secret = Zeroizing::new(if *value_stdin {
                let mut bytes = Zeroizing::new(read_stdin_bounded(MAX_KEYCHAIN_STDIN_BYTES, "keychain")?);
                String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| {
                    let mut bad = e.into_bytes();
                    zeroize::Zeroize::zeroize(&mut bad);
                    SandboxError::invalid_arg("invalid UTF-8 in keychain value")
                })?
            } else { value.clone().unwrap_or_default() });
            let (id, meta, rev) = mgr.keychain_set(sandbox, db, key, &secret)?;
            emit.ok(Some(id), rev, meta, |m| format!("stored keychain key '{}' (updated_at={})", m.key, m.updated_at));
        }
        KeychainSubcommand::Get { sandbox, key, raw, raw_ref, db } => {
            let (id, maybe_entry, rev) = mgr.keychain_get_with_options(sandbox, db, key, *raw_ref)?;
            let entry = maybe_entry.ok_or_else(|| SandboxError::new(ErrorCode::FileNotFound, format!("keychain key '{key}' not found")))?;
            let display = if *raw_ref {
                entry.vault_ref.as_deref().unwrap_or(&entry.value)
            } else {
                &entry.value
            };
            if *raw && !emit.json { print!("{display}"); } else { emit.ok(Some(id), rev, entry, |e| if *raw_ref { e.vault_ref.clone().unwrap_or_else(|| e.value.clone()) } else { e.value.clone() }); }
        }
        KeychainSubcommand::List { sandbox, db } => {
            let (id, keys, rev) = mgr.keychain_list(sandbox, db)?;
            emit.ok(Some(id), rev, json!({ "keys": keys }), |_| keys.iter().map(|k| {
                let src = match k.source {
                    Some(rsandbox::crypto::KeychainValueSource::Vault) => "vault",
                    _ => "literal",
                };
                format!("{}\t{}\t{}", k.key, src, k.updated_at)
            }).collect::<Vec<_>>().join("\n"));
        }
        KeychainSubcommand::Rm { sandbox, key, db } => {
            let (id, deleted, rev) = mgr.keychain_delete(sandbox, db, key)?;
            emit.ok(Some(id), rev, json!({ "key": key, "deleted": deleted }), |_| if deleted { format!("deleted keychain key '{key}'") } else { format!("keychain key '{key}' not found") });
        }
        KeychainSubcommand::GetMany { sandbox, keys, raw_ref, db } => {
            let (id, entries, rev) = mgr.keychain_get_many_with_options(sandbox, db, keys, *raw_ref)?;
            emit.ok(Some(id), rev, json!({ "entries": entries }), |_| entries.iter().map(|(k, e)| {
                let v = if *raw_ref { e.vault_ref.as_deref().unwrap_or(&e.value) } else { &e.value };
                format!("{k}={v}")
            }).collect::<Vec<_>>().join("\n"));
        }
    }
    Ok(())
}

fn handle_sync(mgr: &SandboxManager, sub: &SyncSubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        SyncSubcommand::Status { sandbox } => { let rep = mgr.sync_status(sandbox)?; let (id, rev) = (rep.sandbox_id.clone(), rep.local_revision); emit.pretty(Some(id), rev, rep); }
        SyncSubcommand::Push { sandbox, force, lease_epoch } => {
            let sum = mgr.sync_push_with_fence(sandbox, *force, *lease_epoch)?;
            let (id, rev) = (sum.sandbox_id.clone(), Some(sum.revision));
            emit.ok(Some(id), rev, sum, |s| format!("synced sandbox {} -> revision {} (uploaded={}, deleted={})", s.sandbox_id, s.revision, s.uploaded_files, s.deleted_files));
        }
        SyncSubcommand::Pull { sandbox, force } => {
            let sum = mgr.sync_pull(sandbox, *force)?;
            let (id, rev) = (sum.sandbox_id.clone(), Some(sum.revision));
            emit.ok(Some(id), rev, sum, |s| format!("hydrated sandbox {} @ revision {} (downloaded={})", s.sandbox_id, s.revision, s.downloaded_files));
        }
        SyncSubcommand::Evict { sandbox } => {
            let (id, rev) = mgr.sync_evict(sandbox)?;
            emit.ok(Some(id.clone()), Some(rev), json!({ "evicted": true, "sandbox_id": id, "remote_revision": rev }), |_| format!("evicted local cache for {id} (durable at remote revision {rev})"));
        }
    }
    Ok(())
}

fn handle_snapshot(mgr: &SandboxManager, sub: &SnapshotSubcommand, emit: Emitter<'_>) -> Result<()> {
    match sub {
        SnapshotSubcommand::Create { sandbox, name } => {
            let (id, meta, rev) = mgr.snapshot_create(sandbox, name)?;
            emit.ok(Some(id), rev, meta, |m| format!("created snapshot '{}' ({} bytes)", m.name, m.total_bytes));
        }
        SnapshotSubcommand::List { sandbox } => {
            let (id, list) = mgr.snapshot_list(sandbox)?;
            emit.ok(Some(id), None, list, |items| items.iter().map(|m| format!("{}\t{} bytes\t{}", m.name, m.total_bytes, m.created_at)).collect::<Vec<_>>().join("\n"));
        }
        SnapshotSubcommand::Restore { sandbox, name } => {
            let (id, meta, rev) = mgr.snapshot_restore(sandbox, name)?;
            emit.ok(Some(id), rev, meta, |m| format!("restored snapshot '{}'", m.name));
        }
        SnapshotSubcommand::Rm { sandbox, name } => {
            let id = mgr.snapshot_rm(sandbox, name)?;
            emit.ok(Some(id), None, json!({ "removed_snapshot": name }), |_| format!("removed snapshot '{name}'"));
        }
    }
    Ok(())
}

fn command_label(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Image { sub } => match sub {
            ImageSubcommand::Bootstrap { .. } => "image.bootstrap", ImageSubcommand::Pull { .. } => "image.pull",
            ImageSubcommand::Import { .. } => "image.import", ImageSubcommand::List => "image.list", ImageSubcommand::Rm { .. } => "image.rm",
        },
        Commands::Create(_) => "create", Commands::Fork { .. } => "fork", Commands::List { .. } => "list",
        Commands::Inspect { .. } => "inspect", Commands::Destroy { .. } => "destroy",
        Commands::Cmds { .. } | Commands::Cli { sub: CliPolicySubcommand::List { .. } } => "cli.list",
        Commands::Cli { sub: CliPolicySubcommand::Install { .. } } => "cli.install",
        Commands::Cli { sub: CliPolicySubcommand::BindNet { .. } } => "cli.bind_net",
        Commands::Cli { sub: CliPolicySubcommand::RevokeNet { .. } } => "cli.revoke_net",
        Commands::Exec(_) => "exec",
        Commands::Fs { sub } => match sub {
            FsSubcommand::Ls { .. } => "fs.ls", FsSubcommand::Stat { .. } => "fs.stat", FsSubcommand::Mkdir { .. } => "fs.mkdir",
            FsSubcommand::Read { .. } => "fs.read", FsSubcommand::Write { .. } => "fs.write", FsSubcommand::Patch { .. } => "fs.patch",
            FsSubcommand::Glob { .. } => "fs.glob", FsSubcommand::Grep { .. } => "fs.grep", FsSubcommand::Rm { .. } => "fs.rm",
            FsSubcommand::CpIn { .. } => "fs.cp_in", FsSubcommand::CpOut { .. } => "fs.cp_out",
        },
        Commands::Db { sub } => match sub { DbSubcommand::Query { .. } => "db.query", DbSubcommand::Exec { .. } => "db.exec", DbSubcommand::Schema { .. } => "db.schema" },
        Commands::Keychain { sub } => match sub {
            KeychainSubcommand::Set { .. } => "keychain.set", KeychainSubcommand::Get { .. } => "keychain.get",
            KeychainSubcommand::GetMany { .. } => "keychain.get_many", KeychainSubcommand::List { .. } => "keychain.list", KeychainSubcommand::Rm { .. } => "keychain.rm",
        },
        Commands::Sync { sub } => match sub {
            SyncSubcommand::Status { .. } => "sync.status", SyncSubcommand::Push { .. } => "sync.push",
            SyncSubcommand::Pull { .. } => "sync.pull", SyncSubcommand::Evict { .. } => "sync.evict",
        },
        Commands::Snapshot { sub } => match sub {
            SnapshotSubcommand::Create { .. } => "snapshot.create", SnapshotSubcommand::List { .. } => "snapshot.list",
            SnapshotSubcommand::Restore { .. } => "snapshot.restore", SnapshotSubcommand::Rm { .. } => "snapshot.rm",
        },
        Commands::Reset { .. } => "reset", Commands::KeyRotate { .. } => "key_rotate", Commands::ToolSchema { .. } => "tool_schema",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_distinct_cli_fds_rejects_duplicate_raw_fds() {
        assert!(validate_distinct_cli_fds(Some(3), Some(4), Some(5)).is_ok());
        assert!(validate_distinct_cli_fds(Some(3), None, Some(4)).is_ok());
        assert!(validate_distinct_cli_fds(None, None, None).is_ok());
        assert_eq!(validate_distinct_cli_fds(Some(3), Some(3), None).unwrap_err().code, ErrorCode::InvalidArgument);
        assert_eq!(validate_distinct_cli_fds(Some(3), None, Some(3)).unwrap_err().code, ErrorCode::InvalidArgument);
        assert_eq!(validate_distinct_cli_fds(None, Some(4), Some(4)).unwrap_err().code, ErrorCode::InvalidArgument);
    }
}
