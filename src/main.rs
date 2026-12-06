use base64::Engine;
use clap::Parser;
use rsandbox::cli::{
    Cli, CliPolicySubcommand, Commands, DbSubcommand, FsSubcommand, ImageSubcommand,
    KeychainSubcommand, SnapshotSubcommand, SyncSubcommand,
};
use rsandbox::config::{AppContext, SyncMode, default_home_dir};
use rsandbox::crypto::Kek;
use rsandbox::error::{ErrorCode, Result, SandboxError};
use rsandbox::image::ImageManager;
use rsandbox::image::bootstrap::bootstrap_image;
use rsandbox::image::import::import_image;
use rsandbox::image::oci::{OciPullOptions, pull_oci_image};
use rsandbox::output::{emit_error, emit_success};
use rsandbox::runtime::SandboxManager;
use rsandbox::schema::generate_tool_schema;
use rsandbox::storage::fork::ForkOptions;
use rsandbox::storage::object_store::parse_object_store_config;
use rsandbox::storage::patch::{
    FsGlobOptions, FsGrepOptions, FsPatchSpec, SearchReplaceEdit,
};
use rsandbox::telemetry::{
    DEFAULT_LOG_LEVEL, ObservabilityConfig, env_or_generate_request_id, init_tracing,
    parse_otlp_headers, parse_owner_epoch_env, set_span_parent_from_env,
};
use serde_json::json;
use std::io::{Read, Write};
use zeroize::Zeroizing;

const MAX_FS_WRITE_STDIN_BYTES: usize = 64 * 1024 * 1024;
const MAX_DB_PAYLOAD_STDIN_BYTES: usize = 16 * 1024 * 1024;
const MAX_KEYCHAIN_STDIN_BYTES: usize = 4 * 1024 * 1024;

fn main() {
    let cli = Cli::parse();
    let json_mode = cli.json;
    let cmd_label = command_label(&cli.command);

    let is_stream_stdio =
        matches!(&cli.command, Commands::Exec(args) if args.stream_stdio || args.tty || args.interactive);
    // Avoid mixing host log lines into live guest `--stream-stdio` stderr (ambient `RUST_LOG`
    // must NOT re-enable host logging on `--stream-stdio`; only explicit `--log-enabled=true`
    // or `--log-level` opts in).
    let log_enabled = match cli.log_enabled {
        Some(v) => v,
        None => !is_stream_stdio || cli.log_level.is_some(),
    };
    let env_otlp_headers = ObservabilityConfig::resolve_env_otlp_headers("RSANDBOX_OTLP_HEADERS");
    let telemetry_guard = match parse_otlp_headers(&cli.otlp_headers, env_otlp_headers.as_deref())
        .and_then(|otlp_headers| {
            let cfg = ObservabilityConfig {
                service_name: ObservabilityConfig::resolve_service_name(
                    cli.otlp_service_name.as_deref(),
                    "rsandbox",
                ),
                log_enabled,
                log_level: cli.log_level.clone(),
                default_log_level: DEFAULT_LOG_LEVEL.to_string(),
                log_format: cli.log_format,
                metrics_enabled: true,
                otlp_enabled: cli.otlp_enabled,
                otlp_endpoint: cli.otlp_endpoint.clone(),
                otlp_protocol: cli.otlp_protocol,
                otlp_sample_ratio: cli.otlp_sample_ratio,
                otlp_headers,
                async_runtime: false,
            };
            init_tracing(&cfg)
        }) {
        Ok(g) => g,
        Err(err) => {
            emit_error(json_mode, cmd_label, None, &err);
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            std::process::exit(err.code.exit_code());
        }
    };

    let request_id = env_or_generate_request_id();
    let owner_epoch = match parse_owner_epoch_env() {
        Ok(ep) => ep,
        Err(err) => {
            emit_error(json_mode, cmd_label, None, &err);
            telemetry_guard.shutdown();
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            std::process::exit(err.code.exit_code());
        }
    };
    let root_span = tracing::info_span!(
        "rsandbox.cli",
        request_id = %request_id,
        command = %cmd_label,
        lease_epoch = owner_epoch
    );
    set_span_parent_from_env(&root_span);
    let _enter = root_span.enter();

    let exit_code = match dispatch(&cli, json_mode, cmd_label, owner_epoch) {
        Ok(code) => code,
        Err(err) => {
            tracing::warn!(error_code = %err.code.as_str(), error = %err.message, "rsandbox command failed");
            emit_error(json_mode, cmd_label, None, &err);
            err.code.exit_code()
        }
    };
    drop(_enter);
    drop(root_span);
    telemetry_guard.shutdown();
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn build_context(cli: &Cli) -> Result<AppContext> {
    let home_dir = cli.home.clone().unwrap_or_else(default_home_dir);
    let object_store_cfg = match &cli.store_url {
        Some(url) if !url.trim().is_empty() => Some(parse_object_store_config(
            url,
            cli.s3_endpoint.clone(),
            cli.s3_region.clone(),
            cli.s3_access_key.clone(),
            cli.s3_secret_key.clone(),
            cli.s3_path_style,
        )?),
        _ => None,
    };

    let sync_mode = match cli.sync_mode {
        Some(m) => m,
        None => {
            if object_store_cfg.is_some() {
                SyncMode::Auto
            } else {
                SyncMode::Off
            }
        }
    };

    let env_key = std::env::var("RSANDBOX_MASTER_KEY").ok().map(Zeroizing::new);
    let master_kek = Kek::load_from_all_sources(
        cli.key_fd,
        cli.key_file.as_deref(),
        env_key.as_deref().map(String::as_str),
    )?;

    Ok(AppContext {
        home_dir,
        sync_mode,
        object_store_cfg,
        master_kek,
    })
}

fn read_stdin_bounded(max_bytes: usize, label: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    let mut limited = std::io::stdin().take((max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(SandboxError::invalid_arg(format!(
            "{label} stdin exceeds maximum allowed size of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

fn emit_pretty<T: serde::Serialize>(
    json_mode: bool,
    cmd_label: &str,
    sandbox_id: Option<String>,
    rev: Option<u64>,
    data: T,
) {
    emit_success(json_mode, cmd_label, sandbox_id, rev, data, |v| {
        serde_json::to_string_pretty(v).unwrap_or_default()
    });
}

fn parse_db_cli_or_stdin(
    payload_stdin: bool,
    db: &str,
    sql: Option<&str>,
    params: Option<&str>,
    max_rows: usize,
    timeout_ms: Option<u64>,
) -> Result<rsandbox::storage::sqlite::SqlitePayload> {
    if payload_stdin {
        let bytes = read_stdin_bounded(MAX_DB_PAYLOAD_STDIN_BYTES, "db payload")?;
        let raw = String::from_utf8(bytes)
            .map_err(|e| SandboxError::invalid_arg(format!("invalid UTF-8 in db payload: {e}")))?;
        let val: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| SandboxError::invalid_arg(format!("invalid db payload JSON: {e}")))?;
        let obj = val.as_object();
        let has_db_path = obj.is_some_and(|m| m.contains_key("db_path"));
        let has_max_rows = obj.is_some_and(|m| m.contains_key("max_rows"));
        let has_timeout_ms = obj.is_some_and(|m| m.contains_key("timeout_ms"));
        let mut payload =
            serde_json::from_value::<rsandbox::storage::sqlite::SqlitePayload>(val)
                .map_err(|e| SandboxError::invalid_arg(format!("invalid db payload JSON: {e}")))?;
        if !has_db_path {
            payload.db_path = db.to_string();
        }
        if !has_max_rows && max_rows > 0 {
            payload.max_rows = max_rows;
        }
        if !has_timeout_ms && timeout_ms.is_some() {
            payload.timeout_ms = timeout_ms;
        }
        Ok(payload)
    } else {
        let parsed_params = match params {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str(raw)
                .map_err(|e| SandboxError::invalid_arg(format!("invalid --params JSON: {e}")))?,
            _ => serde_json::Value::Null,
        };
        Ok(rsandbox::storage::sqlite::SqlitePayload {
            db_path: db.to_string(),
            sql: sql.map(str::to_string),
            params: parsed_params,
            statements: Vec::new(),
            max_rows,
            timeout_ms,
        })
    }
}

fn dispatch(cli: &Cli, json_mode: bool, cmd_label: &str, owner_epoch: Option<u64>) -> Result<i32> {
    if let Commands::ToolSchema {
        format,
        agent_safe,
        include_admin,
    } = &cli.command
    {
        let admin = *include_admin || !*agent_safe;
        let schema = generate_tool_schema(*format, admin);
        emit_pretty(json_mode, cmd_label, None, None, schema);
        return Ok(0);
    }

    let ctx = build_context(cli)?;
    let mgr = SandboxManager::new(ctx)?.with_owner_epoch(owner_epoch);

    match &cli.command {
        Commands::Image { sub } => match sub {
            ImageSubcommand::Bootstrap {
                name,
                busybox,
                url,
                force,
            } => {
                let manifest = bootstrap_image(
                    &mgr.ctx,
                    name,
                    busybox.as_deref(),
                    url.as_deref(),
                    *force,
                    mgr.store_ref(),
                )?;
                emit_success(json_mode, cmd_label, None, None, manifest, |m| {
                    format!(
                        "bootstrapped image '{}' ({} files, {} bytes) from {}",
                        m.name, m.file_count, m.total_bytes, m.source
                    )
                });
            }
            ImageSubcommand::Pull {
                reference,
                name,
                platform,
                username,
                password,
                password_stdin,
                registry_token,
                auth_file,
                no_docker_config,
                insecure_http,
                max_unpacked_mb,
                no_cache,
                force,
            } => {
                let resolved_password = if *password_stdin {
                    let raw = Zeroizing::new(read_stdin_bounded(4096, "registry password")?);
                    let mut s = Zeroizing::new(
                        String::from_utf8(raw.to_vec()).map_err(|e| {
                            SandboxError::invalid_arg(format!(
                                "registry password stdin is not valid UTF-8: {e}"
                            ))
                        })?,
                    );
                    while s.ends_with(['\r', '\n']) {
                        s.pop();
                    }
                    Some(s)
                } else {
                    password.clone().map(Zeroizing::new)
                };
                let max_unpacked_bytes = max_unpacked_mb
                    .checked_mul(1024 * 1024)
                    .ok_or_else(|| SandboxError::invalid_arg("--max-unpacked-mb overflow"))?;
                let opts = OciPullOptions {
                    reference: reference.clone(),
                    name: name.clone(),
                    platform: platform.clone(),
                    username: username.clone(),
                    password: resolved_password,
                    registry_token: registry_token.clone().map(Zeroizing::new),
                    auth_file: auth_file.clone(),
                    use_docker_config: !*no_docker_config,
                    insecure_http: *insecure_http,
                    max_unpacked_bytes,
                    use_blob_cache: !*no_cache,
                    shared_blob_cache_dir: None,
                    pull_timeout: None,
                    force: *force,
                };
                let manifest = pull_oci_image(&mgr.ctx, &opts, mgr.store_ref())?;
                emit_success(json_mode, cmd_label, None, None, manifest, |m| {
                    format!(
                        "pulled OCI image '{}' ({} files, {} bytes, platform {}) from {}",
                        m.name,
                        m.file_count,
                        m.total_bytes,
                        m.oci_platform.as_deref().unwrap_or(&m.arch),
                        m.source
                    )
                });
            }
            ImageSubcommand::Import { name, from, force } => {
                let manifest =
                    import_image(&mgr.ctx, name, from, *force, mgr.store_ref())?;
                emit_success(json_mode, cmd_label, None, None, manifest, |m| {
                    format!(
                        "imported image '{}' ({} files, {} bytes)",
                        m.name, m.file_count, m.total_bytes
                    )
                });
            }
            ImageSubcommand::List => {
                let images = ImageManager::list(&mgr.ctx)?;
                emit_success(json_mode, cmd_label, None, None, images, |list| {
                    if list.is_empty() {
                        return "no local images installed".to_string();
                    }
                    list.iter()
                        .map(|m| format!("{}\t{}\t{} bytes\t{}", m.name, m.arch, m.total_bytes, m.source))
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
            ImageSubcommand::Rm { name } => {
                ImageManager::remove(&mgr.ctx, name)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    None,
                    None,
                    json!({ "removed_image": name }),
                    |_| format!("removed image '{name}'"),
                );
            }
        },

        Commands::Create(args) => {
            let (cfg, rev) = mgr.create(args)?;
            let id = cfg.id.clone();
            emit_success(json_mode, cmd_label, Some(id), rev, cfg, |c| {
                format!(
                    "created sandbox {} (name={}, image={}, net={:?})",
                    c.id,
                    c.name.as_deref().unwrap_or("-"),
                    c.image,
                    c.network_policy
                )
            });
        }

        Commands::List { remote } => {
            let list = mgr.list(*remote)?;
            emit_success(json_mode, cmd_label, None, None, list, |items| {
                if items.is_empty() {
                    return "no sandboxes found".to_string();
                }
                items
                    .iter()
                    .map(|s| {
                        format!(
                            "{}\t{}\timage={}\tnet={:?}\tbound_clis={}\tcached={}\trev={}",
                            s.id,
                            s.name.as_deref().unwrap_or("-"),
                            s.image,
                            s.network_policy,
                            s.bound_cli_count,
                            s.local_cached,
                            s.sync_revision
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| "-".to_string())
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }

        Commands::Inspect { sandbox } => {
            let info = mgr.inspect(sandbox)?;
            let id = info.config.id.clone();
            let rev = info.sync_revision;
            emit_pretty(json_mode, cmd_label, Some(id), rev, info);
        }

        Commands::Destroy {
            sandbox,
            keep_remote,
        } => {
            let id = mgr.destroy(sandbox, *keep_remote)?;
            emit_success(
                json_mode,
                cmd_label,
                Some(id.clone()),
                None,
                json!({ "destroyed": id, "kept_remote": keep_remote }),
                |_| format!("destroyed sandbox {id}"),
            );
        }

        Commands::Cmds { sandbox }
        | Commands::Cli {
            sub: CliPolicySubcommand::List { sandbox },
        } => {
            let (id, clis) = mgr.cli_list(sandbox)?;
            emit_success(json_mode, cmd_label, Some(id), None, clis, |c| render_cli_list(c));
        }

        Commands::Cli { sub } => match sub {
            CliPolicySubcommand::List { .. } => unreachable!(),
            CliPolicySubcommand::Install {
                sandbox,
                host_binary,
                dest_path,
                allow_net,
                max_net_mb,
                max_conns,
                allow_private_net,
            } => {
                let (id, info, rev) = mgr.cli_install(
                    sandbox,
                    host_binary,
                    dest_path.as_deref(),
                    allow_net,
                    *max_net_mb,
                    *max_conns,
                    *allow_private_net,
                )?;
                emit_success(json_mode, cmd_label, Some(id), rev, info, |i| {
                    format!(
                        "installed sealed CLI '{}' (sha256={}, net_bound={})",
                        i.path,
                        i.sha256.as_deref().unwrap_or("-"),
                        i.net_bound
                    )
                });
            }
            CliPolicySubcommand::BindNet {
                sandbox,
                cli_path,
                allow,
                max_net_mb,
                max_net_bytes,
                max_conns,
                allow_private_net,
            } => {
                let (id, binding, rev) = mgr.cli_bind_net(
                    sandbox,
                    cli_path,
                    allow,
                    *max_net_mb,
                    *max_net_bytes,
                    *max_conns,
                    *allow_private_net,
                )?;
                emit_success(json_mode, cmd_label, Some(id), rev, binding, |b| {
                    format!(
                        "bound CLI '{}' (sha256={}) to {} network rule(s)",
                        b.cli_path,
                        b.sha256,
                        b.rules.len()
                    )
                });
            }
            CliPolicySubcommand::RevokeNet {
                sandbox,
                cli_path,
                rules,
            } => {
                let (id, rev) = mgr.cli_revoke_net(sandbox, cli_path, rules)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "cli_path": cli_path, "revoked": true }),
                    |_| format!("revoked network binding for '{cli_path}'"),
                );
            }
        },

        Commands::Exec(args) => {
            if json_mode && (args.stream_stdio || args.tty || args.interactive) {
                return Err(SandboxError::invalid_arg(
                    "--stream-stdio/--tty/--interactive cannot be combined with --json (raw child stdio would corrupt JSON output)",
                ));
            }
            let (id, data, rev) = mgr.exec(args)?;
            let exit_code = data.exit_code.unwrap_or(128 + data.signal.unwrap_or(9));
            let timed_out = data.timed_out;

            if json_mode {
                emit_success(true, cmd_label, Some(id), rev, data, |_| String::new());
            } else if !args.stream_stdio && !args.tty && !args.interactive {
                print!("{}", data.stdout);
                eprint!("{}", data.stderr);
            }

            if timed_out {
                return Ok(124);
            }
            return Ok(exit_code);
        }

        Commands::Fs { sub } => match sub {
            FsSubcommand::Ls { sandbox, path } => {
                let (id, entries, rev) = mgr.fs_ls(sandbox, path)?;
                emit_success(json_mode, cmd_label, Some(id), rev, entries, |items| {
                    items
                        .iter()
                        .map(|e| format!("{}\t{}\t{}\t{}", e.mode, e.kind, e.size, e.path))
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
            FsSubcommand::Stat { sandbox, path } => {
                let (id, st, rev) = mgr.fs_stat(sandbox, path)?;
                emit_pretty(json_mode, cmd_label, Some(id), rev, st);
            }
            FsSubcommand::Mkdir { sandbox, path } => {
                let (id, dir, rev) = mgr.fs_mkdir(sandbox, path)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "created_dir": dir }),
                    |_| format!("created directory {dir}"),
                );
            }
            FsSubcommand::Read {
                sandbox,
                path,
                max_bytes,
                start_line,
                end_line,
            } => {
                let (id, out, rev) =
                    mgr.fs_read(sandbox, path, *max_bytes, *start_line, *end_line)?;
                emit_success(json_mode, cmd_label, Some(id), rev, out, |o| o.content.clone());
            }
            FsSubcommand::Write {
                sandbox,
                path,
                content,
                stdin,
                base64,
                append,
                mkdirs,
                mode,
            } => {
                if *stdin && content.is_some() {
                    return Err(SandboxError::invalid_arg(
                        "fs write accepts either --content or --stdin, not both",
                    ));
                }
                let raw_bytes = if *stdin {
                    read_stdin_bounded(MAX_FS_WRITE_STDIN_BYTES, "fs write")?
                } else {
                    content.as_deref().unwrap_or("").as_bytes().to_vec()
                };
                let bytes = if *base64 {
                    let b64_raw = std::str::from_utf8(&raw_bytes)
                        .map_err(|e| SandboxError::invalid_arg(format!("base64 input must be UTF-8: {e}")))?;
                    let compact: String = b64_raw
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    base64::engine::general_purpose::STANDARD
                        .decode(compact)
                        .map_err(|e| SandboxError::invalid_arg(format!("invalid base64 payload: {e}")))?
                } else {
                    raw_bytes
                };
                let (id, out, rev) =
                    mgr.fs_write(sandbox, path, &bytes, *append, *mkdirs, mode.as_deref())?;
                emit_success(json_mode, cmd_label, Some(id), rev, out, |o| {
                    format!("wrote {} bytes to {}", o.bytes_written, o.path)
                });
            }
            FsSubcommand::Patch {
                sandbox,
                path,
                payload_stdin,
                old,
                new,
                replace_all,
                diff,
                dry_run,
            } => {
                let mode_count = usize::from(*payload_stdin)
                    + usize::from(diff.is_some())
                    + usize::from(old.is_some() || new.is_some());
                if mode_count > 1 {
                    return Err(SandboxError::invalid_arg(
                        "fs patch accepts only one of --payload-stdin, --diff, or --old/--new",
                    ));
                }
                if new.is_some() && old.is_none() {
                    return Err(SandboxError::invalid_arg(
                        "fs patch --new requires --old",
                    ));
                }
                let spec: FsPatchSpec = if *payload_stdin {
                    let bytes = read_stdin_bounded(
                        rsandbox::storage::patch::MAX_FS_PATCH_BYTES * 2,
                        "fs patch",
                    )?;
                    serde_json::from_slice(&bytes).map_err(|e| {
                        SandboxError::invalid_arg(format!("invalid fs patch JSON payload: {e}"))
                    })?
                } else if let Some(d) = diff {
                    FsPatchSpec::UnifiedDiff { diff: d.clone() }
                } else if let Some(old_s) = old {
                    FsPatchSpec::SearchReplace {
                        edits: vec![SearchReplaceEdit {
                            old_string: old_s.clone(),
                            new_string: new.clone().unwrap_or_default(),
                            replace_all: *replace_all,
                            expected_occurrences: None,
                        }],
                    }
                } else {
                    return Err(SandboxError::invalid_arg(
                        "fs patch requires --payload-stdin, --diff, or --old/--new",
                    ));
                };
                let (id, out, rev) = mgr.fs_patch(sandbox, path, &spec, *dry_run)?;
                emit_success(json_mode, cmd_label, Some(id), rev, out, |o| {
                    let verb = if o.dry_run { "dry-run" } else { "patched" };
                    if o.diff_preview.is_empty() {
                        format!("{verb} {} (no changes)", o.path)
                    } else {
                        format!(
                            "{verb} {} (+{} -{} lines)\n{}",
                            o.path, o.lines_added, o.lines_removed, o.diff_preview
                        )
                    }
                });
            }
            FsSubcommand::Glob {
                sandbox,
                pattern,
                base_path,
                include_dirs,
                max_results,
            } => {
                let opts = FsGlobOptions {
                    pattern: pattern.clone(),
                    base_path: base_path.clone(),
                    include_dirs: *include_dirs,
                    max_results: *max_results,
                };
                let (id, out, rev) = mgr.fs_glob(sandbox, &opts)?;
                emit_success(json_mode, cmd_label, Some(id), rev, out, |o| {
                    o.entries
                        .iter()
                        .map(|e| format!("{}\t{}\t{}", e.kind, e.size, e.path))
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
            FsSubcommand::Grep {
                sandbox,
                pattern,
                fixed_strings,
                case_insensitive,
                base_path,
                glob,
                context_before,
                context_after,
                max_matches,
                max_file_bytes,
            } => {
                let opts = FsGrepOptions {
                    pattern: pattern.clone(),
                    fixed_strings: *fixed_strings,
                    case_insensitive: *case_insensitive,
                    base_path: base_path.clone(),
                    glob: glob.clone(),
                    context_before: *context_before,
                    context_after: *context_after,
                    max_matches: *max_matches,
                    max_file_bytes: *max_file_bytes,
                };
                let (id, out, rev) = mgr.fs_grep(sandbox, &opts)?;
                emit_success(json_mode, cmd_label, Some(id), rev, out, |o| {
                    o.matches
                        .iter()
                        .map(|m| format!("{}:{}:{}: {}", m.path, m.line, m.column, m.text))
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
            FsSubcommand::Rm {
                sandbox,
                path,
                recursive,
            } => {
                let (id, removed, rev) = mgr.fs_rm(sandbox, path, *recursive)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "removed": removed }),
                    |_| format!("removed {removed}"),
                );
            }
            FsSubcommand::CpIn {
                sandbox,
                host_src,
                sandbox_dst,
            } => {
                let (id, dst, rev) = mgr.fs_cp_in(sandbox, host_src, sandbox_dst)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "copied_to": dst }),
                    |_| format!("copied into {dst}"),
                );
            }
            FsSubcommand::CpOut {
                sandbox,
                sandbox_src,
                host_dst,
            } => {
                let (id, src, rev) = mgr.fs_cp_out(sandbox, sandbox_src, host_dst)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "copied_from": src, "host_dst": host_dst }),
                    |_| format!("exported {src} to {}", host_dst.display()),
                );
            }
        },

        Commands::Db { sub } => match sub {
            DbSubcommand::Query {
                sandbox,
                db,
                sql,
                params,
                max_rows,
                timeout_ms,
                payload_stdin,
            } => {
                let payload = parse_db_cli_or_stdin(
                    *payload_stdin,
                    db,
                    sql.as_deref(),
                    params.as_deref(),
                    *max_rows,
                    *timeout_ms,
                )?;
                let query_sql = payload.sql.ok_or_else(|| {
                    SandboxError::invalid_arg(if *payload_stdin {
                        "db query payload requires 'sql'"
                    } else {
                        "db query requires --sql or --payload-stdin"
                    })
                })?;
                let (id, out, rev) = mgr.db_query(
                    sandbox,
                    &payload.db_path,
                    &query_sql,
                    &payload.params,
                    payload.max_rows,
                    payload.timeout_ms,
                )?;
                emit_pretty(json_mode, cmd_label, Some(id), rev, out);
            }
            DbSubcommand::Exec {
                sandbox,
                db,
                sql,
                params,
                timeout_ms,
                payload_stdin,
            } => {
                let payload = parse_db_cli_or_stdin(
                    *payload_stdin,
                    db,
                    sql.as_deref(),
                    params.as_deref(),
                    0,
                    *timeout_ms,
                )?;
                let (id, out, rev) = mgr.db_exec(
                    sandbox,
                    &payload.db_path,
                    payload.sql.as_deref(),
                    &payload.params,
                    &payload.statements,
                    payload.timeout_ms,
                )?;
                emit_pretty(json_mode, cmd_label, Some(id), rev, out);
            }
            DbSubcommand::Schema { sandbox, db } => {
                let (id, out, rev) = mgr.db_schema(sandbox, db)?;
                emit_pretty(json_mode, cmd_label, Some(id), rev, out);
            }
        },

        Commands::Keychain { sub } => match sub {
            KeychainSubcommand::Set {
                sandbox,
                key,
                value,
                value_stdin,
                db,
            } => {
                if *value_stdin && value.is_some() {
                    return Err(SandboxError::invalid_arg(
                        "keychain set accepts either --value or --value-stdin, not both",
                    ));
                }
                let secret = Zeroizing::new(if *value_stdin {
                    let mut bytes =
                        Zeroizing::new(read_stdin_bounded(MAX_KEYCHAIN_STDIN_BYTES, "keychain")?);
                    String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| {
                        let mut bad = e.into_bytes();
                        zeroize::Zeroize::zeroize(&mut bad);
                        SandboxError::invalid_arg("invalid UTF-8 in keychain value")
                    })?
                } else {
                    value.clone().ok_or_else(|| {
                        SandboxError::invalid_arg(
                            "keychain set requires --value or --value-stdin",
                        )
                    })?
                });
                let (id, meta, rev) = mgr.keychain_set(sandbox, db, key, &secret)?;
                emit_success(json_mode, cmd_label, Some(id), rev, meta, |m| {
                    format!("stored keychain key '{}' (updated_at={})", m.key, m.updated_at)
                });
            }
            KeychainSubcommand::Get {
                sandbox,
                key,
                raw,
                db,
            } => {
                let (id, maybe_entry, rev) = mgr.keychain_get(sandbox, db, key)?;
                let entry = maybe_entry.ok_or_else(|| {
                    SandboxError::new(
                        ErrorCode::FileNotFound,
                        format!("keychain key '{key}' not found"),
                    )
                })?;
                if *raw && !json_mode {
                    print!("{}", entry.value);
                } else {
                    emit_success(json_mode, cmd_label, Some(id), rev, entry, |e| {
                        e.value.clone()
                    });
                }
            }
            KeychainSubcommand::List { sandbox, db } => {
                let (id, keys, rev) = mgr.keychain_list(sandbox, db)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "keys": keys }),
                    |_| {
                        keys.iter()
                            .map(|k| format!("{}\t{}", k.key, k.updated_at))
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                );
            }
            KeychainSubcommand::Rm { sandbox, key, db } => {
                let (id, deleted, rev) = mgr.keychain_delete(sandbox, db, key)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "key": key, "deleted": deleted }),
                    |_| {
                        if deleted {
                            format!("deleted keychain key '{key}'")
                        } else {
                            format!("keychain key '{key}' not found")
                        }
                    },
                );
            }
            KeychainSubcommand::GetMany { sandbox, keys, db } => {
                let (id, entries, rev) = mgr.keychain_get_many(sandbox, db, keys)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    rev,
                    json!({ "entries": entries }),
                    |_| {
                        entries
                            .iter()
                            .map(|(k, e)| format!("{k}={}", e.value))
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                );
            }
        },

        Commands::Sync { sub } => match sub {
            SyncSubcommand::Status { sandbox } => {
                let rep = mgr.sync_status(sandbox)?;
                let id = rep.sandbox_id.clone();
                let rev = rep.local_revision;
                emit_pretty(json_mode, cmd_label, Some(id), rev, rep);
            }
            SyncSubcommand::Push {
                sandbox,
                force,
                lease_epoch,
            } => {
                let sum = mgr.sync_push_with_fence(sandbox, *force, *lease_epoch)?;
                let id = sum.sandbox_id.clone();
                let rev = Some(sum.revision);
                emit_success(json_mode, cmd_label, Some(id), rev, sum, |s| {
                    format!(
                        "synced sandbox {} -> revision {} (uploaded={}, deleted={})",
                        s.sandbox_id, s.revision, s.uploaded_files, s.deleted_files
                    )
                });
            }
            SyncSubcommand::Pull { sandbox, force } => {
                let sum = mgr.sync_pull(sandbox, *force)?;
                let id = sum.sandbox_id.clone();
                let rev = Some(sum.revision);
                emit_success(json_mode, cmd_label, Some(id), rev, sum, |s| {
                    format!(
                        "hydrated sandbox {} @ revision {} (downloaded={})",
                        s.sandbox_id, s.revision, s.downloaded_files
                    )
                });
            }
            SyncSubcommand::Evict { sandbox } => {
                let (id, rev) = mgr.sync_evict(sandbox)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id.clone()),
                    Some(rev),
                    json!({ "evicted": true, "sandbox_id": id, "remote_revision": rev }),
                    |_| format!("evicted local cache for {id} (durable at remote revision {rev})"),
                );
            }
        },

        Commands::Snapshot { sub } => match sub {
            SnapshotSubcommand::Create { sandbox, name } => {
                let (id, meta, rev) = mgr.snapshot_create(sandbox, name)?;
                emit_success(json_mode, cmd_label, Some(id), rev, meta, |m| {
                    format!("created snapshot '{}' ({} bytes)", m.name, m.total_bytes)
                });
            }
            SnapshotSubcommand::List { sandbox } => {
                let (id, list) = mgr.snapshot_list(sandbox)?;
                emit_success(json_mode, cmd_label, Some(id), None, list, |items| {
                    items
                        .iter()
                        .map(|m| format!("{}\t{} bytes\t{}", m.name, m.total_bytes, m.created_at))
                        .collect::<Vec<_>>()
                        .join("\n")
                });
            }
            SnapshotSubcommand::Restore { sandbox, name } => {
                let (id, meta, rev) = mgr.snapshot_restore(sandbox, name)?;
                emit_success(json_mode, cmd_label, Some(id), rev, meta, |m| {
                    format!("restored snapshot '{}'", m.name)
                });
            }
            SnapshotSubcommand::Rm { sandbox, name } => {
                let id = mgr.snapshot_rm(sandbox, name)?;
                emit_success(
                    json_mode,
                    cmd_label,
                    Some(id),
                    None,
                    json!({ "removed_snapshot": name }),
                    |_| format!("removed snapshot '{name}'"),
                );
            }
        },

        Commands::Reset { sandbox } => {
            let (id, rev) = mgr.reset(sandbox)?;
            emit_success(
                json_mode,
                cmd_label,
                Some(id.clone()),
                rev,
                json!({ "reset": true }),
                |_| format!("reset storage for sandbox {id}"),
            );
        }

        Commands::KeyRotate {
            sandbox,
            new_key_file,
        } => {
            let (id, enc_cfg, rev) = mgr.key_rotate(sandbox, new_key_file)?;
            emit_success(json_mode, cmd_label, Some(id), rev, enc_cfg, |e| {
                format!(
                    "rotated master key (new key_fingerprint={}, algorithm={})",
                    e.key_fingerprint, e.algorithm
                )
            });
        }

        Commands::Fork {
            sandbox,
            name,
            from_snapshot,
            copy_keychain,
            quota_mb,
        } => {
            let quota_bytes_override = match quota_mb {
                Some(m) => Some(m.checked_mul(1024 * 1024).ok_or_else(|| {
                    SandboxError::invalid_arg("--quota-mb overflows 64-bit byte size")
                })?),
                None => None,
            };
            let opts = ForkOptions {
                name: name.clone(),
                from_snapshot: from_snapshot.clone(),
                copy_keychain: *copy_keychain,
                quota_bytes_override,
            };
            let (cfg, rev) = mgr.fork(sandbox, &opts)?;
            let id = cfg.id.clone();
            emit_success(json_mode, cmd_label, Some(id), rev, cfg, |c| {
                format!(
                    "forked sandbox '{}' (id={}, image={}, encrypted={})",
                    c.name.as_deref().unwrap_or(&c.id),
                    c.id,
                    c.image,
                    c.encryption.is_some()
                )
            });
        }

        Commands::ToolSchema { .. } => unreachable!(),
    }

    Ok(0)
}

fn render_cli_list(clis: &[rsandbox::runtime::SandboxCliInfo]) -> String {
    clis.iter()
        .map(|c| {
            if c.net_bound {
                format!(
                    "{}\t{}\tNET_BOUND=[{}]",
                    c.name,
                    c.path,
                    c.allowed_targets.join(", ")
                )
            } else {
                format!("{}\t{}\toffline", c.name, c.path)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn command_label(cmd: &Commands) -> &'static str {
    match cmd {
        Commands::Image { sub } => match sub {
            ImageSubcommand::Bootstrap { .. } => "image.bootstrap",
            ImageSubcommand::Pull { .. } => "image.pull",
            ImageSubcommand::Import { .. } => "image.import",
            ImageSubcommand::List => "image.list",
            ImageSubcommand::Rm { .. } => "image.rm",
        },
        Commands::Create(_) => "create",
        Commands::Fork { .. } => "fork",
        Commands::List { .. } => "list",
        Commands::Inspect { .. } => "inspect",
        Commands::Destroy { .. } => "destroy",
        Commands::Cmds { .. } => "cli.list",
        Commands::Cli { sub } => match sub {
            CliPolicySubcommand::List { .. } => "cli.list",
            CliPolicySubcommand::Install { .. } => "cli.install",
            CliPolicySubcommand::BindNet { .. } => "cli.bind_net",
            CliPolicySubcommand::RevokeNet { .. } => "cli.revoke_net",
        },
        Commands::Exec(_) => "exec",
        Commands::Fs { sub } => match sub {
            FsSubcommand::Ls { .. } => "fs.ls",
            FsSubcommand::Stat { .. } => "fs.stat",
            FsSubcommand::Mkdir { .. } => "fs.mkdir",
            FsSubcommand::Read { .. } => "fs.read",
            FsSubcommand::Write { .. } => "fs.write",
            FsSubcommand::Patch { .. } => "fs.patch",
            FsSubcommand::Glob { .. } => "fs.glob",
            FsSubcommand::Grep { .. } => "fs.grep",
            FsSubcommand::Rm { .. } => "fs.rm",
            FsSubcommand::CpIn { .. } => "fs.cp_in",
            FsSubcommand::CpOut { .. } => "fs.cp_out",
        },
        Commands::Db { sub } => match sub {
            DbSubcommand::Query { .. } => "db.query",
            DbSubcommand::Exec { .. } => "db.exec",
            DbSubcommand::Schema { .. } => "db.schema",
        },
        Commands::Keychain { sub } => match sub {
            KeychainSubcommand::Set { .. } => "keychain.set",
            KeychainSubcommand::Get { .. } => "keychain.get",
            KeychainSubcommand::GetMany { .. } => "keychain.get_many",
            KeychainSubcommand::List { .. } => "keychain.list",
            KeychainSubcommand::Rm { .. } => "keychain.rm",
        },
        Commands::Sync { sub } => match sub {
            SyncSubcommand::Status { .. } => "sync.status",
            SyncSubcommand::Push { .. } => "sync.push",
            SyncSubcommand::Pull { .. } => "sync.pull",
            SyncSubcommand::Evict { .. } => "sync.evict",
        },
        Commands::Snapshot { sub } => match sub {
            SnapshotSubcommand::Create { .. } => "snapshot.create",
            SnapshotSubcommand::List { .. } => "snapshot.list",
            SnapshotSubcommand::Restore { .. } => "snapshot.restore",
            SnapshotSubcommand::Rm { .. } => "snapshot.rm",
        },
        Commands::Reset { .. } => "reset",
        Commands::KeyRotate { .. } => "key_rotate",
        Commands::ToolSchema { .. } => "tool_schema",
    }
}
