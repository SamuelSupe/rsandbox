use crate::error::{OrchError, Result};
use crate::model::{
    ArgSpec, DbExecRequest, DbQueryRequest, DbSchemaRequest, ExecRequest, ForkSandboxRequest,
    FsGlobRequest, FsGrepRequest, FsPatchRequest, FsPathRequest, FsReadRequest, FsWriteRequest,
    SandboxToolSpec, SandboxType, ServiceLogsQuery, SessionKind, StartServiceRequest, ToolBinding,
    ToolOutputFormat,
};
use rsandbox::config::{normalize_sandbox_abs_path, validate_keychain_key};
use rsandbox::storage::fs_ops::MAX_FS_READ_BYTES;
use rsandbox::storage::patch::{
    FsContentEncoding, FsPatchSpec, MAX_GLOB_RESULTS, MAX_GREP_CONTEXT_LINES, MAX_GREP_FILE_BYTES,
    MAX_GREP_MATCHES, SearchReplaceEdit,
};
use rsandbox::storage::sqlite::{SqliteStatementInput, validate_sqlite_db_path};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

macro_rules! ensure_bad {
    ($cond:expr, $($arg:tt)+) => {
        if !($cond) { return Err(OrchError::bad_request(format!($($arg)+))); }
    };
}

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "PATH", "HOME", "ZDOTDIR", "XDG_CONFIG_HOME", "IFS", "BASH_ENV", "ENV", "PROMPT_COMMAND",
    "SHELLOPTS", "PS4", "GCONV_PATH", "LOCPATH", "MALLOC_CONF", "PYTHONSTARTUP", "PYTHONPATH",
    "PYTHONHOME", "PYTHONUSERBASE", "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS", "RUBYOPT",
    "RUBYLIB", "PERL5OPT", "PERL5LIB", "PERL5DB", "JAVA_TOOL_OPTIONS", "OPENSSL_CONF",
    "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WRAPPER",
    "GIT_DIR", "GIT_WORK_TREE", "GIT_ASKPASS", "SSH_ASKPASS", "GIT_SSH_COMMAND", "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_TEMPLATE_DIR",
    "GIT_PROXY_COMMAND", "GIT_EXTERNAL_DIFF", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
];
const FORBIDDEN_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RSANDBOX_"];
const UNSUPPORTED_SCHEMA_KEYWORDS: &[&str] = &[
    "pattern", "oneOf", "anyOf", "allOf", "not", "$ref", "patternProperties", "dependencies",
    "dependentSchemas", "dependentRequired", "propertyNames", "unevaluatedProperties",
    "prefixItems", "contains", "uniqueItems", "multipleOf", "if", "then", "else",
];
const VALID_JSON_TYPES: &[&str] = &["string", "integer", "number", "boolean", "array", "object", "null"];
const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_MATERIALIZED_ARGV: usize = 1024;

#[derive(Debug, Clone)]
pub struct KeychainArgSlot {
    pub argv_index: usize,
    pub key: String,
    pub inline_prefix: Option<String>,
}

#[derive(Debug, Clone)]
pub enum ServiceControlAction {
    Start(StartServiceRequest),
    List,
    Logs { name: String, query: ServiceLogsQuery },
    Stop { name: String },
}

#[derive(Debug, Clone)]
pub enum MaterializedAction {
    Exec {
        req: ExecRequest,
        output_format: ToolOutputFormat,
        keychain_argv_slots: Vec<KeychainArgSlot>,
        keychain_env_map: BTreeMap<String, String>,
    },
    FsRead { req: FsReadRequest, multimodal: bool },
    FsWrite(FsWriteRequest),
    FsList(FsPathRequest),
    FsDelete(FsPathRequest),
    FsPatch(FsPatchRequest),
    FsGrep(FsGrepRequest),
    FsGlob(FsGlobRequest),
    SessionExec {
        kind: SessionKind,
        workdir: String,
        code: String,
        session_id: Option<String>,
        reset: bool,
        timeout_ms: Option<u64>,
        auto_attach_images: bool,
    },
    ServiceControl(ServiceControlAction),
    SandboxFork(ForkSandboxRequest),
    DbQuery(DbQueryRequest),
    DbExec(DbExecRequest),
    DbSchema(DbSchemaRequest),
}

struct ArgReader<'a>(&'a Map<String, Value>);

impl<'a> ArgReader<'a> {
    fn str_non_empty(&self, key: &str, err: &str) -> Result<String> {
        self.0.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
            .ok_or_else(|| OrchError::bad_request(err))
    }
    fn opt_str_non_empty(&self, key: &str) -> Option<String> {
        self.0.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
    }
    fn opt_str_trimmed(&self, key: &str) -> Option<String> {
        self.0.get(key).and_then(Value::as_str).filter(|s| !s.trim().is_empty()).map(str::to_string)
    }
    fn bool_or(&self, key: &str, default: bool) -> bool { self.0.get(key).and_then(Value::as_bool).unwrap_or(default) }
    fn opt_u64(&self, key: &str) -> Option<u64> { self.0.get(key).and_then(Value::as_u64) }
    fn u64_clamped(&self, key: &str, lo: u64, hi: u64) -> Option<u64> { self.opt_u64(key).map(|n| n.clamp(lo, hi)) }
}

/// Validates a `SandboxType` definition at registration time (`POST /v1/types`).
pub fn validate_sandbox_type(st: &SandboxType) -> Result<()> {
    validate_type_or_tool_ident(&st.name, "sandbox type name")?;
    ensure_bad!(!st.profile.trim().is_empty(), "sandbox type '{}' must reference a non-empty profile", st.name);
    let mut seen_tools = BTreeSet::new();
    for tool in &st.tools {
        validate_tool_spec(tool)?;
        ensure_bad!(seen_tools.insert(tool.name.clone()), "duplicate tool name '{}' in sandbox type '{}'", tool.name, st.name);
    }
    Ok(())
}

fn check_range_usize(tool: &str, field: &str, val: usize, max: usize) -> Result<()> {
    ensure_bad!(val > 0 && val <= max, "tool '{tool}' {field} ({val}) must be between 1 and {max}");
    Ok(())
}

fn check_env_key(tool: &str, kind: &str, key: &str) -> Result<()> {
    ensure_bad!(is_valid_env_key(key) && !is_forbidden_env_key(key), "tool '{tool}' forbids or rejects {kind} key '{key}'");
    Ok(())
}

fn check_sqlite_db(db_path: &str) -> Result<String> {
    Ok(validate_sqlite_db_path(db_path).map_err(|e| OrchError::bad_request(e.to_string()))?.0)
}

fn require_declared_param(tool_name: &str, props: &Map<String, Value>, param_name: &str, field: &str) -> Result<()> {
    ensure_bad!(props.contains_key(param_name), "tool '{tool_name}' {field} references undeclared parameter '{param_name}'");
    Ok(())
}

fn require_opt_param(tool_name: &str, props: &Map<String, Value>, param: Option<&str>, field: &str) -> Result<()> {
    if let Some(p) = param { require_declared_param(tool_name, props, p, field)?; }
    Ok(())
}

/// Validates a single `SandboxToolSpec` definition (name, JSON Schema structure, binding references).
pub fn validate_tool_spec(spec: &SandboxToolSpec) -> Result<()> {
    let t = &spec.name;
    validate_type_or_tool_ident(t, "tool name")?;
    ensure_bad!(!spec.description.trim().is_empty(), "tool '{t}' description cannot be empty");

    let schema_obj = spec.input_schema.as_object().ok_or_else(|| OrchError::bad_request(format!("tool '{t}' input_schema must be a JSON object")))?;
    ensure_bad!(schema_obj.get("type").and_then(Value::as_str) == Some("object"), "tool '{t}' input_schema must have \"type\": \"object\"");
    validate_schema_node(t, &spec.input_schema, "input_schema", 0)?;

    let empty_props = Map::new();
    let props = schema_obj.get("properties").and_then(Value::as_object).unwrap_or(&empty_props);
    ensure_bad!(!props.contains_key("sandbox_id"), "tool '{t}' cannot declare reserved parameter 'sandbox_id' (managed automatically by orchestrator)");

    match &spec.binding {
        ToolBinding::ExecArgv { executable, args, stdin_param, env_params, keychain_env, workdir, .. } => {
            ensure_bad!(normalize_sandbox_abs_path(executable)? != "/", "tool '{t}' executable cannot be '/'");
            let _ = normalize_sandbox_abs_path(workdir)?;
            for arg in args {
                match arg {
                    ArgSpec::Literal { value } => ensure_bad!(!value.contains('\0'), "literal arg contains NUL byte"),
                    ArgSpec::Param { name, prefix, .. } => {
                        require_declared_param(t, props, name, "binding")?;
                        ensure_bad!(!prefix.as_deref().is_some_and(|p| p.contains('\0')), "tool '{t}' param '{name}' prefix contains NUL byte");
                    }
                    ArgSpec::FlagIfTrue { name, flag } => {
                        require_declared_param(t, props, name, "binding")?;
                        ensure_bad!(!flag.trim().is_empty() && !flag.contains('\0'), "tool '{t}' flag for '{name}' cannot be empty or contain NUL");
                    }
                    ArgSpec::Keychain { key, prefix } => {
                        validate_keychain_key(key).map_err(|e| OrchError::bad_request(e.message))?;
                        ensure_bad!(!prefix.as_deref().is_some_and(|p| p.contains('\0')), "tool '{t}' keychain arg '{key}' prefix contains NUL byte");
                    }
                }
            }
            require_opt_param(t, props, stdin_param.as_deref(), "stdin_param")?;
            for (env_k, param_name) in env_params {
                check_env_key(t, "env", env_k)?;
                require_declared_param(t, props, param_name, "env_params")?;
            }
            for (env_k, kc_key) in keychain_env {
                check_env_key(t, "keychain_env", env_k)?;
                ensure_bad!(!env_params.contains_key(env_k), "tool '{t}' cannot map the same env key '{env_k}' in both env_params and keychain_env");
                validate_keychain_key(kc_key).map_err(|e| OrchError::bad_request(e.message))?;
            }
        }
        ToolBinding::FsRead { base_dir, path_template, max_bytes, .. } => {
            check_range_usize(t, "max_bytes", *max_bytes, MAX_FS_READ_BYTES)?;
            validate_confined_workspace_template(t, base_dir, path_template, props)?;
        }
        ToolBinding::FsList { base_dir, path_template, .. } | ToolBinding::FsPatch { base_dir, path_template, .. } => {
            validate_confined_workspace_template(t, base_dir, path_template, props)?;
        }
        ToolBinding::FsWrite { base_dir, path_template, content_param, append_param, encoding_param, .. } => {
            validate_confined_workspace_template(t, base_dir, path_template, props)?;
            require_declared_param(t, props, content_param, "content_param")?;
            require_opt_param(t, props, append_param.as_deref(), "append_param")?;
            require_opt_param(t, props, encoding_param.as_deref(), "encoding_param")?;
        }
        ToolBinding::FsDelete { base_dir, path_template, recursive_param, .. } => {
            validate_confined_workspace_template(t, base_dir, path_template, props)?;
            require_opt_param(t, props, recursive_param.as_deref(), "recursive_param")?;
        }
        ToolBinding::FsGrep { base_dir, max_matches, max_file_bytes } => {
            validate_workspace_base_dir(t, base_dir)?;
            check_range_usize(t, "max_matches", *max_matches, MAX_GREP_MATCHES)?;
            check_range_usize(t, "max_file_bytes", *max_file_bytes, MAX_GREP_FILE_BYTES)?;
            require_declared_param(t, props, "pattern", "fs_grep")?;
        }
        ToolBinding::FsGlob { base_dir, max_results } => {
            validate_workspace_base_dir(t, base_dir)?;
            check_range_usize(t, "max_results", *max_results, MAX_GLOB_RESULTS)?;
            require_declared_param(t, props, "pattern", "fs_glob")?;
        }
        ToolBinding::SessionExec { workdir, .. } => {
            let _ = normalize_sandbox_abs_path(workdir)?;
            ensure_bad!(props.contains_key("code") || props.contains_key("command"), "tool '{t}' session_exec must declare 'code' or 'command' parameter");
        }
        ToolBinding::ServiceControl { workdir, allowed_executables } => {
            let _ = normalize_sandbox_abs_path(workdir)?;
            for exe in allowed_executables {
                ensure_bad!(normalize_sandbox_abs_path(exe)? != "/", "tool '{t}' allowed_executables cannot contain '/'");
            }
            require_declared_param(t, props, "action", "service_control")?;
        }
        ToolBinding::SandboxFork { .. } => {}
        ToolBinding::SqliteQuery { db_path, sql, sql_param, params_param, max_rows, .. } => {
            check_sqlite_db(db_path)?;
            ensure_bad!(*max_rows > 0, "tool '{t}' max_rows must be > 0");
            ensure_bad!(non_empty_trimmed(sql.as_deref()).is_some() || sql_param.is_some(), "tool '{t}' sqlite_query must specify either static 'sql' or 'sql_param'");
            require_opt_param(t, props, sql_param.as_deref(), "sql_param")?;
            require_opt_param(t, props, params_param.as_deref(), "params_param")?;
        }
        ToolBinding::SqliteExec { db_path, sql, sql_param, params_param, statements_param, .. } => {
            check_sqlite_db(db_path)?;
            ensure_bad!(
                non_empty_trimmed(sql.as_deref()).is_some() || sql_param.is_some() || statements_param.is_some(),
                "tool '{t}' sqlite_exec must specify 'sql', 'sql_param', or 'statements_param'"
            );
            require_opt_param(t, props, sql_param.as_deref(), "sql_param")?;
            require_opt_param(t, props, params_param.as_deref(), "params_param")?;
            require_opt_param(t, props, statements_param.as_deref(), "statements_param")?;
        }
        ToolBinding::SqliteSchema { db_path } => { check_sqlite_db(db_path)?; }
    }
    Ok(())
}

fn validate_schema_node(tool_name: &str, node: &Value, path: &str, depth: usize) -> Result<()> {
    ensure_bad!(depth <= MAX_SCHEMA_DEPTH, "tool '{tool_name}' {path} exceeds maximum schema nesting depth ({MAX_SCHEMA_DEPTH})");
    let obj = node.as_object().ok_or_else(|| OrchError::bad_request(format!("tool '{tool_name}' {path} must be a JSON object")))?;

    for &kw in UNSUPPORTED_SCHEMA_KEYWORDS {
        ensure_bad!(!obj.contains_key(kw), "tool '{tool_name}' {path} uses unsupported JSON Schema keyword '{kw}'");
    }
    if let Some(t) = obj.get("type") {
        match t {
            Value::String(s) => ensure_bad!(VALID_JSON_TYPES.contains(&s.as_str()), "tool '{tool_name}' {path}.type has unknown type '{s}'"),
            Value::Array(arr) if !arr.is_empty() => {
                for item in arr {
                    let s = item.as_str().ok_or_else(|| OrchError::bad_request(format!("tool '{tool_name}' {path}.type array entries must be strings")))?;
                    ensure_bad!(VALID_JSON_TYPES.contains(&s), "tool '{tool_name}' {path}.type has unknown type '{s}'");
                }
            }
            _ => return Err(OrchError::bad_request(format!("tool '{tool_name}' {path}.type must be a valid JSON Schema type string or non-empty array"))),
        }
    }

    ensure_bad!(!obj.get("additionalProperties").is_some_and(|v| !v.is_boolean()), "tool '{tool_name}' {path}.additionalProperties must be a boolean");
    ensure_bad!(!obj.get("enum").is_some_and(|v| v.as_array().is_none_or(Vec::is_empty)), "tool '{tool_name}' {path}.enum must be a non-empty array");
    for kw in ["minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"] {
        ensure_bad!(!obj.get(kw).is_some_and(|v| v.as_u64().is_none()), "tool '{tool_name}' {path}.{kw} must be a non-negative integer");
    }
    for kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        ensure_bad!(!obj.get(kw).is_some_and(|v| !v.as_f64().is_some_and(f64::is_finite)), "tool '{tool_name}' {path}.{kw} must be a finite number");
    }

    let props_opt = match obj.get("properties") {
        None => None,
        Some(v) => {
            let pm = v.as_object().ok_or_else(|| OrchError::bad_request(format!("tool '{tool_name}' {path}.properties must be a JSON object")))?;
            for (k, sub) in pm { validate_schema_node(tool_name, sub, &format!("{path}.properties.{k}"), depth + 1)?; }
            Some(pm)
        }
    };
    if let Some(req_arr) = obj.get("required") {
        let arr = req_arr.as_array().ok_or_else(|| OrchError::bad_request(format!("tool '{tool_name}' {path}.required must be an array of strings")))?;
        for r in arr {
            let rk = r.as_str().ok_or_else(|| OrchError::bad_request(format!("tool '{tool_name}' {path}.required entries must be strings")))?;
            ensure_bad!(!props_opt.map_or(depth == 0, |pm| !pm.contains_key(rk)), "tool '{tool_name}' {path}.required references undeclared property '{rk}'");
        }
    }
    if let Some(items) = obj.get("items") {
        validate_schema_node(tool_name, items, &format!("{path}.items"), depth + 1)?;
    }
    Ok(())
}

fn resolve_sql_params(args: &Map<String, Value>, params_param: Option<&str>, has_static_sql: bool) -> Value {
    if let Some(pp) = params_param { args.get(pp).cloned().unwrap_or(Value::Null) }
    else if has_static_sql && !args.is_empty() { Value::Object(args.clone()) }
    else { Value::Null }
}

fn render_file_path(base_dir: &str, template: &str, args: &Map<String, Value>, allow_subpaths: bool) -> Result<String> {
    render_confined_path_opts(base_dir, template, args, allow_subpaths, false, true)
}

/// Validates runtime JSON arguments strictly against `spec.input_schema` (with `additionalProperties`
/// defaulting to `false`) and materializes an injection-safe orchestrator action.
pub fn validate_and_materialize(spec: &SandboxToolSpec, raw_args: &Value) -> Result<MaterializedAction> {
    let empty_map = Map::new();
    let args_obj: &Map<String, Value> = match raw_args {
        Value::Null => &empty_map,
        Value::Object(m) => m,
        _ => return Err(OrchError::bad_request("tool arguments must be a JSON object")),
    };

    validate_object_against_schema(&spec.input_schema, args_obj, &SchemaPath::Root("$"))?;
    let r = ArgReader(args_obj);

    match &spec.binding {
        ToolBinding::ExecArgv { executable, args, stdin_param, env_params, keychain_env, workdir, timeout_ms, output_format } => {
            let (mut argv, mut keychain_argv_slots) = (vec![normalize_sandbox_abs_path(executable)?], Vec::new());
            for arg_spec in args {
                match arg_spec {
                    ArgSpec::Literal { value } => push_bounded_arg(&mut argv, None, value.clone())?,
                    ArgSpec::Param { name, prefix, omit_if_empty } => {
                        let Some(val) = args_obj.get(name) else { continue };
                        let push_scalar = |argv: &mut Vec<String>, item: &Value| -> Result<()> {
                            let s = scalar_to_arg_string(item)?;
                            if *omit_if_empty && s.is_empty() { return Ok(()); }
                            push_bounded_arg(argv, prefix.as_deref(), s)
                        };
                        match val {
                            Value::Null => {}
                            Value::Array(items) => { for item in items { push_scalar(&mut argv, item)?; } }
                            other => push_scalar(&mut argv, other)?,
                        }
                    }
                    ArgSpec::FlagIfTrue { name, flag } => {
                        if r.bool_or(name, false) { push_bounded_arg(&mut argv, None, flag.clone())?; }
                    }
                    ArgSpec::Keychain { key, prefix } => {
                        let inline_prefix = match prefix.as_deref() {
                            Some(p) if p.ends_with('=') => Some(p.to_string()),
                            Some(p) => { push_bounded_arg(&mut argv, None, p.to_string())?; None }
                            None => None,
                        };
                        let argv_index = argv.len();
                        push_bounded_arg(&mut argv, None, String::new())?;
                        keychain_argv_slots.push(KeychainArgSlot { argv_index, key: key.clone(), inline_prefix });
                    }
                }
            }
            let stdin = stdin_param.as_deref().and_then(|sp| match args_obj.get(sp) {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Null) | None => None,
                Some(other) => Some(other.to_string()),
            });
            let mut env = BTreeMap::new();
            for (env_k, param_name) in env_params {
                if let Some(val) = args_obj.get(param_name) && !val.is_null() {
                    env.insert(env_k.clone(), scalar_to_arg_string(val)?);
                }
            }
            Ok(MaterializedAction::Exec {
                req: ExecRequest {
                    keychain_keys: None, command: argv, workdir: normalize_sandbox_abs_path(workdir)?,
                    env, stdin, timeout_ms: *timeout_ms, max_output_bytes: None, auto_wake: true, extra_mounts: Vec::new(),
                },
                output_format: *output_format, keychain_argv_slots, keychain_env_map: keychain_env.clone(),
            })
        }
        ToolBinding::FsRead { base_dir, path_template, max_bytes, allow_subpaths, multimodal } => Ok(MaterializedAction::FsRead {
            req: FsReadRequest { path: render_file_path(base_dir, path_template, args_obj, *allow_subpaths)?, max_bytes: *max_bytes, auto_wake: true },
            multimodal: *multimodal,
        }),
        ToolBinding::FsWrite { base_dir, path_template, content_param, append, append_param, encoding_param, allow_subpaths } => {
            let path = render_file_path(base_dir, path_template, args_obj, *allow_subpaths)?;
            let content = match args_obj.get(content_param) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => return Err(OrchError::bad_request(format!("missing required non-null content parameter '{content_param}'"))),
                Some(other) => other.to_string(),
            };
            let eff_append = append_param.as_deref().map_or(*append, |ap| r.bool_or(ap, *append));
            let encoding = match encoding_param.as_deref().and_then(|ep| args_obj.get(ep).map(|v| (ep, v))) {
                None | Some((_, Value::Null)) => FsContentEncoding::Utf8,
                Some((_, Value::String(s))) => match s.to_ascii_lowercase().as_str() {
                    "utf-8" | "utf8" => FsContentEncoding::Utf8,
                    "base64" => FsContentEncoding::Base64,
                    other => return Err(OrchError::bad_request(format!("invalid encoding '{other}' (expected 'utf-8' or 'base64')"))),
                },
                Some((ep, _)) => return Err(OrchError::bad_request(format!("encoding parameter '{ep}' must be a string"))),
            };
            Ok(MaterializedAction::FsWrite(FsWriteRequest { path, content, encoding, append: eff_append, create_new: false, auto_wake: true }))
        }
        ToolBinding::FsList { base_dir, path_template, allow_subpaths } => Ok(MaterializedAction::FsList(FsPathRequest {
            path: render_confined_path_opts(base_dir, path_template, args_obj, *allow_subpaths, *allow_subpaths, false)?,
            recursive: false, auto_wake: true,
        })),
        ToolBinding::FsDelete { base_dir, path_template, recursive, recursive_param, allow_subpaths } => Ok(MaterializedAction::FsDelete(FsPathRequest {
            path: render_file_path(base_dir, path_template, args_obj, *allow_subpaths)?,
            recursive: recursive_param.as_deref().map_or(*recursive, |rp| r.bool_or(rp, *recursive)),
            auto_wake: true,
        })),
        ToolBinding::FsPatch { base_dir, path_template, allow_subpaths } => {
            let path = render_file_path(base_dir, path_template, args_obj, *allow_subpaths)?;
            let mode = args_obj.get("mode").and_then(Value::as_str).unwrap_or_else(|| if args_obj.contains_key("diff") { "unified_diff" } else { "search_replace" });
            let spec = match mode {
                "search_replace" => {
                    let raw = args_obj.get("edits").ok_or_else(|| OrchError::bad_request("fs_patch with mode='search_replace' requires non-empty 'edits'"))?;
                    let edits: Vec<SearchReplaceEdit> = Vec::deserialize(raw).map_err(|e| OrchError::bad_request(format!("invalid 'edits': {e}")))?;
                    ensure_bad!(!edits.is_empty(), "fs_patch 'edits' array cannot be empty");
                    FsPatchSpec::SearchReplace { edits }
                }
                "unified_diff" => FsPatchSpec::UnifiedDiff { diff: r.str_non_empty("diff", "fs_patch with mode='unified_diff' requires non-empty 'diff'")? },
                other => return Err(OrchError::bad_request(format!("invalid fs_patch mode '{other}' (expected 'search_replace' or 'unified_diff')"))),
            };
            Ok(MaterializedAction::FsPatch(FsPatchRequest { path, spec, dry_run: r.bool_or("dry_run", false), auto_wake: true }))
        }
        ToolBinding::FsGrep { base_dir, max_matches, max_file_bytes } => Ok(MaterializedAction::FsGrep(FsGrepRequest {
            pattern: r.str_non_empty("pattern", "fs_grep requires non-empty string 'pattern'")?,
            fixed_strings: r.bool_or("fixed_strings", false),
            case_insensitive: r.bool_or("case_insensitive", false),
            base_path: Some(resolve_confined_subpath(base_dir, args_obj.get("base_path").and_then(Value::as_str))?),
            glob: r.opt_str_non_empty("glob"),
            context_before: r.opt_u64("context_before").unwrap_or(0).min(MAX_GREP_CONTEXT_LINES as u64) as usize,
            context_after: r.opt_u64("context_after").unwrap_or(0).min(MAX_GREP_CONTEXT_LINES as u64) as usize,
            max_matches: r.u64_clamped("max_matches", 1, *max_matches as u64).map_or(*max_matches, |n| n as usize),
            max_file_bytes: *max_file_bytes, auto_wake: true,
        })),
        ToolBinding::FsGlob { base_dir, max_results } => Ok(MaterializedAction::FsGlob(FsGlobRequest {
            pattern: r.str_non_empty("pattern", "fs_glob requires non-empty string 'pattern'")?,
            base_path: Some(resolve_confined_subpath(base_dir, args_obj.get("base_path").and_then(Value::as_str))?),
            include_dirs: r.bool_or("include_dirs", false),
            max_results: r.u64_clamped("max_results", 1, *max_results as u64).map_or(*max_results, |n| n as usize),
            auto_wake: true,
        })),
        ToolBinding::SessionExec { session_kind, workdir, timeout_ms, auto_attach_images } => {
            let code = args_obj.get("code").or_else(|| args_obj.get("command")).and_then(Value::as_str).filter(|s| !s.is_empty())
                .ok_or_else(|| OrchError::bad_request("session_exec requires non-empty string 'code' or 'command'"))?.to_string();
            let cap = timeout_ms.unwrap_or(300_000).max(1_000);
            Ok(MaterializedAction::SessionExec {
                kind: *session_kind, workdir: normalize_sandbox_abs_path(workdir)?, code,
                session_id: r.opt_str_trimmed("session_id"), reset: r.bool_or("reset", false),
                timeout_ms: r.u64_clamped("timeout_ms", 100, cap).or(*timeout_ms),
                auto_attach_images: r.bool_or("auto_attach_images", *auto_attach_images),
            })
        }
        ToolBinding::ServiceControl { workdir, allowed_executables } => {
            let action = args_obj.get("action").and_then(Value::as_str).ok_or_else(|| OrchError::bad_request("service_control requires string 'action'"))?;
            let svc_action = match action {
                "list" => ServiceControlAction::List,
                "start" => {
                    let name = r.str_non_empty("name", "service_control action='start' requires non-empty 'name'")?;
                    let raw_cmd = args_obj.get("command").and_then(Value::as_array).filter(|a| !a.is_empty())
                        .ok_or_else(|| OrchError::bad_request("service_control action='start' requires non-empty 'command' array"))?;
                    let command: Vec<String> = raw_cmd.iter().map(scalar_to_arg_string).collect::<Result<_>>()?;
                    if !allowed_executables.is_empty() {
                        let norm_exe = normalize_sandbox_abs_path(&command[0])?;
                        if !allowed_executables.iter().filter_map(|e| normalize_sandbox_abs_path(e).ok()).any(|a| a == norm_exe) {
                            return Err(OrchError::forbidden(format!("executable '{}' is not in allowed_executables for this tool", command[0])));
                        }
                    }
                    let svc_workdir = normalize_sandbox_abs_path(r.opt_str_trimmed("workdir").as_deref().unwrap_or(workdir))?;
                    let mut env = BTreeMap::new();
                    if let Some(env_obj) = args_obj.get("env").and_then(Value::as_object) {
                        for (k, v) in env_obj {
                            ensure_bad!(is_valid_env_key(k) && !is_forbidden_env_key(k), "forbidden or invalid service env key '{k}'");
                            env.insert(k.clone(), scalar_to_arg_string(v)?);
                        }
                    }
                    ServiceControlAction::Start(StartServiceRequest {
                        name, command, workdir: svc_workdir, env, keychain_keys: Some(Vec::new()),
                        ready_regex: r.opt_str_non_empty("ready_regex"),
                        wait_ready_ms: r.u64_clamped("wait_ready_ms", 100, 30_000), auto_wake: true,
                    })
                }
                "logs" => ServiceControlAction::Logs {
                    name: r.str_non_empty("name", "service_control action='logs' requires non-empty 'name'")?,
                    query: ServiceLogsQuery { tail: r.u64_clamped("tail", 1, 2000).map(|n| n as usize), since_seq: r.opt_u64("since_seq"), auto_wake: true },
                },
                "stop" => ServiceControlAction::Stop { name: r.str_non_empty("name", "service_control action='stop' requires non-empty 'name'")? },
                other => return Err(OrchError::bad_request(format!("invalid service_control action '{other}' (expected start|list|logs|stop)"))),
            };
            Ok(MaterializedAction::ServiceControl(svc_action))
        }
        ToolBinding::SandboxFork { allow_copy_keychain } => {
            let copy_keychain = r.bool_or("copy_keychain", false);
            if copy_keychain && !*allow_copy_keychain {
                return Err(OrchError::forbidden("copy_keychain is disabled by this SandboxFork tool binding"));
            }
            Ok(MaterializedAction::SandboxFork(ForkSandboxRequest {
                name: r.opt_str_trimmed("name"), from_snapshot: r.opt_str_trimmed("from_snapshot"),
                profile: None, sandbox_type: None, start: r.bool_or("start", true), copy_keychain,
                mounts: None, env: BTreeMap::new(), idle_ttl_secs: None, node_selector: BTreeMap::new(), require_linux_exec: false,
            }))
        }
        ToolBinding::SqliteQuery { db_path, sql, sql_param, params_param, max_rows, timeout_ms } => {
            let norm_db = check_sqlite_db(db_path)?;
            let static_sql = non_empty_trimmed(sql.as_deref());
            let resolved_sql = match (static_sql, sql_param.as_deref()) {
                (Some(fixed), _) => fixed.to_string(),
                (None, Some(sp)) => r.opt_str_trimmed(sp).ok_or_else(|| OrchError::bad_request(format!("missing required non-empty SQL string parameter '{sp}'")))?,
                (None, None) => return Err(OrchError::bad_request("sqlite_query missing SQL")),
            };
            Ok(MaterializedAction::DbQuery(DbQueryRequest {
                db_path: norm_db, sql: resolved_sql,
                params: resolve_sql_params(args_obj, params_param.as_deref(), static_sql.is_some()),
                max_rows: *max_rows, timeout_ms: *timeout_ms, auto_wake: true,
            }))
        }
        ToolBinding::SqliteExec { db_path, sql, sql_param, params_param, statements_param, timeout_ms } => {
            let norm_db = check_sqlite_db(db_path)?;
            let statements: Vec<SqliteStatementInput> = match statements_param.as_deref().and_then(|stp| args_obj.get(stp).map(|v| (stp, v))) {
                Some((stp, raw)) if !raw.is_null() => Vec::deserialize(raw).map_err(|e| OrchError::bad_request(format!("invalid '{stp}' statements array: {e}")))?,
                _ => Vec::new(),
            };
            let static_sql = non_empty_trimmed(sql.as_deref());
            let resolved_sql = match (static_sql, sql_param.as_deref()) {
                (Some(fixed), _) => Some(fixed.to_string()),
                (None, Some(sp)) => match args_obj.get(sp) {
                    Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(_) => return Err(OrchError::bad_request(format!("SQL parameter '{sp}' must be a string"))),
                },
                (None, None) => None,
            };
            ensure_bad!(!statements.is_empty() || resolved_sql.is_some(), "sqlite_exec requires either 'sql' or non-empty 'statements'");
            Ok(MaterializedAction::DbExec(DbExecRequest {
                db_path: norm_db, sql: resolved_sql,
                params: resolve_sql_params(args_obj, params_param.as_deref(), static_sql.is_some()),
                statements, timeout_ms: *timeout_ms, auto_wake: true,
            }))
        }
        ToolBinding::SqliteSchema { db_path } => Ok(MaterializedAction::DbSchema(DbSchemaRequest { db_path: check_sqlite_db(db_path)?, auto_wake: true })),
    }
}

/// Builds the exported MCP tool `inputSchema`, optionally injecting a required `sandbox_id`
/// property for `Stateful` tools exposed on the global `/mcp` endpoint.
pub fn exported_input_schema(base_schema: &Value, inject_sandbox_id: bool) -> Value {
    let mut cloned = base_schema.clone();
    if inject_sandbox_id && let Some(obj) = cloned.as_object_mut() {
        if let Some(pm) = obj.entry("properties").or_insert_with(|| Value::Object(Map::new())).as_object_mut() {
            pm.insert("sandbox_id".into(), serde_json::json!({
                "type": "string",
                "description": "Target sandbox ID or name of this SandboxType managed by the orchestrator"
            }));
        }
        if let Some(arr) = obj.entry("required").or_insert_with(|| Value::Array(Vec::new())).as_array_mut()
            && !arr.iter().any(|v| v.as_str() == Some("sandbox_id"))
        {
            arr.push(Value::String("sandbox_id".into()));
        }
    }
    cloned
}

fn annotations(ro: bool, destr: bool, idemp: bool) -> Value {
    serde_json::json!({ "readOnlyHint": ro, "destructiveHint": destr, "idempotentHint": idemp, "openWorldHint": false })
}

/// Derives standard MCP tool `annotations` from the declarative `ToolBinding`.
pub fn tool_annotations(binding: &ToolBinding) -> Value {
    match binding {
        ToolBinding::FsRead { .. } | ToolBinding::FsList { .. } | ToolBinding::FsGrep { .. }
        | ToolBinding::FsGlob { .. } | ToolBinding::SqliteQuery { .. } | ToolBinding::SqliteSchema { .. } => annotations(true, false, true),
        ToolBinding::FsWrite { append, append_param, .. } => annotations(false, false, !append && append_param.is_none()),
        ToolBinding::FsPatch { .. } | ToolBinding::SandboxFork { .. } => annotations(false, false, false),
        ToolBinding::FsDelete { .. } | ToolBinding::SqliteExec { .. } => annotations(false, true, false),
        ToolBinding::ExecArgv { .. } | ToolBinding::SessionExec { .. } | ToolBinding::ServiceControl { .. } => {
            serde_json::json!({ "readOnlyHint": false, "openWorldHint": false })
        }
    }
}

fn validate_workspace_base_dir(tool_name: &str, base_dir: &str) -> Result<String> {
    let norm_base = normalize_sandbox_abs_path(base_dir)?;
    ensure_bad!(norm_base == "/workspace" || norm_base.starts_with("/workspace/"), "tool '{tool_name}' base_dir '{base_dir}' must be '/workspace' or beneath '/workspace/'");
    Ok(norm_base)
}

fn resolve_confined_subpath(base_dir: &str, user_subpath: Option<&str>) -> Result<String> {
    let norm_base = normalize_sandbox_abs_path(base_dir)?;
    let Some(raw) = non_empty_trimmed(user_subpath) else { return Ok(norm_base) };
    ensure_bad!(!raw.contains(['\0', '\\']) && !raw.split('/').any(|seg| seg == ".."), "base_path '{raw}' contains forbidden traversal or control characters");
    let candidate = if raw.starts_with('/') { normalize_sandbox_abs_path(raw)? } else { normalize_sandbox_abs_path(&format!("{norm_base}/{raw}"))? };
    ensure_bad!(candidate == norm_base || candidate.starts_with(&format!("{norm_base}/")), "base_path '{raw}' escapes confined base_dir '{norm_base}'");
    Ok(candidate)
}

fn non_empty_trimmed(s: Option<&str>) -> Option<&str> { s.map(str::trim).filter(|t| !t.is_empty()) }

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    FORBIDDEN_ENV_PREFIXES.iter().any(|p| upper.starts_with(p)) || FORBIDDEN_ENV_KEYS.iter().any(|&f| upper == f)
}

fn validate_type_or_tool_ident(name: &str, label: &str) -> Result<()> {
    ensure_bad!(
        !name.is_empty() && name.len() <= 64 && !name.contains("__")
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "invalid {label} '{name}': must be 1..64 ASCII alphanumeric, '-' or '_', and cannot contain '__'"
    );
    Ok(())
}

fn validate_confined_workspace_template(tool_name: &str, base_dir: &str, template: &str, props: &Map<String, Value>) -> Result<()> {
    let norm_base = validate_workspace_base_dir(tool_name, base_dir)?;
    ensure_bad!(!template.contains(['\0', '\\']), "tool '{tool_name}' path_template '{template}' contains forbidden control/backslash characters");
    ensure_bad!(!template.split('/').any(|seg| seg == ".."), "tool '{tool_name}' path_template '{template}' cannot contain '..' segments");
    let mut dummy_args = Map::new();
    for placeholder in extract_placeholders(template)? {
        require_declared_param(tool_name, props, &placeholder, "path_template")?;
        dummy_args.insert(placeholder, Value::String("sample_segment".to_string()));
    }
    render_confined_path_opts(&norm_base, template, &dummy_args, false, false, false).map_err(|e| OrchError::bad_request(e.message))?;
    Ok(())
}

fn extract_placeholders(template: &str) -> Result<Vec<String>> {
    let (mut out, mut rest) = (Vec::new(), template);
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| OrchError::bad_request(format!("unclosed '{{{{' placeholder in template '{template}'")))?;
        let key = after[..end].trim();
        ensure_bad!(!key.is_empty(), "empty placeholder in template '{template}'");
        out.push(key.to_string());
        rest = &after[end + 2..];
    }
    Ok(out)
}

fn render_confined_path_opts(
    base_dir: &str, template: &str, args: &Map<String, Value>,
    allow_subpaths: bool, allow_empty_to_base: bool, forbid_base_exact: bool,
) -> Result<String> {
    let norm_base = normalize_sandbox_abs_path(base_dir)?;
    let (mut rendered, mut rest) = (String::with_capacity(template.len() + 32), template);
    while let Some(start) = rest.find("{{") {
        rendered.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| OrchError::bad_request(format!("unclosed placeholder in '{template}'")))?;
        let key = after[..end].trim();
        let seg = match args.get(key) {
            None | Some(Value::Null) if allow_empty_to_base => String::new(),
            Some(val) => scalar_to_arg_string(val)?,
            None => return Err(OrchError::bad_request(format!("missing required path parameter '{key}'"))),
        };
        if allow_subpaths {
            rendered.push_str(&sanitize_confined_subpath(&norm_base, key, &seg, allow_empty_to_base)?);
        } else {
            if seg.is_empty() || seg == "." || seg == ".." || seg.contains(['/', '\\', '\0']) {
                return Err(OrchError::forbidden(format!("unsafe path parameter '{key}' value '{seg}' (path traversal or separator rejected)")));
            }
            rendered.push_str(&seg);
        }
        rest = &after[end + 2..];
    }
    rendered.push_str(rest);

    let norm_final = normalize_sandbox_abs_path(&rendered)?;
    if norm_final != norm_base && !norm_final.starts_with(&format!("{norm_base}/")) {
        return Err(OrchError::forbidden(format!("resolved path '{norm_final}' escapes tool base_dir '{norm_base}'")));
    }
    if forbid_base_exact && norm_final == norm_base {
        return Err(OrchError::forbidden(format!("path must target an entry beneath '{norm_base}', not '{norm_base}' itself")));
    }
    Ok(norm_final)
}

fn sanitize_confined_subpath(norm_base: &str, key: &str, raw: &str, allow_empty: bool) -> Result<String> {
    if raw.contains(['\0', '\\']) {
        return Err(OrchError::forbidden(format!("unsafe path parameter '{key}': NUL or backslash denied")));
    }
    let trimmed = raw.trim();
    let base_slash = format!("{norm_base}/");
    let stripped = if trimmed == norm_base || trimmed == base_slash { "" }
        else if let Some(rest) = trimmed.strip_prefix(&base_slash) { rest }
        else if trimmed.starts_with('/') { return Err(OrchError::forbidden(format!("absolute path '{trimmed}' escapes base_dir '{norm_base}'"))); }
        else { trimmed };

    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." { continue; }
        if seg == ".." { return Err(OrchError::forbidden(format!("path traversal '..' denied in parameter '{key}'"))); }
        parts.push(seg);
    }
    ensure_bad!(!parts.is_empty() || allow_empty, "path parameter '{key}' cannot be empty");
    Ok(parts.join("/"))
}

fn push_bounded_arg(argv: &mut Vec<String>, prefix: Option<&str>, value: String) -> Result<()> {
    let added = usize::from(prefix.is_some_and(|p| !p.ends_with('='))) + 1;
    ensure_bad!(argv.len().saturating_add(added) <= MAX_MATERIALIZED_ARGV, "materialized command exceeds maximum argument count ({MAX_MATERIALIZED_ARGV})");
    match prefix {
        Some(p) if p.ends_with('=') => argv.push(format!("{p}{value}")),
        Some(p) => { argv.push(p.to_string()); argv.push(value); }
        None => argv.push(value),
    }
    Ok(())
}

fn scalar_to_arg_string(v: &Value) -> Result<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return Err(OrchError::bad_request("parameter value must be a scalar string, number, or boolean")),
    };
    ensure_bad!(!s.contains('\0'), "parameter value cannot contain NUL byte");
    Ok(s)
}

/// Zero-allocation stack-linked JSON path formatted lazily ONLY when returning a validation error.
enum SchemaPath<'a> { Root(&'a str), Field(&'a SchemaPath<'a>, &'a str), Index(&'a SchemaPath<'a>, usize) }

impl std::fmt::Display for SchemaPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchemaPath::Root(r) => f.write_str(r),
            SchemaPath::Field(parent, k) => write!(f, "{parent}.{k}"),
            SchemaPath::Index(parent, idx) => write!(f, "{parent}[{idx}]"),
        }
    }
}

fn reject_nul_map(map: &Map<String, Value>, path: &SchemaPath<'_>) -> Result<()> {
    for (k, v) in map {
        ensure_bad!(!k.contains('\0'), "parameter key under '{path}' cannot contain NUL byte");
        reject_nul_recursive(v, &SchemaPath::Field(path, k))?;
    }
    Ok(())
}

fn reject_nul_recursive(val: &Value, path: &SchemaPath<'_>) -> Result<()> {
    match val {
        Value::String(s) => ensure_bad!(!s.contains('\0'), "parameter '{path}' cannot contain NUL byte"),
        Value::Array(items) => { for (i, e) in items.iter().enumerate() { reject_nul_recursive(e, &SchemaPath::Index(path, i))?; } }
        Value::Object(map) => reject_nul_map(map, path)?,
        _ => {}
    }
    Ok(())
}

fn check_count_bounds(len: usize, s_obj: &Map<String, Value>, min_kw: &str, max_kw: &str, noun: &str, path: &SchemaPath<'_>) -> Result<()> {
    if let Some(min_n) = s_obj.get(min_kw).and_then(Value::as_u64) {
        ensure_bad!((len as u64) >= min_n, "parameter '{path}' must have at least {min_n} {noun}");
    }
    if let Some(max_n) = s_obj.get(max_kw).and_then(Value::as_u64) {
        ensure_bad!((len as u64) <= max_n, "parameter '{path}' cannot exceed {max_n} {noun}");
    }
    Ok(())
}

fn validate_object_against_schema(schema: &Value, obj: &Map<String, Value>, path: &SchemaPath<'_>) -> Result<()> {
    let Some(s_obj) = schema.as_object() else { return reject_nul_map(obj, path) };
    let props = s_obj.get("properties").and_then(Value::as_object);
    check_count_bounds(obj.len(), s_obj, "minProperties", "maxProperties", "properties", path)?;
    if let Some(req_arr) = s_obj.get("required").and_then(Value::as_array) {
        for rk in req_arr.iter().filter_map(Value::as_str) {
            ensure_bad!(obj.contains_key(rk), "missing required parameter '{path}.{rk}'");
        }
    }
    // Default `additionalProperties` to `false` for security unless explicitly set to `true`
    let allow_additional = s_obj.get("additionalProperties").and_then(Value::as_bool).unwrap_or(false);
    for (k, v) in obj {
        ensure_bad!(!k.contains('\0'), "parameter key under '{path}' cannot contain NUL byte");
        let child = SchemaPath::Field(path, k);
        if let Some(p_schema) = props.and_then(|p| p.get(k)) {
            validate_value_against_schema(p_schema, v, &child)?;
        } else if !allow_additional {
            return Err(OrchError::bad_request(format!("unexpected parameter '{child}' not declared in tool schema")));
        } else {
            reject_nul_recursive(v, &child)?;
        }
    }
    Ok(())
}

fn value_matches_json_type(val: &Value, expected: &str) -> bool {
    match expected {
        "string" => val.is_string(), "integer" => val.is_i64() || val.is_u64(), "number" => val.as_f64().is_some(),
        "boolean" => val.is_boolean(), "array" => val.is_array(), "object" => val.is_object(), "null" => val.is_null(),
        _ => false,
    }
}

fn json_number_as_i128(n: &serde_json::Number) -> Option<i128> {
    n.as_i64().map(i128::from).or_else(|| n.as_u64().map(i128::from))
}

fn check_numeric_bounds(num: &serde_json::Number, s_obj: &Map<String, Value>, path: &SchemaPath<'_>) -> Result<()> {
    const BOUNDS: [(&str, bool, bool, &str); 4] = [
        ("minimum", true, false, ">="), ("exclusiveMinimum", true, true, ">"),
        ("maximum", false, false, "<="), ("exclusiveMaximum", false, true, "<"),
    ];
    for &(kw, is_min, exclusive, op) in &BOUNDS {
        let Some(bound) = s_obj.get(kw) else { continue };
        let cmp_fail = |ord: std::cmp::Ordering| match (is_min, exclusive) {
            (true, false) => ord.is_lt(), (true, true) => ord.is_le(),
            (false, false) => ord.is_gt(), (false, true) => ord.is_ge(),
        };
        let failed = if let (Some(n), Some(bi)) = (json_number_as_i128(num), bound.as_number().and_then(json_number_as_i128)) {
            cmp_fail(n.cmp(&bi))
        } else if let (Some(nf), Some(bf)) = (num.as_f64(), bound.as_f64()) {
            nf.partial_cmp(&bf).is_some_and(cmp_fail)
        } else {
            false
        };
        ensure_bad!(!failed, "parameter '{path}' must be {op} {bound}");
    }
    Ok(())
}

fn validate_value_against_schema(schema: &Value, val: &Value, path: &SchemaPath<'_>) -> Result<()> {
    let Some(s_obj) = schema.as_object() else { return reject_nul_recursive(val, path) };
    if let Some(cv) = s_obj.get("const") { ensure_bad!(val == cv, "parameter '{path}' must equal {cv}"); }
    if let Some(ev) = s_obj.get("enum").and_then(Value::as_array) { ensure_bad!(ev.contains(val), "parameter '{path}' value {val} is not in allowed enum set"); }
    match s_obj.get("type") {
        Some(Value::String(exp)) => ensure_bad!(value_matches_json_type(val, exp), "parameter '{path}' must be of type '{exp}'"),
        Some(t @ Value::Array(allowed)) => ensure_bad!(allowed.iter().filter_map(Value::as_str).any(|ty| value_matches_json_type(val, ty)), "parameter '{path}' does not match allowed types {t}"),
        _ => {}
    }

    match val {
        Value::String(s) => {
            ensure_bad!(!s.contains('\0'), "parameter '{path}' cannot contain NUL byte");
            let (min_len, max_len) = (s_obj.get("minLength").and_then(Value::as_u64), s_obj.get("maxLength").and_then(Value::as_u64));
            if min_len.is_some() || max_len.is_some() {
                let byte_len = s.len() as u64;
                // O(1) fast paths avoiding O(N) UTF-8 char scan on large payloads (`byte_len <= max_len` => `char_len <= max_len`).
                if let Some(min_l) = min_len { ensure_bad!(!((min_l == 1 && s.is_empty()) || (min_l > 1 && byte_len < min_l)), "parameter '{path}' length must be >= {min_l}"); }
                if min_len.is_some_and(|m| m > 1 && byte_len >= m) || max_len.is_some_and(|m| byte_len > m) {
                    let char_len = s.chars().count() as u64;
                    if let Some(min_l) = min_len { ensure_bad!(char_len >= min_l, "parameter '{path}' length must be >= {min_l}"); }
                    if let Some(max_l) = max_len { ensure_bad!(char_len <= max_l, "parameter '{path}' length must be <= {max_l}"); }
                }
            }
        }
        Value::Number(num) => check_numeric_bounds(num, s_obj, path)?,
        Value::Array(arr) => {
            check_count_bounds(arr.len(), s_obj, "minItems", "maxItems", "items", path)?;
            for (idx, elem) in arr.iter().enumerate() {
                let child = SchemaPath::Index(path, idx);
                if let Some(item_schema) = s_obj.get("items") { validate_value_against_schema(item_schema, elem, &child)?; }
                else { reject_nul_recursive(elem, &child)?; }
            }
        }
        Value::Object(m) => {
            let is_object_schema = ["properties", "required", "additionalProperties", "minProperties", "maxProperties"].iter().any(|k| s_obj.contains_key(*k))
                || s_obj.get("type").is_some_and(|t| match t {
                    Value::String(s) => s == "object",
                    Value::Array(a) => a.iter().any(|x| x.as_str() == Some("object")),
                    _ => false,
                });
            if is_object_schema { validate_object_against_schema(schema, m, path)?; }
            else { reject_nul_recursive(val, path)?; }
        }
        Value::Bool(_) | Value::Null => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn mk_tool(name: &str, input_schema: Value, binding: ToolBinding) -> SandboxToolSpec {
        SandboxToolSpec { name: name.into(), description: "desc".into(), input_schema, binding }
    }
    fn fs_list_ws() -> ToolBinding {
        ToolBinding::FsList { base_dir: "/workspace".into(), path_template: "/workspace".into(), allow_subpaths: false }
    }
    fn exec_binding(exe: &str, args: Vec<ArgSpec>, env_params: BTreeMap<String, String>, keychain_env: BTreeMap<String, String>, timeout_ms: Option<u64>) -> ToolBinding {
        ToolBinding::ExecArgv {
            executable: exe.into(), args, stdin_param: None, env_params, keychain_env,
            workdir: "/workspace".into(), timeout_ms, output_format: ToolOutputFormat::Text,
        }
    }

    #[test]
    fn schema_validator_and_argv_binder_block_injection_and_escape() {
        let exec_tool = mk_tool(
            "grep_word",
            json!({ "type": "object", "properties": { "pattern": { "type": "string", "minLength": 1, "maxLength": 64 }, "ignore_case": { "type": "boolean" } }, "required": ["pattern"] }),
            exec_binding(
                "/usr/bin/grep",
                vec![
                    ArgSpec::FlagIfTrue { name: "ignore_case".into(), flag: "-i".into() },
                    ArgSpec::Literal { value: "--".into() },
                    ArgSpec::Param { name: "pattern".into(), prefix: None, omit_if_empty: false },
                    ArgSpec::Literal { value: "/data/docs/file.txt".into() },
                ],
                BTreeMap::new(), BTreeMap::new(), Some(5000),
            ),
        );
        validate_tool_spec(&exec_tool).unwrap();

        match validate_and_materialize(&exec_tool, &json!({ "pattern": "; rm -rf /workspace #", "ignore_case": true })).unwrap() {
            MaterializedAction::Exec { req, .. } => assert_eq!(req.command, vec!["/usr/bin/grep", "-i", "--", "; rm -rf /workspace #", "/data/docs/file.txt"]),
            _ => panic!("expected Exec"),
        }
        assert!(validate_and_materialize(&exec_tool, &json!({ "pattern": "ok", "evil": 1 })).is_err());
        assert!(validate_and_materialize(&exec_tool, &json!({})).is_err());

        let fs_tool = mk_tool(
            "read_report",
            json!({ "type": "object", "properties": { "file": { "type": "string", "minLength": 1 } }, "required": ["file"] }),
            ToolBinding::FsRead { base_dir: "/workspace/reports".into(), path_template: "/workspace/reports/{{file}}".into(), max_bytes: 1024, allow_subpaths: false, multimodal: false },
        );
        validate_tool_spec(&fs_tool).unwrap();
        assert!(validate_and_materialize(&fs_tool, &json!({ "file": "../secret.txt" })).is_err());
        assert!(validate_and_materialize(&fs_tool, &json!({ "file": "sub/a.txt" })).is_err());
        match validate_and_materialize(&fs_tool, &json!({ "file": "q1.md" })).unwrap() {
            MaterializedAction::FsRead { req: r, .. } => assert_eq!(r.path, "/workspace/reports/q1.md"),
            _ => panic!("expected FsRead"),
        }

        let std_type = SandboxType::standard_workspace("std_ws", "p", crate::model::TypeSessionMode::Stateful, false, true, "/workspace/data.db");
        validate_sandbox_type(&std_type).unwrap();
        let fs_read_spec = std_type.tools.iter().find(|t| t.name == "fs_read").unwrap();
        let fs_list_spec = std_type.tools.iter().find(|t| t.name == "fs_list").unwrap();
        let fs_del_spec = std_type.tools.iter().find(|t| t.name == "fs_delete").unwrap();

        match validate_and_materialize(fs_read_spec, &json!({ "path": "a/b/c.txt" })).unwrap() {
            MaterializedAction::FsRead { req: r, .. } => assert_eq!(r.path, "/workspace/a/b/c.txt"),
            _ => panic!("expected FsRead"),
        }
        match validate_and_materialize(fs_read_spec, &json!({ "path": "/workspace/x/y.md" })).unwrap() {
            MaterializedAction::FsRead { req: r, .. } => assert_eq!(r.path, "/workspace/x/y.md"),
            _ => panic!("expected FsRead"),
        }
        match validate_and_materialize(fs_list_spec, &json!({})).unwrap() {
            MaterializedAction::FsList(r) => assert_eq!(r.path, "/workspace"),
            _ => panic!("expected FsList"),
        }
        assert!(validate_and_materialize(fs_read_spec, &json!({ "path": "/etc/passwd" })).is_err());
        assert!(validate_and_materialize(fs_read_spec, &json!({ "path": "a/../../etc/passwd" })).is_err());
        assert!(validate_and_materialize(fs_del_spec, &json!({ "path": "/workspace" })).is_err());
        assert!(validate_and_materialize(fs_del_spec, &json!({ "path": "." })).is_err());
    }

    #[test]
    fn registration_validator_blocks_unsafe_bindings_and_bad_schemas() {
        assert!(validate_tool_spec(&mk_tool("t1", json!({ "type": "object", "properties": { "sandbox_id": { "type": "string" } } }), fs_list_ws())).is_err());
        assert!(validate_tool_spec(&mk_tool("t2", json!({ "type": "object", "properties": { "a": { "type": "string" } }, "required": ["missing_prop"] }), fs_list_ws())).is_err());
        assert!(validate_tool_spec(&mk_tool("t3", json!({ "type": "object", "properties": { "f": { "type": "string" } } }), ToolBinding::FsRead {
            base_dir: "/workspace/reports".into(), path_template: "/workspace/secrets/{{f}}".into(), max_bytes: 1024, allow_subpaths: false, multimodal: false,
        })).is_err());
        for env_key in [
            "LD_PRELOAD", "LD_DEBUG", "DYLD_INSERT_LIBRARIES", "RSANDBOX_CUSTOM", "NODE_OPTIONS",
            "PYTHONSTARTUP", "PYTHONPATH", "GIT_SSH_COMMAND", "PATH", "BAD=KEY", "1BAD",
        ] {
            let env_params = BTreeMap::from([(env_key.to_string(), "v".to_string())]);
            let bad_env = mk_tool("t4", json!({ "type": "object", "properties": { "v": { "type": "string" } } }), exec_binding("/bin/echo", vec![], env_params, BTreeMap::new(), None));
            assert!(validate_tool_spec(&bad_env).is_err(), "expected env key '{env_key}' to be rejected");
        }
        assert!(validate_tool_spec(&mk_tool(
            "t5", json!({ "type": "object", "properties": { "f": { "type": "boolean" } } }),
            exec_binding("/bin/echo", vec![ArgSpec::FlagIfTrue { name: "f".into(), flag: "   ".into() }], BTreeMap::new(), BTreeMap::new(), None),
        )).is_err());
        assert!(validate_tool_spec(&mk_tool("bad__name", json!({ "type": "object", "properties": {} }), fs_list_ws())).is_err());
        assert!(validate_tool_spec(&mk_tool("t6", json!({ "type": "object", "properties": { "x": { "type": "string", "pattern": "^[a-z]+$" } } }), fs_list_ws())).is_err());
        assert_eq!(tool_annotations(&ToolBinding::FsRead { base_dir: "/workspace".into(), path_template: "/workspace/a".into(), max_bytes: 64, allow_subpaths: false, multimodal: false })["readOnlyHint"], true);
        assert_eq!(tool_annotations(&ToolBinding::FsWrite { base_dir: "/workspace".into(), path_template: "/workspace/a".into(), content_param: "c".into(), append: false, append_param: None, encoding_param: None, allow_subpaths: false })["idempotentHint"], true);
        assert_eq!(tool_annotations(&ToolBinding::FsWrite { base_dir: "/workspace".into(), path_template: "/workspace/a".into(), content_param: "c".into(), append: false, append_param: Some("append".into()), encoding_param: None, allow_subpaths: false })["idempotentHint"], false);
        for preset in SandboxType::builtin_presets("default") {
            validate_sandbox_type(&preset.template).unwrap_or_else(|e| panic!("preset '{}' failed validation: {e}", preset.id));
        }
    }

    #[test]
    fn keychain_arg_and_env_validation_and_materialization() {
        let kc_env = BTreeMap::from([("GITLAB_TOKEN".to_string(), "gitlab.password".to_string())]);
        let tool = mk_tool(
            "gl_clone",
            json!({ "type": "object", "properties": { "repo": { "type": "string", "minLength": 1 } }, "required": ["repo"] }),
            exec_binding(
                "/usr/bin/env",
                vec![
                    ArgSpec::Keychain { key: "gitlab.password".into(), prefix: Some("--token=".into()) },
                    ArgSpec::Keychain { key: "aws/prod/key".into(), prefix: Some("--aws-key".into()) },
                    ArgSpec::Param { name: "repo".into(), prefix: None, omit_if_empty: false },
                ],
                BTreeMap::new(), kc_env, Some(5000),
            ),
        );
        validate_tool_spec(&tool).unwrap();

        match validate_and_materialize(&tool, &json!({ "repo": "my-org/app" })).unwrap() {
            MaterializedAction::Exec { req, keychain_argv_slots, keychain_env_map, .. } => {
                assert_eq!(req.command, vec!["/usr/bin/env", "", "--aws-key", "", "my-org/app"]);
                assert_eq!(keychain_argv_slots.len(), 2);
                assert_eq!(keychain_argv_slots[0].argv_index, 1);
                assert_eq!(keychain_argv_slots[0].key, "gitlab.password");
                assert_eq!(keychain_argv_slots[0].inline_prefix.as_deref(), Some("--token="));
                assert_eq!(keychain_argv_slots[1].argv_index, 3);
                assert_eq!(keychain_argv_slots[1].key, "aws/prod/key");
                assert_eq!(keychain_argv_slots[1].inline_prefix, None);
                assert_eq!(keychain_env_map.get("GITLAB_TOKEN").map(String::as_str), Some("gitlab.password"));
            }
            _ => panic!("expected Exec"),
        }

        let bad_kc = BTreeMap::from([("RSANDBOX_KEYCHAIN_TOKEN".to_string(), "gitlab.password".to_string())]);
        assert!(validate_tool_spec(&mk_tool("bad_kc", json!({ "type": "object", "properties": {} }), exec_binding("/bin/echo", vec![], BTreeMap::new(), bad_kc, None))).is_err());
        let ep = BTreeMap::from([("API_TOKEN".to_string(), "tok".to_string())]);
        let ke = BTreeMap::from([("API_TOKEN".to_string(), "prod/token".to_string())]);
        assert!(validate_tool_spec(&mk_tool("overlap_kc", json!({ "type": "object", "properties": { "tok": { "type": "string" } } }), exec_binding("/bin/echo", vec![], ep, ke, None))).is_err());
    }
}
