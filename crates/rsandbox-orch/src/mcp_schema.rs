use crate::error::{OrchError, Result};
use crate::model::{
    ArgSpec, DbExecRequest, DbQueryRequest, DbSchemaRequest, ExecRequest, FsPathRequest,
    FsReadRequest, FsWriteRequest, SandboxToolSpec, SandboxType, ToolBinding, ToolOutputFormat,
};
use rsandbox::config::{normalize_sandbox_abs_path, validate_keychain_key};
use rsandbox::storage::fs_ops::MAX_FS_READ_BYTES;
use rsandbox::storage::sqlite::{SqliteStatementInput, validate_sqlite_db_path};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const FORBIDDEN_ENV_KEYS: &[&str] = &[
    "PATH",
    "IFS",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "PS4",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "JAVA_TOOL_OPTIONS",
    "OPENSSL_CONF",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_PROXY_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

const FORBIDDEN_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "RSANDBOX_"];

const UNSUPPORTED_SCHEMA_KEYWORDS: &[&str] = &[
    "pattern",
    "oneOf",
    "anyOf",
    "allOf",
    "not",
    "$ref",
    "patternProperties",
    "dependencies",
    "dependentSchemas",
    "dependentRequired",
    "propertyNames",
    "unevaluatedProperties",
    "prefixItems",
    "contains",
    "uniqueItems",
    "multipleOf",
    "if",
    "then",
    "else",
];

const VALID_JSON_TYPES: &[&str] = &[
    "string", "integer", "number", "boolean", "array", "object", "null",
];

const MAX_SCHEMA_DEPTH: usize = 16;
const MAX_MATERIALIZED_ARGV: usize = 1024;

#[derive(Debug, Clone)]
pub struct KeychainArgSlot {
    pub argv_index: usize,
    pub key: String,
    pub inline_prefix: Option<String>,
}

#[derive(Debug, Clone)]
pub enum MaterializedAction {
    Exec {
        req: ExecRequest,
        output_format: ToolOutputFormat,
        keychain_argv_slots: Vec<KeychainArgSlot>,
        keychain_env_map: BTreeMap<String, String>,
    },
    FsRead(FsReadRequest),
    FsWrite(FsWriteRequest),
    FsList(FsPathRequest),
    FsDelete(FsPathRequest),
    DbQuery(DbQueryRequest),
    DbExec(DbExecRequest),
    DbSchema(DbSchemaRequest),
}

/// Validates a `SandboxType` definition at registration time (`POST /v1/types`).
pub fn validate_sandbox_type(st: &SandboxType) -> Result<()> {
    validate_type_or_tool_ident(&st.name, "sandbox type name")?;
    if st.profile.trim().is_empty() {
        return Err(OrchError::bad_request(format!(
            "sandbox type '{}' must reference a non-empty profile",
            st.name
        )));
    }
    let mut seen_tools = BTreeSet::new();
    for tool in &st.tools {
        validate_tool_spec(tool)?;
        if !seen_tools.insert(tool.name.clone()) {
            return Err(OrchError::bad_request(format!(
                "duplicate tool name '{}' in sandbox type '{}'",
                tool.name, st.name
            )));
        }
    }
    Ok(())
}

/// Validates a single `SandboxToolSpec` definition (name, JSON Schema structure, binding references).
pub fn validate_tool_spec(spec: &SandboxToolSpec) -> Result<()> {
    validate_type_or_tool_ident(&spec.name, "tool name")?;
    if spec.description.trim().is_empty() {
        return Err(OrchError::bad_request(format!(
            "tool '{}' description cannot be empty",
            spec.name
        )));
    }

    let schema_obj = spec.input_schema.as_object().ok_or_else(|| {
        OrchError::bad_request(format!(
            "tool '{}' input_schema must be a JSON object",
            spec.name
        ))
    })?;
    if schema_obj.get("type").and_then(|v| v.as_str()) != Some("object") {
        return Err(OrchError::bad_request(format!(
            "tool '{}' input_schema must have \"type\": \"object\"",
            spec.name
        )));
    }
    validate_schema_node(&spec.name, &spec.input_schema, "input_schema", 0)?;

    let empty_props = Map::new();
    let props = schema_obj
        .get("properties")
        .and_then(|v| v.as_object())
        .unwrap_or(&empty_props);

    // Prevent reserving `sandbox_id` inside tool business schema so global `/mcp` can inject it cleanly
    if props.contains_key("sandbox_id") {
        return Err(OrchError::bad_request(format!(
            "tool '{}' cannot declare reserved parameter 'sandbox_id' (managed automatically by orchestrator)",
            spec.name
        )));
    }

    match &spec.binding {
        ToolBinding::ExecArgv {
            executable,
            args,
            stdin_param,
            env_params,
            keychain_env,
            workdir,
            ..
        } => {
            let norm_exec = normalize_sandbox_abs_path(executable)?;
            if norm_exec == "/" {
                return Err(OrchError::bad_request(format!(
                    "tool '{}' executable cannot be '/'",
                    spec.name
                )));
            }
            let _ = normalize_sandbox_abs_path(workdir)?;
            for arg in args {
                match arg {
                    ArgSpec::Literal { value } => {
                        if value.contains('\0') {
                            return Err(OrchError::bad_request("literal arg contains NUL byte"));
                        }
                    }
                    ArgSpec::Param { name, prefix, .. } => {
                        require_declared_param(&spec.name, props, name, "binding")?;
                        if let Some(p) = prefix
                            && p.contains('\0')
                        {
                            return Err(OrchError::bad_request(format!(
                                "tool '{}' param '{name}' prefix contains NUL byte",
                                spec.name
                            )));
                        }
                    }
                    ArgSpec::FlagIfTrue { name, flag } => {
                        require_declared_param(&spec.name, props, name, "binding")?;
                        if flag.trim().is_empty() || flag.contains('\0') {
                            return Err(OrchError::bad_request(format!(
                                "tool '{}' flag for '{name}' cannot be empty or contain NUL",
                                spec.name
                            )));
                        }
                    }
                    ArgSpec::Keychain { key, prefix } => {
                        validate_keychain_key(key)
                            .map_err(|e| OrchError::bad_request(e.message))?;
                        if let Some(p) = prefix
                            && p.contains('\0')
                        {
                            return Err(OrchError::bad_request(format!(
                                "tool '{}' keychain arg '{key}' prefix contains NUL byte",
                                spec.name
                            )));
                        }
                    }
                }
            }
            if let Some(sp) = stdin_param {
                require_declared_param(&spec.name, props, sp, "stdin_param")?;
            }
            for (env_k, param_name) in env_params {
                if !is_valid_env_key(env_k) || is_forbidden_env_key(env_k) {
                    return Err(OrchError::bad_request(format!(
                        "tool '{}' forbids or rejects env key '{env_k}'",
                        spec.name
                    )));
                }
                require_declared_param(&spec.name, props, param_name, "env_params")?;
            }
            for (env_k, kc_key) in keychain_env {
                if !is_valid_env_key(env_k) || is_forbidden_env_key(env_k) {
                    return Err(OrchError::bad_request(format!(
                        "tool '{}' forbids or rejects keychain_env key '{env_k}'",
                        spec.name
                    )));
                }
                if env_params.contains_key(env_k) {
                    return Err(OrchError::bad_request(format!(
                        "tool '{}' cannot map the same env key '{env_k}' in both env_params and keychain_env",
                        spec.name
                    )));
                }
                validate_keychain_key(kc_key).map_err(|e| OrchError::bad_request(e.message))?;
            }
        }
        ToolBinding::FsRead {
            base_dir,
            path_template,
            max_bytes,
            ..
        } => {
            if *max_bytes == 0 || *max_bytes > MAX_FS_READ_BYTES {
                return Err(OrchError::bad_request(format!(
                    "tool '{}' max_bytes ({max_bytes}) must be between 1 and {MAX_FS_READ_BYTES}",
                    spec.name
                )));
            }
            validate_confined_workspace_template(&spec.name, base_dir, path_template, props)?;
        }
        ToolBinding::FsList {
            base_dir,
            path_template,
            ..
        } => {
            validate_confined_workspace_template(&spec.name, base_dir, path_template, props)?;
        }
        ToolBinding::FsWrite {
            base_dir,
            path_template,
            content_param,
            append_param,
            ..
        } => {
            validate_confined_workspace_template(&spec.name, base_dir, path_template, props)?;
            require_declared_param(&spec.name, props, content_param, "content_param")?;
            if let Some(ap) = append_param {
                require_declared_param(&spec.name, props, ap, "append_param")?;
            }
        }
        ToolBinding::FsDelete {
            base_dir,
            path_template,
            recursive_param,
            ..
        } => {
            validate_confined_workspace_template(&spec.name, base_dir, path_template, props)?;
            if let Some(rp) = recursive_param {
                require_declared_param(&spec.name, props, rp, "recursive_param")?;
            }
        }
        ToolBinding::SqliteQuery {
            db_path,
            sql,
            sql_param,
            params_param,
            max_rows,
            ..
        } => {
            validate_sqlite_db_path(db_path).map_err(|e| OrchError::bad_request(e.to_string()))?;
            if *max_rows == 0 {
                return Err(OrchError::bad_request(format!(
                    "tool '{}' max_rows must be > 0",
                    spec.name
                )));
            }
            if non_empty_trimmed(sql.as_deref()).is_none() && sql_param.is_none() {
                return Err(OrchError::bad_request(format!(
                    "tool '{}' sqlite_query must specify either static 'sql' or 'sql_param'",
                    spec.name
                )));
            }
            if let Some(sp) = sql_param {
                require_declared_param(&spec.name, props, sp, "sql_param")?;
            }
            if let Some(pp) = params_param {
                require_declared_param(&spec.name, props, pp, "params_param")?;
            }
        }
        ToolBinding::SqliteExec {
            db_path,
            sql,
            sql_param,
            params_param,
            statements_param,
            ..
        } => {
            validate_sqlite_db_path(db_path).map_err(|e| OrchError::bad_request(e.to_string()))?;
            if non_empty_trimmed(sql.as_deref()).is_none()
                && sql_param.is_none()
                && statements_param.is_none()
            {
                return Err(OrchError::bad_request(format!(
                    "tool '{}' sqlite_exec must specify 'sql', 'sql_param', or 'statements_param'",
                    spec.name
                )));
            }
            if let Some(sp) = sql_param {
                require_declared_param(&spec.name, props, sp, "sql_param")?;
            }
            if let Some(pp) = params_param {
                require_declared_param(&spec.name, props, pp, "params_param")?;
            }
            if let Some(stp) = statements_param {
                require_declared_param(&spec.name, props, stp, "statements_param")?;
            }
        }
        ToolBinding::SqliteSchema { db_path } => {
            validate_sqlite_db_path(db_path).map_err(|e| OrchError::bad_request(e.to_string()))?;
        }
    }
    Ok(())
}

fn require_declared_param(
    tool_name: &str,
    props: &Map<String, Value>,
    param_name: &str,
    field: &str,
) -> Result<()> {
    if !props.contains_key(param_name) {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' {field} references undeclared parameter '{param_name}'"
        )));
    }
    Ok(())
}

fn validate_schema_node(
    tool_name: &str,
    node: &Value,
    path: &str,
    depth: usize,
) -> Result<()> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' {path} exceeds maximum schema nesting depth ({MAX_SCHEMA_DEPTH})"
        )));
    }
    let obj = node.as_object().ok_or_else(|| {
        OrchError::bad_request(format!("tool '{tool_name}' {path} must be a JSON object"))
    })?;

    for &kw in UNSUPPORTED_SCHEMA_KEYWORDS {
        if obj.contains_key(kw) {
            return Err(OrchError::bad_request(format!(
                "tool '{tool_name}' {path} uses unsupported JSON Schema keyword '{kw}'"
            )));
        }
    }

    if let Some(t) = obj.get("type") {
        match t {
            Value::String(s) => {
                if !VALID_JSON_TYPES.contains(&s.as_str()) {
                    return Err(OrchError::bad_request(format!(
                        "tool '{tool_name}' {path}.type has unknown type '{s}'"
                    )));
                }
            }
            Value::Array(arr) if !arr.is_empty() => {
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(OrchError::bad_request(format!(
                            "tool '{tool_name}' {path}.type array entries must be strings"
                        )));
                    };
                    if !VALID_JSON_TYPES.contains(&s) {
                        return Err(OrchError::bad_request(format!(
                            "tool '{tool_name}' {path}.type has unknown type '{s}'"
                        )));
                    }
                }
            }
            _ => {
                return Err(OrchError::bad_request(format!(
                    "tool '{tool_name}' {path}.type must be a valid JSON Schema type string or non-empty array"
                )));
            }
        }
    }

    if let Some(ap) = obj.get("additionalProperties")
        && !ap.is_boolean()
    {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' {path}.additionalProperties must be a boolean"
        )));
    }

    if let Some(en) = obj.get("enum")
        && en.as_array().is_none_or(|a| a.is_empty())
    {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' {path}.enum must be a non-empty array"
        )));
    }

    for kw in [
        "minLength",
        "maxLength",
        "minItems",
        "maxItems",
        "minProperties",
        "maxProperties",
    ] {
        if let Some(v) = obj.get(kw)
            && v.as_u64().is_none()
        {
            return Err(OrchError::bad_request(format!(
                "tool '{tool_name}' {path}.{kw} must be a non-negative integer"
            )));
        }
    }

    for kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(v) = obj.get(kw)
            && !v.as_f64().is_some_and(f64::is_finite)
        {
            return Err(OrchError::bad_request(format!(
                "tool '{tool_name}' {path}.{kw} must be a finite number"
            )));
        }
    }

    let props_opt = match obj.get("properties") {
        None => None,
        Some(v) => {
            let pm = v.as_object().ok_or_else(|| {
                OrchError::bad_request(format!(
                    "tool '{tool_name}' {path}.properties must be a JSON object"
                ))
            })?;
            for (k, sub) in pm {
                validate_schema_node(tool_name, sub, &format!("{path}.properties.{k}"), depth + 1)?;
            }
            Some(pm)
        }
    };

    if let Some(req_arr) = obj.get("required") {
        let arr = req_arr.as_array().ok_or_else(|| {
            OrchError::bad_request(format!(
                "tool '{tool_name}' {path}.required must be an array of strings"
            ))
        })?;
        for r in arr {
            let rk = r.as_str().ok_or_else(|| {
                OrchError::bad_request(format!(
                    "tool '{tool_name}' {path}.required entries must be strings"
                ))
            })?;
            if let Some(pm) = props_opt {
                if !pm.contains_key(rk) {
                    return Err(OrchError::bad_request(format!(
                        "tool '{tool_name}' {path}.required references undeclared property '{rk}'"
                    )));
                }
            } else if depth == 0 {
                return Err(OrchError::bad_request(format!(
                    "tool '{tool_name}' {path}.required references undeclared property '{rk}'"
                )));
            }
        }
    }

    if let Some(items) = obj.get("items") {
        validate_schema_node(tool_name, items, &format!("{path}.items"), depth + 1)?;
    }

    Ok(())
}

/// Validates runtime JSON arguments strictly against `spec.input_schema` (with `additionalProperties`
/// defaulting to `false`) and materializes an injection-safe orchestrator action.
pub fn validate_and_materialize(
    spec: &SandboxToolSpec,
    raw_args: &Value,
) -> Result<MaterializedAction> {
    let empty_map = Map::new();
    let args_obj: &Map<String, Value> = match raw_args {
        Value::Null => &empty_map,
        Value::Object(m) => m,
        _ => {
            return Err(OrchError::bad_request(
                "tool arguments must be a JSON object",
            ));
        }
    };

    validate_object_against_schema(&spec.input_schema, args_obj, &SchemaPath::Root("$"))?;

    match &spec.binding {
        ToolBinding::ExecArgv {
            executable,
            args,
            stdin_param,
            env_params,
            keychain_env,
            workdir,
            timeout_ms,
            output_format,
        } => {
            let mut argv = vec![normalize_sandbox_abs_path(executable)?];
            let mut keychain_argv_slots = Vec::new();
            for arg_spec in args {
                match arg_spec {
                    ArgSpec::Literal { value } => push_bounded_arg(&mut argv, None, value.clone())?,
                    ArgSpec::Param {
                        name,
                        prefix,
                        omit_if_empty,
                    } => {
                        let Some(val) = args_obj.get(name) else {
                            continue;
                        };
                        match val {
                            Value::Null => {}
                            Value::Array(items) => {
                                for item in items {
                                    let s = scalar_to_arg_string(item)?;
                                    if *omit_if_empty && s.is_empty() {
                                        continue;
                                    }
                                    push_bounded_arg(&mut argv, prefix.as_deref(), s)?;
                                }
                            }
                            other => {
                                let s = scalar_to_arg_string(other)?;
                                if *omit_if_empty && s.is_empty() {
                                    continue;
                                }
                                push_bounded_arg(&mut argv, prefix.as_deref(), s)?;
                            }
                        }
                    }
                    ArgSpec::FlagIfTrue { name, flag } => {
                        if args_obj.get(name).and_then(|v| v.as_bool()) == Some(true) {
                            push_bounded_arg(&mut argv, None, flag.clone())?;
                        }
                    }
                    ArgSpec::Keychain { key, prefix } => match prefix.as_deref() {
                        Some(p) if p.ends_with('=') => {
                            let idx = argv.len();
                            push_bounded_arg(&mut argv, None, String::new())?;
                            keychain_argv_slots.push(KeychainArgSlot {
                                argv_index: idx,
                                key: key.clone(),
                                inline_prefix: Some(p.to_string()),
                            });
                        }
                        Some(p) => {
                            push_bounded_arg(&mut argv, None, p.to_string())?;
                            let idx = argv.len();
                            push_bounded_arg(&mut argv, None, String::new())?;
                            keychain_argv_slots.push(KeychainArgSlot {
                                argv_index: idx,
                                key: key.clone(),
                                inline_prefix: None,
                            });
                        }
                        None => {
                            let idx = argv.len();
                            push_bounded_arg(&mut argv, None, String::new())?;
                            keychain_argv_slots.push(KeychainArgSlot {
                                argv_index: idx,
                                key: key.clone(),
                                inline_prefix: None,
                            });
                        }
                    },
                }
            }

            let stdin = if let Some(sp) = stdin_param {
                match args_obj.get(sp) {
                    Some(Value::String(s)) => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(other) => Some(other.to_string()),
                }
            } else {
                None
            };

            let mut env = BTreeMap::new();
            for (env_k, param_name) in env_params {
                if let Some(val) = args_obj.get(param_name)
                    && !val.is_null()
                {
                    let s = scalar_to_arg_string(val)?;
                    env.insert(env_k.clone(), s);
                }
            }

            Ok(MaterializedAction::Exec {
                req: ExecRequest {
                    keychain_keys: None,
                    command: argv,
                    workdir: normalize_sandbox_abs_path(workdir)?,
                    env,
                    stdin,
                    timeout_ms: *timeout_ms,
                    max_output_bytes: None,
                    auto_wake: true,
                    extra_mounts: Vec::new(),
                },
                output_format: *output_format,
                keychain_argv_slots,
                keychain_env_map: keychain_env.clone(),
            })
        }
        ToolBinding::FsRead {
            base_dir,
            path_template,
            max_bytes,
            allow_subpaths,
        } => {
            let path = render_confined_path_opts(
                base_dir,
                path_template,
                args_obj,
                *allow_subpaths,
                false,
                true,
            )?;
            Ok(MaterializedAction::FsRead(FsReadRequest {
                path,
                max_bytes: *max_bytes,
                auto_wake: true,
            }))
        }
        ToolBinding::FsWrite {
            base_dir,
            path_template,
            content_param,
            append,
            append_param,
            allow_subpaths,
        } => {
            let path = render_confined_path_opts(
                base_dir,
                path_template,
                args_obj,
                *allow_subpaths,
                false,
                true,
            )?;
            let content = match args_obj.get(content_param) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Null) | None => {
                    return Err(OrchError::bad_request(format!(
                        "missing required non-null content parameter '{content_param}'"
                    )));
                }
                Some(other) => other.to_string(),
            };
            let eff_append = if let Some(ap) = append_param {
                args_obj.get(ap).and_then(|v| v.as_bool()).unwrap_or(*append)
            } else {
                *append
            };
            Ok(MaterializedAction::FsWrite(FsWriteRequest {
                path,
                content,
                append: eff_append,
                auto_wake: true,
            }))
        }
        ToolBinding::FsList {
            base_dir,
            path_template,
            allow_subpaths,
        } => {
            let path = render_confined_path_opts(
                base_dir,
                path_template,
                args_obj,
                *allow_subpaths,
                *allow_subpaths,
                false,
            )?;
            Ok(MaterializedAction::FsList(FsPathRequest {
                path,
                recursive: false,
                auto_wake: true,
            }))
        }
        ToolBinding::FsDelete {
            base_dir,
            path_template,
            recursive,
            recursive_param,
            allow_subpaths,
        } => {
            let path = render_confined_path_opts(
                base_dir,
                path_template,
                args_obj,
                *allow_subpaths,
                false,
                true,
            )?;
            let eff_recursive = if let Some(rp) = recursive_param {
                args_obj
                    .get(rp)
                    .and_then(|v| v.as_bool())
                    .unwrap_or(*recursive)
            } else {
                *recursive
            };
            Ok(MaterializedAction::FsDelete(FsPathRequest {
                path,
                recursive: eff_recursive,
                auto_wake: true,
            }))
        }
        ToolBinding::SqliteQuery {
            db_path,
            sql,
            sql_param,
            params_param,
            max_rows,
            timeout_ms,
        } => {
            let (norm_db, _) = validate_sqlite_db_path(db_path)
                .map_err(|e| OrchError::bad_request(e.to_string()))?;
            let static_sql = non_empty_trimmed(sql.as_deref());
            let resolved_sql = if let Some(fixed) = static_sql {
                fixed.to_string()
            } else if let Some(sp) = sql_param {
                match args_obj.get(sp) {
                    Some(Value::String(s)) if !s.trim().is_empty() => s.clone(),
                    _ => {
                        return Err(OrchError::bad_request(format!(
                            "missing required non-empty SQL string parameter '{sp}'"
                        )));
                    }
                }
            } else {
                return Err(OrchError::bad_request("sqlite_query missing SQL"));
            };

            let resolved_params = if let Some(pp) = params_param {
                args_obj.get(pp).cloned().unwrap_or(Value::Null)
            } else if static_sql.is_some() && !args_obj.is_empty() {
                Value::Object(args_obj.clone())
            } else {
                Value::Null
            };

            Ok(MaterializedAction::DbQuery(DbQueryRequest {
                db_path: norm_db,
                sql: resolved_sql,
                params: resolved_params,
                max_rows: *max_rows,
                timeout_ms: *timeout_ms,
                auto_wake: true,
            }))
        }
        ToolBinding::SqliteExec {
            db_path,
            sql,
            sql_param,
            params_param,
            statements_param,
            timeout_ms,
        } => {
            let (norm_db, _) = validate_sqlite_db_path(db_path)
                .map_err(|e| OrchError::bad_request(e.to_string()))?;
            let statements: Vec<SqliteStatementInput> = if let Some(stp) = statements_param
                && let Some(raw_stmts) = args_obj.get(stp)
                && !raw_stmts.is_null()
            {
                serde_json::from_value(raw_stmts.clone()).map_err(|e| {
                    OrchError::bad_request(format!("invalid '{stp}' statements array: {e}"))
                })?
            } else {
                Vec::new()
            };

            let static_sql = non_empty_trimmed(sql.as_deref());
            let resolved_sql = if let Some(fixed) = static_sql {
                Some(fixed.to_string())
            } else if let Some(sp) = sql_param {
                match args_obj.get(sp) {
                    Some(Value::String(s)) if !s.trim().is_empty() => Some(s.clone()),
                    Some(Value::Null) | None => None,
                    Some(_) => {
                        return Err(OrchError::bad_request(format!(
                            "SQL parameter '{sp}' must be a string"
                        )));
                    }
                }
            } else {
                None
            };

            if statements.is_empty() && resolved_sql.is_none() {
                return Err(OrchError::bad_request(
                    "sqlite_exec requires either 'sql' or non-empty 'statements'",
                ));
            }

            let resolved_params = if let Some(pp) = params_param {
                args_obj.get(pp).cloned().unwrap_or(Value::Null)
            } else if static_sql.is_some() && !args_obj.is_empty() {
                Value::Object(args_obj.clone())
            } else {
                Value::Null
            };

            Ok(MaterializedAction::DbExec(DbExecRequest {
                db_path: norm_db,
                sql: resolved_sql,
                params: resolved_params,
                statements,
                timeout_ms: *timeout_ms,
                auto_wake: true,
            }))
        }
        ToolBinding::SqliteSchema { db_path } => {
            let (norm_db, _) = validate_sqlite_db_path(db_path)
                .map_err(|e| OrchError::bad_request(e.to_string()))?;
            Ok(MaterializedAction::DbSchema(DbSchemaRequest {
                db_path: norm_db,
                auto_wake: true,
            }))
        }
    }
}

/// Builds the exported MCP tool `inputSchema`, optionally injecting a required `sandbox_id`
/// property for `Stateful` tools exposed on the global `/mcp` endpoint.
pub fn exported_input_schema(base_schema: &Value, inject_sandbox_id: bool) -> Value {
    if !inject_sandbox_id {
        return base_schema.clone();
    }
    let mut cloned = base_schema.clone();
    if let Some(obj) = cloned.as_object_mut() {
        let props = obj
            .entry("properties".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(pm) = props.as_object_mut() {
            pm.insert(
                "sandbox_id".to_string(),
                serde_json::json!({
                    "type": "string",
                    "description": "Target sandbox ID or name of this SandboxType managed by the orchestrator"
                }),
            );
        }
        let req = obj
            .entry("required".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = req.as_array_mut()
            && !arr.iter().any(|v| v.as_str() == Some("sandbox_id"))
        {
            arr.push(Value::String("sandbox_id".to_string()));
        }
    }
    cloned
}

/// Derives standard MCP tool `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`,
/// `openWorldHint`) from the declarative `ToolBinding`.
pub fn tool_annotations(binding: &ToolBinding) -> Value {
    match binding {
        ToolBinding::FsRead { .. } | ToolBinding::FsList { .. } => serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }),
        ToolBinding::FsWrite {
            append,
            append_param,
            ..
        } => serde_json::json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": !append && append_param.is_none(),
            "openWorldHint": false
        }),
        ToolBinding::FsDelete { .. } => serde_json::json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": false
        }),
        ToolBinding::ExecArgv { .. } => serde_json::json!({
            "readOnlyHint": false,
            "openWorldHint": false
        }),
        ToolBinding::SqliteQuery { .. } | ToolBinding::SqliteSchema { .. } => serde_json::json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }),
        ToolBinding::SqliteExec { .. } => serde_json::json!({
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": false
        }),
    }
}

fn non_empty_trimmed(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|t| !t.is_empty())
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_forbidden_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    FORBIDDEN_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        || FORBIDDEN_ENV_KEYS.iter().any(|&f| upper == f)
}

fn validate_type_or_tool_ident(name: &str, label: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || name.contains("__")
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(OrchError::bad_request(format!(
            "invalid {label} '{name}': must be 1..64 ASCII alphanumeric, '-' or '_', and cannot contain '__'"
        )));
    }
    Ok(())
}

fn validate_confined_workspace_template(
    tool_name: &str,
    base_dir: &str,
    template: &str,
    props: &Map<String, Value>,
) -> Result<()> {
    let norm_base = normalize_sandbox_abs_path(base_dir)?;
    if norm_base != "/workspace" && !norm_base.starts_with("/workspace/") {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' base_dir '{base_dir}' must be '/workspace' or beneath '/workspace/'"
        )));
    }
    if template.contains('\0') || template.contains('\\') {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' path_template '{template}' contains forbidden control/backslash characters"
        )));
    }
    if template.split('/').any(|seg| seg == "..") {
        return Err(OrchError::bad_request(format!(
            "tool '{tool_name}' path_template '{template}' cannot contain '..' segments"
        )));
    }
    let placeholders = extract_placeholders(template)?;
    let mut dummy_args = Map::new();
    for placeholder in placeholders {
        require_declared_param(tool_name, props, &placeholder, "path_template")?;
        dummy_args.insert(placeholder, Value::String("sample_segment".to_string()));
    }
    // Verify at registration time that the template itself is confined beneath `base_dir`
    render_confined_path(&norm_base, template, &dummy_args)
        .map_err(|e| OrchError::bad_request(e.message))?;
    Ok(())
}

fn extract_placeholders(template: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(OrchError::bad_request(format!(
                "unclosed '{{{{' placeholder in template '{template}'"
            )));
        };
        let key = after[..end].trim();
        if key.is_empty() {
            return Err(OrchError::bad_request(format!(
                "empty placeholder in template '{template}'"
            )));
        }
        out.push(key.to_string());
        rest = &after[end + 2..];
    }
    Ok(out)
}

fn render_confined_path(base_dir: &str, template: &str, args: &Map<String, Value>) -> Result<String> {
    render_confined_path_opts(base_dir, template, args, false, false, false)
}

fn render_confined_path_opts(
    base_dir: &str,
    template: &str,
    args: &Map<String, Value>,
    allow_subpaths: bool,
    allow_empty_to_base: bool,
    forbid_base_exact: bool,
) -> Result<String> {
    let norm_base = normalize_sandbox_abs_path(base_dir)?;
    let mut rendered = String::with_capacity(template.len() + 32);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        rendered.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find("}}").ok_or_else(|| {
            OrchError::bad_request(format!("unclosed placeholder in '{template}'"))
        })?;
        let key = after[..end].trim();
        let val_opt = args.get(key);
        let seg = match val_opt {
            None | Some(Value::Null) if allow_empty_to_base => String::new(),
            Some(val) => scalar_to_arg_string(val)?,
            None => {
                return Err(OrchError::bad_request(format!(
                    "missing required path parameter '{key}'"
                )));
            }
        };

        if allow_subpaths {
            let clean = sanitize_confined_subpath(&norm_base, key, &seg, allow_empty_to_base)?;
            rendered.push_str(&clean);
        } else {
            if seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.contains('/')
                || seg.contains('\\')
                || seg.contains('\0')
            {
                return Err(OrchError::forbidden(format!(
                    "unsafe path parameter '{key}' value '{seg}' (path traversal or separator rejected)"
                )));
            }
            rendered.push_str(&seg);
        }
        rest = &after[end + 2..];
    }
    rendered.push_str(rest);

    let norm_final = normalize_sandbox_abs_path(&rendered)?;
    let confined = norm_final == norm_base || norm_final.starts_with(&format!("{norm_base}/"));
    if !confined {
        return Err(OrchError::forbidden(format!(
            "resolved path '{norm_final}' escapes tool base_dir '{norm_base}'"
        )));
    }
    if forbid_base_exact && norm_final == norm_base {
        return Err(OrchError::forbidden(format!(
            "path must target an entry beneath '{norm_base}', not '{norm_base}' itself"
        )));
    }
    Ok(norm_final)
}

fn sanitize_confined_subpath(
    norm_base: &str,
    key: &str,
    raw: &str,
    allow_empty: bool,
) -> Result<String> {
    if raw.contains('\0') || raw.contains('\\') {
        return Err(OrchError::forbidden(format!(
            "unsafe path parameter '{key}': NUL or backslash denied"
        )));
    }
    let trimmed = raw.trim();
    let stripped = if trimmed == norm_base || trimmed == format!("{norm_base}/") {
        ""
    } else if let Some(rest) = trimmed.strip_prefix(&format!("{norm_base}/")) {
        rest
    } else if trimmed.starts_with('/') {
        return Err(OrchError::forbidden(format!(
            "absolute path '{trimmed}' escapes base_dir '{norm_base}'"
        )));
    } else {
        trimmed
    };

    let mut parts = Vec::new();
    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(OrchError::forbidden(format!(
                "path traversal '..' denied in parameter '{key}'"
            )));
        }
        parts.push(seg);
    }

    if parts.is_empty() && !allow_empty {
        return Err(OrchError::bad_request(format!(
            "path parameter '{key}' cannot be empty"
        )));
    }
    Ok(parts.join("/"))
}

fn push_bounded_arg(argv: &mut Vec<String>, prefix: Option<&str>, value: String) -> Result<()> {
    let added = match prefix {
        Some(p) if !p.ends_with('=') => 2,
        _ => 1,
    };
    if argv.len().saturating_add(added) > MAX_MATERIALIZED_ARGV {
        return Err(OrchError::bad_request(format!(
            "materialized command exceeds maximum argument count ({MAX_MATERIALIZED_ARGV})"
        )));
    }
    match prefix {
        Some(p) if p.ends_with('=') => argv.push(format!("{p}{value}")),
        Some(p) => {
            argv.push(p.to_string());
            argv.push(value);
        }
        None => argv.push(value),
    }
    Ok(())
}

fn scalar_to_arg_string(v: &Value) -> Result<String> {
    let s = match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => {
            return Err(OrchError::bad_request(
                "parameter value must be a scalar string, number, or boolean",
            ));
        }
    };
    if s.contains('\0') {
        return Err(OrchError::bad_request("parameter value cannot contain NUL byte"));
    }
    Ok(s)
}

/// Zero-allocation stack-linked JSON path formatted lazily ONLY when returning a validation error.
enum SchemaPath<'a> {
    Root(&'a str),
    Field(&'a SchemaPath<'a>, &'a str),
    Index(&'a SchemaPath<'a>, usize),
}

impl std::fmt::Display for SchemaPath<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchemaPath::Root(r) => f.write_str(r),
            SchemaPath::Field(parent, k) => write!(f, "{parent}.{k}"),
            SchemaPath::Index(parent, idx) => write!(f, "{parent}[{idx}]"),
        }
    }
}

fn reject_nul_recursive(val: &Value, path: &SchemaPath<'_>) -> Result<()> {
    match val {
        Value::String(s) => {
            if s.contains('\0') {
                return Err(OrchError::bad_request(format!(
                    "parameter '{path}' cannot contain NUL byte"
                )));
            }
        }
        Value::Array(items) => {
            for (idx, elem) in items.iter().enumerate() {
                reject_nul_recursive(elem, &SchemaPath::Index(path, idx))?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.contains('\0') {
                    return Err(OrchError::bad_request(format!(
                        "parameter key under '{path}' cannot contain NUL byte"
                    )));
                }
                reject_nul_recursive(v, &SchemaPath::Field(path, k))?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_object_against_schema(
    schema: &Value,
    obj: &Map<String, Value>,
    path: &SchemaPath<'_>,
) -> Result<()> {
    let Some(s_obj) = schema.as_object() else {
        for (k, v) in obj {
            if k.contains('\0') {
                return Err(OrchError::bad_request(format!(
                    "parameter key under '{path}' cannot contain NUL byte"
                )));
            }
            reject_nul_recursive(v, &SchemaPath::Field(path, k))?;
        }
        return Ok(());
    };
    let props = s_obj.get("properties").and_then(|v| v.as_object());

    if let Some(min_p) = s_obj.get("minProperties").and_then(|v| v.as_u64())
        && (obj.len() as u64) < min_p
    {
        return Err(OrchError::bad_request(format!(
            "parameter '{path}' must have at least {min_p} properties"
        )));
    }
    if let Some(max_p) = s_obj.get("maxProperties").and_then(|v| v.as_u64())
        && (obj.len() as u64) > max_p
    {
        return Err(OrchError::bad_request(format!(
            "parameter '{path}' cannot exceed {max_p} properties"
        )));
    }

    if let Some(req_arr) = s_obj.get("required").and_then(|v| v.as_array()) {
        for r in req_arr {
            if let Some(rk) = r.as_str()
                && !obj.contains_key(rk)
            {
                return Err(OrchError::bad_request(format!(
                    "missing required parameter '{path}.{rk}'"
                )));
            }
        }
    }

    // Default `additionalProperties` to `false` for security unless explicitly set to `true`
    let allow_additional = s_obj
        .get("additionalProperties")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    for (k, v) in obj {
        if k.contains('\0') {
            return Err(OrchError::bad_request(format!(
                "parameter key under '{path}' cannot contain NUL byte"
            )));
        }
        let child_path = SchemaPath::Field(path, k);
        if let Some(p_schema) = props.and_then(|p| p.get(k)) {
            validate_value_against_schema(p_schema, v, &child_path)?;
        } else if !allow_additional {
            return Err(OrchError::bad_request(format!(
                "unexpected parameter '{child_path}' not declared in tool schema"
            )));
        } else {
            reject_nul_recursive(v, &child_path)?;
        }
    }
    Ok(())
}

fn value_matches_json_type(val: &Value, expected: &str) -> bool {
    match expected {
        "string" => val.is_string(),
        "integer" => val.as_i64().is_some(),
        "number" => val.as_f64().is_some(),
        "boolean" => val.is_boolean(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        "null" => val.is_null(),
        _ => false,
    }
}

fn check_numeric_bounds(
    num: &serde_json::Number,
    s_obj: &Map<String, Value>,
    path: &SchemaPath<'_>,
) -> Result<()> {
    const BOUNDS: [(&str, bool, bool, &str); 4] = [
        ("minimum", true, false, ">="),
        ("exclusiveMinimum", true, true, ">"),
        ("maximum", false, false, "<="),
        ("exclusiveMaximum", false, true, "<"),
    ];
    for &(kw, is_min, exclusive, op) in &BOUNDS {
        let Some(bound) = s_obj.get(kw) else {
            continue;
        };
        let failed = if let (Some(n), Some(bi)) = (num.as_i64(), bound.as_i64()) {
            match (is_min, exclusive) {
                (true, false) => n < bi,
                (true, true) => n <= bi,
                (false, false) => n > bi,
                (false, true) => n >= bi,
            }
        } else if let (Some(nf), Some(bf)) = (num.as_f64(), bound.as_f64()) {
            match (is_min, exclusive) {
                (true, false) => nf < bf,
                (true, true) => nf <= bf,
                (false, false) => nf > bf,
                (false, true) => nf >= bf,
            }
        } else {
            false
        };
        if failed {
            return Err(OrchError::bad_request(format!(
                "parameter '{path}' must be {op} {bound}"
            )));
        }
    }
    Ok(())
}

fn validate_value_against_schema(
    schema: &Value,
    val: &Value,
    path: &SchemaPath<'_>,
) -> Result<()> {
    let Some(s_obj) = schema.as_object() else {
        return reject_nul_recursive(val, path);
    };

    if let Some(const_val) = s_obj.get("const")
        && val != const_val
    {
        return Err(OrchError::bad_request(format!(
            "parameter '{path}' must equal {const_val}"
        )));
    }

    if let Some(enum_vals) = s_obj.get("enum").and_then(|v| v.as_array())
        && !enum_vals.contains(val)
    {
        return Err(OrchError::bad_request(format!(
            "parameter '{path}' value {val} is not in allowed enum set"
        )));
    }

    if let Some(type_decl) = s_obj.get("type") {
        match type_decl {
            Value::String(expected) => {
                if !value_matches_json_type(val, expected) {
                    return Err(OrchError::bad_request(format!(
                        "parameter '{path}' must be of type '{expected}'"
                    )));
                }
            }
            Value::Array(allowed) => {
                let matched = allowed
                    .iter()
                    .filter_map(|v| v.as_str())
                    .any(|t| value_matches_json_type(val, t));
                if !matched {
                    return Err(OrchError::bad_request(format!(
                        "parameter '{path}' does not match allowed types {type_decl}"
                    )));
                }
            }
            _ => {}
        }
    }

    match val {
        Value::String(s) => {
            if s.contains('\0') {
                return Err(OrchError::bad_request(format!(
                    "parameter '{path}' cannot contain NUL byte"
                )));
            }
            let min_len = s_obj.get("minLength").and_then(|v| v.as_u64());
            let max_len = s_obj.get("maxLength").and_then(|v| v.as_u64());
            if min_len.is_some() || max_len.is_some() {
                let char_len = s.chars().count() as u64;
                if let Some(min_l) = min_len
                    && char_len < min_l
                {
                    return Err(OrchError::bad_request(format!(
                        "parameter '{path}' length must be >= {min_l}"
                    )));
                }
                if let Some(max_l) = max_len
                    && char_len > max_l
                {
                    return Err(OrchError::bad_request(format!(
                        "parameter '{path}' length must be <= {max_l}"
                    )));
                }
            }
        }
        Value::Number(num) => {
            check_numeric_bounds(num, s_obj, path)?;
        }
        Value::Array(arr) => {
            if let Some(min_items) = s_obj.get("minItems").and_then(|v| v.as_u64())
                && (arr.len() as u64) < min_items
            {
                return Err(OrchError::bad_request(format!(
                    "parameter '{path}' must have at least {min_items} items"
                )));
            }
            if let Some(max_items) = s_obj.get("maxItems").and_then(|v| v.as_u64())
                && (arr.len() as u64) > max_items
            {
                return Err(OrchError::bad_request(format!(
                    "parameter '{path}' cannot exceed {max_items} items"
                )));
            }
            if let Some(item_schema) = s_obj.get("items") {
                for (idx, elem) in arr.iter().enumerate() {
                    validate_value_against_schema(item_schema, elem, &SchemaPath::Index(path, idx))?;
                }
            } else {
                for (idx, elem) in arr.iter().enumerate() {
                    reject_nul_recursive(elem, &SchemaPath::Index(path, idx))?;
                }
            }
        }
        Value::Object(m) => {
            // Only enforce object-level schema constraints if this schema actually specifies
            // object keywords (`type: "object"` / `properties` / `required` / `additionalProperties` /
            // `minProperties` / `maxProperties`), so untyped `{}` schemas (e.g. SQLite named params)
            // still permit arbitrary JSON maps while rejecting NUL bytes recursively.
            let is_object_schema = s_obj.contains_key("properties")
                || s_obj.contains_key("required")
                || s_obj.contains_key("additionalProperties")
                || s_obj.contains_key("minProperties")
                || s_obj.contains_key("maxProperties")
                || s_obj.get("type").is_some_and(|t| match t {
                    Value::String(s) => s == "object",
                    Value::Array(a) => a.iter().any(|x| x.as_str() == Some("object")),
                    _ => false,
                });
            if is_object_schema {
                validate_object_against_schema(schema, m, path)?;
            } else {
                reject_nul_recursive(val, path)?;
            }
        }
        Value::Bool(_) | Value::Null => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn schema_validator_and_argv_binder_block_injection_and_escape() {
        let exec_tool = SandboxToolSpec {
            name: "grep_word".to_string(),
            description: "Search a word inside /data/docs".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "pattern": { "type": "string", "minLength": 1, "maxLength": 64 },
                    "ignore_case": { "type": "boolean" }
                },
                "required": ["pattern"]
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/usr/bin/grep".to_string(),
                args: vec![
                    ArgSpec::FlagIfTrue {
                        name: "ignore_case".to_string(),
                        flag: "-i".to_string(),
                    },
                    ArgSpec::Literal {
                        value: "--".to_string(),
                    },
                    ArgSpec::Param {
                        name: "pattern".to_string(),
                        prefix: None,
                        omit_if_empty: false,
                    },
                    ArgSpec::Literal {
                        value: "/data/docs/file.txt".to_string(),
                    },
                ],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: BTreeMap::new(),
                workdir: "/workspace".to_string(),
                timeout_ms: Some(5000),
                output_format: ToolOutputFormat::Text,
            },
        };
        validate_tool_spec(&exec_tool).unwrap();

        // Injection payload becomes a single literal argv element (never shell-interpreted!)
        let act = validate_and_materialize(
            &exec_tool,
            &json!({ "pattern": "; rm -rf /workspace #", "ignore_case": true }),
        )
        .unwrap();
        match act {
            MaterializedAction::Exec { req, .. } => {
                assert_eq!(
                    req.command,
                    vec![
                        "/usr/bin/grep",
                        "-i",
                        "--",
                        "; rm -rf /workspace #",
                        "/data/docs/file.txt"
                    ]
                );
            }
            _ => panic!("expected Exec"),
        }

        // Undeclared extra field rejected (`additionalProperties` defaults to false)
        assert!(
            validate_and_materialize(&exec_tool, &json!({ "pattern": "ok", "evil": 1 })).is_err()
        );
        // Missing required field rejected
        assert!(validate_and_materialize(&exec_tool, &json!({})).is_err());

        // Confined FsRead rejects path traversal
        let fs_tool = SandboxToolSpec {
            name: "read_report".to_string(),
            description: "Read report file".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "file": { "type": "string", "minLength": 1 } },
                "required": ["file"]
            }),
            binding: ToolBinding::FsRead {
                base_dir: "/workspace/reports".to_string(),
                path_template: "/workspace/reports/{{file}}".to_string(),
                max_bytes: 1024,
                allow_subpaths: false,
            },
        };
        validate_tool_spec(&fs_tool).unwrap();
        assert!(validate_and_materialize(&fs_tool, &json!({ "file": "../secret.txt" })).is_err());
        assert!(validate_and_materialize(&fs_tool, &json!({ "file": "sub/a.txt" })).is_err());
        let ok_fs = validate_and_materialize(&fs_tool, &json!({ "file": "q1.md" })).unwrap();
        match ok_fs {
            MaterializedAction::FsRead(r) => assert_eq!(r.path, "/workspace/reports/q1.md"),
            _ => panic!("expected FsRead"),
        }

        // Standard workspace preset allows nested subpaths under /workspace while blocking escapes & root delete!
        let std_type = SandboxType::standard_workspace(
            "std_ws",
            "p",
            crate::model::TypeSessionMode::Stateful,
            false,
            true,
            "/workspace/data.db",
        );
        validate_sandbox_type(&std_type).unwrap();
        let fs_read_spec = std_type.tools.iter().find(|t| t.name == "fs_read").unwrap();
        let fs_list_spec = std_type.tools.iter().find(|t| t.name == "fs_list").unwrap();
        let fs_del_spec = std_type.tools.iter().find(|t| t.name == "fs_delete").unwrap();

        match validate_and_materialize(fs_read_spec, &json!({ "path": "a/b/c.txt" })).unwrap() {
            MaterializedAction::FsRead(r) => assert_eq!(r.path, "/workspace/a/b/c.txt"),
            _ => panic!("expected FsRead"),
        }
        match validate_and_materialize(fs_read_spec, &json!({ "path": "/workspace/x/y.md" }))
            .unwrap()
        {
            MaterializedAction::FsRead(r) => assert_eq!(r.path, "/workspace/x/y.md"),
            _ => panic!("expected FsRead"),
        }
        match validate_and_materialize(fs_list_spec, &json!({})).unwrap() {
            MaterializedAction::FsList(r) => assert_eq!(r.path, "/workspace"),
            _ => panic!("expected FsList"),
        }
        assert!(validate_and_materialize(fs_read_spec, &json!({ "path": "/etc/passwd" })).is_err());
        assert!(
            validate_and_materialize(fs_read_spec, &json!({ "path": "a/../../etc/passwd" }))
                .is_err()
        );
        assert!(validate_and_materialize(fs_del_spec, &json!({ "path": "/workspace" })).is_err());
        assert!(validate_and_materialize(fs_del_spec, &json!({ "path": "." })).is_err());
    }

    #[test]
    fn registration_validator_blocks_unsafe_bindings_and_bad_schemas() {
        // 1) Reserved `sandbox_id` parameter rejected
        let bad_reserved = SandboxToolSpec {
            name: "t1".to_string(),
            description: "desc".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "sandbox_id": { "type": "string" } }
            }),
            binding: ToolBinding::FsList {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace".to_string(),
                allow_subpaths: false,
            },
        };
        assert!(validate_tool_spec(&bad_reserved).is_err());

        // 2) `required` referencing undeclared property rejected
        let bad_req = SandboxToolSpec {
            name: "t2".to_string(),
            description: "desc".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "a": { "type": "string" } },
                "required": ["missing_prop"]
            }),
            binding: ToolBinding::FsList {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace".to_string(),
                allow_subpaths: false,
            },
        };
        assert!(validate_tool_spec(&bad_req).is_err());

        // 3) Static path_template escaping base_dir rejected at registration time
        let bad_escape = SandboxToolSpec {
            name: "t3".to_string(),
            description: "desc".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "f": { "type": "string" } }
            }),
            binding: ToolBinding::FsRead {
                base_dir: "/workspace/reports".to_string(),
                path_template: "/workspace/secrets/{{f}}".to_string(),
                max_bytes: 1024,
                allow_subpaths: false,
            },
        };
        assert!(validate_tool_spec(&bad_escape).is_err());

        // 4) Forbidden env keys (exact + prefix) & malformed env keys rejected
        for env_key in [
            "LD_PRELOAD",
            "LD_DEBUG",
            "DYLD_INSERT_LIBRARIES",
            "RSANDBOX_CUSTOM",
            "NODE_OPTIONS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "GIT_SSH_COMMAND",
            "PATH",
            "BAD=KEY",
            "1BAD",
        ] {
            let mut env_params = BTreeMap::new();
            env_params.insert(env_key.to_string(), "v".to_string());
            let bad_env = SandboxToolSpec {
                name: "t4".to_string(),
                description: "desc".to_string(),
                input_schema: json!({
                    "type": "object",
                    "properties": { "v": { "type": "string" } }
                }),
                binding: ToolBinding::ExecArgv {
                    executable: "/bin/echo".to_string(),
                    args: Vec::new(),
                    stdin_param: None,
                    env_params,
                    keychain_env: BTreeMap::new(),
                    workdir: "/workspace".to_string(),
                    timeout_ms: None,
                    output_format: ToolOutputFormat::Text,
                },
            };
            assert!(
                validate_tool_spec(&bad_env).is_err(),
                "expected env key '{env_key}' to be rejected"
            );
        }

        // 5) Empty FlagIfTrue flag & double-underscore ident rejected
        let bad_flag = SandboxToolSpec {
            name: "t5".to_string(),
            description: "desc".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "f": { "type": "boolean" } }
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/echo".to_string(),
                args: vec![ArgSpec::FlagIfTrue {
                    name: "f".to_string(),
                    flag: "   ".to_string(),
                }],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: BTreeMap::new(),
                workdir: "/workspace".to_string(),
                timeout_ms: None,
                output_format: ToolOutputFormat::Text,
            },
        };
        assert!(validate_tool_spec(&bad_flag).is_err());

        let bad_ident = SandboxToolSpec {
            name: "bad__name".to_string(),
            description: "desc".to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            binding: ToolBinding::FsList {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace".to_string(),
                allow_subpaths: false,
            },
        };
        assert!(validate_tool_spec(&bad_ident).is_err());

        // 6) Unsupported JSON Schema keywords rejected at registration time
        let bad_kw = SandboxToolSpec {
            name: "t6".to_string(),
            description: "desc".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "x": { "type": "string", "pattern": "^[a-z]+$" } }
            }),
            binding: ToolBinding::FsList {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace".to_string(),
                allow_subpaths: false,
            },
        };
        assert!(validate_tool_spec(&bad_kw).is_err());

        // 7) Verify tool annotations derivation (including dynamic append_param -> idempotentHint=false)
        assert_eq!(
            tool_annotations(&ToolBinding::FsRead {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace/a".to_string(),
                max_bytes: 64,
                allow_subpaths: false,
            })["readOnlyHint"],
            true
        );
        assert_eq!(
            tool_annotations(&ToolBinding::FsWrite {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace/a".to_string(),
                content_param: "c".to_string(),
                append: false,
                append_param: None,
                allow_subpaths: false,
            })["idempotentHint"],
            true
        );
        assert_eq!(
            tool_annotations(&ToolBinding::FsWrite {
                base_dir: "/workspace".to_string(),
                path_template: "/workspace/a".to_string(),
                content_param: "c".to_string(),
                append: false,
                append_param: Some("append".to_string()),
                allow_subpaths: false,
            })["idempotentHint"],
            false
        );
    }

    #[test]
    fn keychain_arg_and_env_validation_and_materialization() {
        let mut kc_env = BTreeMap::new();
        kc_env.insert("GITLAB_TOKEN".to_string(), "gitlab.password".to_string());
        let tool = SandboxToolSpec {
            name: "gl_clone".to_string(),
            description: "Run git command with injected keychain credential".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "minLength": 1 }
                },
                "required": ["repo"]
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/usr/bin/env".to_string(),
                args: vec![
                    ArgSpec::Keychain {
                        key: "gitlab.password".to_string(),
                        prefix: Some("--token=".to_string()),
                    },
                    ArgSpec::Keychain {
                        key: "aws/prod/key".to_string(),
                        prefix: Some("--aws-key".to_string()),
                    },
                    ArgSpec::Param {
                        name: "repo".to_string(),
                        prefix: None,
                        omit_if_empty: false,
                    },
                ],
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: kc_env,
                workdir: "/workspace".to_string(),
                timeout_ms: Some(5000),
                output_format: ToolOutputFormat::Text,
            },
        };
        validate_tool_spec(&tool).unwrap();

        match validate_and_materialize(&tool, &json!({ "repo": "my-org/app" })).unwrap() {
            MaterializedAction::Exec {
                req,
                keychain_argv_slots,
                keychain_env_map,
                ..
            } => {
                assert_eq!(
                    req.command,
                    vec!["/usr/bin/env", "", "--aws-key", "", "my-org/app"]
                );
                assert_eq!(keychain_argv_slots.len(), 2);
                assert_eq!(keychain_argv_slots[0].argv_index, 1);
                assert_eq!(keychain_argv_slots[0].key, "gitlab.password");
                assert_eq!(
                    keychain_argv_slots[0].inline_prefix.as_deref(),
                    Some("--token=")
                );
                assert_eq!(keychain_argv_slots[1].argv_index, 3);
                assert_eq!(keychain_argv_slots[1].key, "aws/prod/key");
                assert_eq!(keychain_argv_slots[1].inline_prefix, None);
                assert_eq!(
                    keychain_env_map.get("GITLAB_TOKEN").map(String::as_str),
                    Some("gitlab.password")
                );
            }
            _ => panic!("expected Exec"),
        }

        // Forbidden env key MUST be rejected at registration time!
        let mut bad_env = BTreeMap::new();
        bad_env.insert(
            "RSANDBOX_KEYCHAIN_TOKEN".to_string(),
            "gitlab.password".to_string(),
        );
        let bad_tool = SandboxToolSpec {
            name: "bad_kc".to_string(),
            description: "bad".to_string(),
            input_schema: json!({ "type": "object", "properties": {} }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/echo".to_string(),
                args: Vec::new(),
                stdin_param: None,
                env_params: BTreeMap::new(),
                keychain_env: bad_env,
                workdir: "/workspace".to_string(),
                timeout_ms: None,
                output_format: ToolOutputFormat::Text,
            },
        };
        assert!(validate_tool_spec(&bad_tool).is_err());

        // Overlap between env_params and keychain_env MUST be rejected!
        let mut ep = BTreeMap::new();
        ep.insert("API_TOKEN".to_string(), "tok".to_string());
        let mut ke = BTreeMap::new();
        ke.insert("API_TOKEN".to_string(), "prod/token".to_string());
        let overlap_tool = SandboxToolSpec {
            name: "overlap_kc".to_string(),
            description: "bad overlap".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": { "tok": { "type": "string" } }
            }),
            binding: ToolBinding::ExecArgv {
                executable: "/bin/echo".to_string(),
                args: Vec::new(),
                stdin_param: None,
                env_params: ep,
                keychain_env: ke,
                workdir: "/workspace".to_string(),
                timeout_ms: None,
                output_format: ToolOutputFormat::Text,
            },
        };
        assert!(validate_tool_spec(&overlap_tool).is_err());
    }
}
