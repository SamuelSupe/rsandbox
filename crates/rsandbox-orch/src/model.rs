use chrono::{DateTime, Utc};
use rsandbox::config::{ExecResourceUsage, MountAccessMode, NetworkPolicy, ResourceLimits, StorageDriverKind};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

const fn default_true() -> bool { true }
const fn default_u64<const V: u64>() -> u64 { V }
pub(crate) const fn default_fs_max_bytes() -> usize { 4 * 1024 * 1024 }
fn is_false(b: &bool) -> bool { !*b }
fn default_image_name() -> String { "default".to_string() }
fn default_workdir() -> String { "/workspace".to_string() }
fn default_ha_mode() -> String { "local".to_string() }
fn default_shutdown_mode() -> ShutdownMode { ShutdownMode::Hibernate }
fn default_sqlite_db_path() -> String { rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.to_string() }
fn default_sqlite_max_rows() -> usize { rsandbox::storage::sqlite::DEFAULT_SQLITE_MAX_ROWS }
fn default_glob_max_results() -> usize { rsandbox::storage::patch::DEFAULT_GLOB_MAX_RESULTS }
fn default_grep_max_matches() -> usize { rsandbox::storage::patch::DEFAULT_GREP_MAX_MATCHES }
fn default_grep_max_file_bytes() -> usize { rsandbox::storage::patch::DEFAULT_GREP_MAX_FILE_BYTES }

macro_rules! redacted_debug {
    ($ty:ty; fields: [$($f:ident),* $(,)?]; redact_str: [$($rs:ident),* $(,)?]; redact_opt: [$($ro:ident),* $(,)?]) => {
        impl std::fmt::Debug for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                let mut d = f.debug_struct(stringify!($ty));
                $( d.field(stringify!($f), &self.$f); )*
                $( let _ = &self.$rs; d.field(stringify!($rs), &"[REDACTED]"); )*
                $( d.field(stringify!($ro), &self.$ro.as_ref().map(|_| "[REDACTED]")); )*
                d.finish()
            }
        }
    };
}

/// Defines a Worker RPC request carrying `(sandbox_id, rsandbox_id, lease_epoch, kek_b64)` with
/// automatic `kek_b64` redaction in `Debug`.
macro_rules! worker_kek_rpc {
    ($name:ident; debug: [$($df:ident),*]; redact_opt: [$($ro:ident),*]; { $( $(#[$a:meta])* $f:ident : $t:ty ),* $(,)? }) => {
        #[derive(Clone, Serialize, Deserialize)]
        pub struct $name {
            pub sandbox_id: String,
            pub rsandbox_id: String,
            pub lease_epoch: u64,
            $( $(#[$a])* pub $f: $t, )*
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub kek_b64: Option<String>,
        }
        redacted_debug!($name; fields: [sandbox_id, rsandbox_id, lease_epoch $(, $df)*]; redact_str: []; redact_opt: [$($ro,)* kek_b64]);
    };
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStrategy { #[default] WriteBack, WriteThrough }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeKind { ObjectStoreRo, ObjectStoreRw, HostPath }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMountRequest {
    pub name: String,
    pub kind: VolumeKind,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub mode: Option<MountAccessMode>,
    #[serde(default)] pub allow_exec: bool,
    #[serde(default)] pub plaintext: bool,
}

impl VolumeMountRequest {
    pub fn resolved_target(&self) -> String { self.target.clone().unwrap_or_else(|| format!("/data/{}", self.name)) }
    pub fn resolved_mode(&self) -> MountAccessMode {
        self.mode.unwrap_or(match self.kind {
            VolumeKind::ObjectStoreRo | VolumeKind::HostPath => MountAccessMode::Ro,
            VolumeKind::ObjectStoreRw => MountAccessMode::Rw,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub name: String,
    #[serde(default = "default_image_name")] pub image: String,
    #[serde(default)] pub writable_rootfs: bool,
    #[serde(default)] pub storage_driver: StorageDriverKind,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub allow_cmds: Option<Vec<String>>,
    #[serde(default)] pub network_policy: NetworkPolicy,
    #[serde(default)] pub bind_cli_net: Vec<String>,
    #[serde(default = "default_u64::<64>")] pub max_net_mb: u64,
    #[serde(default)] pub allow_private_net: bool,
    #[serde(default)] pub limits: ResourceLimits,
    #[serde(default)] pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub key_ref: Option<String>,
    #[serde(default)] pub sync_strategy: SyncStrategy,
    #[serde(default = "default_u64::<30>")] pub checkpoint_interval_secs: u64,
    #[serde(default = "default_u64::<300>")] pub idle_ttl_secs: u64,
    #[serde(default)] pub min_warm_pool: usize,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default)] pub default_mounts: Vec<VolumeMountRequest>,
    #[serde(default)] pub node_selector: BTreeMap<String, String>,
    #[serde(default = "Utc::now")] pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    WarmPooled, Created, Provisioning, Running, Hibernating, Hibernated,
    Stopping, Stopped, Migrating, Terminating, Terminated, Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownMode { Hibernate, Stop, Destroy }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeSessionMode { #[default] Stateful, Ephemeral }

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolOutputFormat { #[default] Text, Json }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArgSpec {
    Literal { value: String },
    Param {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] prefix: Option<String>,
        #[serde(default)] omit_if_empty: bool,
    },
    FlagIfTrue { name: String, flag: String },
    Keychain {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] prefix: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolBinding {
    ExecArgv {
        executable: String,
        #[serde(default)] args: Vec<ArgSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")] stdin_param: Option<String>,
        #[serde(default)] env_params: BTreeMap<String, String>,
        #[serde(default)] keychain_env: BTreeMap<String, String>,
        #[serde(default = "default_workdir")] workdir: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] timeout_ms: Option<u64>,
        #[serde(default)] output_format: ToolOutputFormat,
    },
    FsRead {
        base_dir: String, path_template: String,
        #[serde(default = "default_fs_max_bytes")] max_bytes: usize,
        #[serde(default)] allow_subpaths: bool,
        #[serde(default)] multimodal: bool,
    },
    FsWrite {
        base_dir: String, path_template: String, content_param: String,
        #[serde(default)] append: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")] append_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] encoding_param: Option<String>,
        #[serde(default)] allow_subpaths: bool,
    },
    FsList { base_dir: String, path_template: String, #[serde(default)] allow_subpaths: bool },
    FsDelete {
        base_dir: String, path_template: String,
        #[serde(default)] recursive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")] recursive_param: Option<String>,
        #[serde(default)] allow_subpaths: bool,
    },
    FsPatch { base_dir: String, path_template: String, #[serde(default)] allow_subpaths: bool },
    FsGrep {
        base_dir: String,
        #[serde(default = "default_grep_max_matches")] max_matches: usize,
        #[serde(default = "default_grep_max_file_bytes")] max_file_bytes: usize,
    },
    FsGlob { base_dir: String, #[serde(default = "default_glob_max_results")] max_results: usize },
    SessionExec {
        session_kind: SessionKind,
        #[serde(default = "default_workdir")] workdir: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] timeout_ms: Option<u64>,
        #[serde(default)] auto_attach_images: bool,
    },
    ServiceControl {
        #[serde(default = "default_workdir")] workdir: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")] allowed_executables: Vec<String>,
    },
    SandboxFork { #[serde(default)] allow_copy_keychain: bool },
    SqliteQuery {
        #[serde(default = "default_sqlite_db_path")] db_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] sql: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] sql_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] params_param: Option<String>,
        #[serde(default = "default_sqlite_max_rows")] max_rows: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")] timeout_ms: Option<u64>,
    },
    SqliteExec {
        #[serde(default = "default_sqlite_db_path")] db_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] sql: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] sql_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] params_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] statements_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] timeout_ms: Option<u64>,
    },
    SqliteSchema { #[serde(default = "default_sqlite_db_path")] db_path: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxToolSpec {
    pub name: String,
    pub description: String,
    pub input_schema: serde_json::Value,
    pub binding: ToolBinding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxType {
    pub name: String,
    #[serde(default)] pub description: String,
    pub profile: String,
    #[serde(default)] pub session_mode: TypeSessionMode,
    #[serde(default)] pub default_mounts: Vec<VolumeMountRequest>,
    pub tools: Vec<SandboxToolSpec>,
    #[serde(default = "Utc::now")] pub updated_at: DateTime<Utc>,
}

fn obj_schema(props: serde_json::Value, req: &[&str]) -> serde_json::Value {
    let mut obj = serde_json::Map::from_iter([
        ("type".into(), json!("object")),
        ("properties".into(), props),
        ("additionalProperties".into(), json!(false)),
    ]);
    if !req.is_empty() { obj.insert("required".into(), json!(req)); }
    serde_json::Value::Object(obj)
}

fn mk_tool(name: &str, desc: impl Into<String>, props: serde_json::Value, req: &[&str], binding: ToolBinding) -> SandboxToolSpec {
    SandboxToolSpec { name: name.into(), description: desc.into(), input_schema: obj_schema(props, req), binding }
}

fn ws_fs_list(desc: &str, path_desc: &str) -> SandboxToolSpec {
    mk_tool("fs_list", desc, json!({ "path": { "type": "string", "description": path_desc } }), &[], ToolBinding::FsList {
        base_dir: "/workspace".into(), path_template: "/workspace/{{path}}".into(), allow_subpaths: true,
    })
}

fn ws_fs_read(desc: &str, path_desc: &str) -> SandboxToolSpec {
    mk_tool("fs_read", desc, json!({ "path": { "type": "string", "minLength": 1, "description": path_desc } }), &["path"], ToolBinding::FsRead {
        base_dir: "/workspace".into(), path_template: "/workspace/{{path}}".into(),
        max_bytes: default_fs_max_bytes(), allow_subpaths: true, multimodal: true,
    })
}

fn ws_fs_write(desc: &str, with_encoding: bool) -> SandboxToolSpec {
    let mut props = json!({
        "path": { "type": "string", "minLength": 1, "description": "Target file path inside /workspace" },
        "content": { "type": "string", "description": if with_encoding { "UTF-8 text or Base64-encoded bytes when encoding='base64'" } else { "UTF-8 file content to write" } },
        "append": { "type": "boolean", "description": "Append to the file instead of overwriting (default: false)" }
    });
    if with_encoding {
        props["encoding"] = json!({ "type": "string", "enum": ["utf-8", "base64"], "description": "Content encoding (default: 'utf-8')" });
    }
    mk_tool("fs_write", desc, props, &["path", "content"], ToolBinding::FsWrite {
        base_dir: "/workspace".into(), path_template: "/workspace/{{path}}".into(), content_param: "content".into(),
        append: false, append_param: Some("append".into()), encoding_param: with_encoding.then(|| "encoding".into()), allow_subpaths: true,
    })
}

fn ws_fs_delete() -> SandboxToolSpec {
    mk_tool("fs_delete", "Delete a file or directory inside /workspace (cannot delete /workspace root)", json!({
        "path": { "type": "string", "minLength": 1, "description": "Target file or directory path inside /workspace" },
        "recursive": { "type": "boolean", "description": "Recursively delete directories (default: false)" }
    }), &["path"], ToolBinding::FsDelete {
        base_dir: "/workspace".into(), path_template: "/workspace/{{path}}".into(),
        recursive: false, recursive_param: Some("recursive".into()), allow_subpaths: true,
    })
}

fn ws_fs_glob(desc: &str, include_dirs_prop: bool) -> SandboxToolSpec {
    let mut props = json!({
        "pattern": { "type": "string", "minLength": 1, "description": "Glob pattern relative to base_path (e.g. '**/*.py')" },
        "base_path": { "type": "string", "description": "Optional directory inside /workspace (defaults to /workspace)" },
        "max_results": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum entries to return (default: 500)" }
    });
    if include_dirs_prop {
        props["include_dirs"] = json!({ "type": "boolean", "description": "Include matching directories in results (default: false)" });
    }
    mk_tool("fs_glob", desc, props, &["pattern"], ToolBinding::FsGlob { base_dir: "/workspace".into(), max_results: default_glob_max_results() })
}

fn ws_fs_grep() -> SandboxToolSpec {
    mk_tool("fs_grep", "Search text or regex matches across files inside /workspace with optional glob filter and context lines", json!({
        "pattern": { "type": "string", "minLength": 1, "description": "Regex or literal search pattern" },
        "fixed_strings": { "type": "boolean", "description": "Treat pattern as a literal string instead of regex (default: false)" },
        "case_insensitive": { "type": "boolean", "description": "Case-insensitive matching (default: false)" },
        "base_path": { "type": "string", "description": "Optional directory inside /workspace (defaults to /workspace)" },
        "glob": { "type": "string", "description": "Optional file glob filter (e.g. '*.rs' or 'src/**/*.ts')" },
        "context_before": { "type": "integer", "minimum": 0, "maximum": 5, "description": "Context lines before each match (0..5)" },
        "context_after": { "type": "integer", "minimum": 0, "maximum": 5, "description": "Context lines after each match (0..5)" },
        "max_matches": { "type": "integer", "minimum": 1, "maximum": 2000, "description": "Maximum matches to return (default: 100)" }
    }), &["pattern"], ToolBinding::FsGrep {
        base_dir: "/workspace".into(), max_matches: default_grep_max_matches(), max_file_bytes: default_grep_max_file_bytes(),
    })
}

fn ws_fs_patch() -> SandboxToolSpec {
    mk_tool("fs_patch", "Atomically patch an existing UTF-8 file in /workspace using exact search_replace edits or strict unified_diff", json!({
        "path": { "type": "string", "minLength": 1, "description": "Target file path inside /workspace" },
        "mode": { "type": "string", "enum": ["search_replace", "unified_diff"], "description": "Patch mode (inferred from edits/diff if omitted)" },
        "edits": {
            "type": "array", "minItems": 1, "maxItems": 200,
            "description": "Ordered exact search-and-replace edits for mode='search_replace'",
            "items": {
                "type": "object",
                "properties": {
                    "old_string": { "type": "string", "minLength": 1 }, "new_string": { "type": "string" },
                    "replace_all": { "type": "boolean" }, "expected_occurrences": { "type": "integer", "minimum": 1 }
                },
                "required": ["old_string", "new_string"], "additionalProperties": false
            }
        },
        "diff": { "type": "string", "minLength": 1, "description": "Unified diff text for mode='unified_diff'" },
        "dry_run": { "type": "boolean", "description": "Preview patch diff and stats without modifying disk (default: false)" }
    }), &["path"], ToolBinding::FsPatch { base_dir: "/workspace".into(), path_template: "/workspace/{{path}}".into(), allow_subpaths: true })
}

fn ws_session_exec(name: &str, desc: &str, kind: SessionKind, timeout_ms: u64, auto_attach: bool) -> SandboxToolSpec {
    let mut props = json!({
        "code": { "type": "string", "minLength": 1, "description": "Code or commands to execute in the persistent session" },
        "session_id": { "type": "string", "description": "Optional specific session ID to target" },
        "reset": { "type": "boolean", "description": "Reset the session state before executing" },
        "timeout_ms": { "type": "integer", "minimum": 100, "maximum": 300000, "description": format!("Execution timeout in milliseconds (default: {timeout_ms})") }
    });
    if auto_attach {
        props["auto_attach_images"] = json!({ "type": "boolean", "description": "Auto-attach newly created PNG/JPEG/WebP charts in /workspace (default: true)" });
    }
    mk_tool(name, desc, props, &["code"], ToolBinding::SessionExec {
        session_kind: kind, workdir: "/workspace".into(), timeout_ms: Some(timeout_ms), auto_attach_images: auto_attach,
    })
}

fn ws_service_manage() -> SandboxToolSpec {
    mk_tool("service_manage", "Start, list, read logs from, or stop managed background services inside the sandbox", json!({
        "action": { "type": "string", "enum": ["start", "list", "logs", "stop"], "description": "Service operation to perform" },
        "name": { "type": "string", "minLength": 1, "description": "Service name (required for start, logs, stop)" },
        "command": { "type": "array", "minItems": 1, "maxItems": 64, "items": { "type": "string" }, "description": "Argv command to launch for action='start'" },
        "workdir": { "type": "string", "description": "Working directory inside sandbox (default: /workspace)" },
        "ready_regex": { "type": "string", "description": "Optional regex matched against stdout/stderr to mark service ready" },
        "wait_ready_ms": { "type": "integer", "minimum": 100, "maximum": 30000, "description": "Optional wait duration in ms for ready_regex match" },
        "tail": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Number of trailing log lines for action='logs'" },
        "since_seq": { "type": "integer", "minimum": 0, "description": "Fetch logs strictly after this sequence number for action='logs'" }
    }), &["action"], ToolBinding::ServiceControl { workdir: "/workspace".into(), allowed_executables: Vec::new() })
}

fn sqlite_tools(db_path: &str, read_only: bool) -> Vec<SandboxToolSpec> {
    let mut tools = vec![
        mk_tool("sqlite_schema", format!("Inspect tables, views, columns, and indexes in SQLite database '{db_path}'"), json!({}), &[], ToolBinding::SqliteSchema { db_path: db_path.into() }),
        mk_tool("sqlite_query", format!("Execute a strictly read-only parameterized SQL SELECT query against '{db_path}'"), json!({
            "sql": { "type": "string", "minLength": 1, "description": "Read-only SQL SELECT query (supports ?1 or :name placeholders)" },
            "params": { "description": "Optional JSON array (positional) or object (named) bound parameters" }
        }), &["sql"], ToolBinding::SqliteQuery {
            db_path: db_path.into(), sql: None, sql_param: Some("sql".into()),
            params_param: Some("params".into()), max_rows: default_sqlite_max_rows(), timeout_ms: Some(10_000),
        }),
    ];
    if !read_only {
        tools.push(mk_tool("sqlite_exec", format!("Execute parameterized write SQL (DDL/DML) or an atomic multi-statement transaction against '{db_path}'"), json!({
            "sql": { "type": "string", "minLength": 1, "description": "Single parameterized SQL statement (or DDL script)" },
            "params": { "description": "Optional JSON array (positional) or object (named) bound parameters for 'sql'" },
            "statements": {
                "type": "array", "maxItems": 200, "description": "Optional atomic transaction batch of { sql, params } objects",
                "items": { "type": "object", "properties": { "sql": { "type": "string", "minLength": 1 }, "params": {} }, "required": ["sql"], "additionalProperties": false }
            }
        }), &[], ToolBinding::SqliteExec {
            db_path: db_path.into(), sql: None, sql_param: Some("sql".into()),
            params_param: Some("params".into()), statements_param: Some("statements".into()), timeout_ms: Some(15_000),
        }));
    }
    tools
}

impl SandboxType {
    fn build(name: impl Into<String>, desc: impl Into<String>, profile: impl Into<String>, session_mode: TypeSessionMode, tools: Vec<SandboxToolSpec>) -> Self {
        Self { name: name.into(), description: desc.into(), profile: profile.into(), session_mode, default_mounts: Vec::new(), tools, updated_at: Utc::now() }
    }

    pub fn standard_workspace(
        name: impl Into<String>, profile: impl Into<String>, session_mode: TypeSessionMode,
        read_only: bool, include_sqlite: bool, db_path: impl Into<String>,
    ) -> Self {
        let db_path = db_path.into();
        let mut tools = vec![
            ws_fs_list("List files and directories inside the sandbox /workspace directory", "Optional relative path inside /workspace (defaults to /workspace root)"),
            ws_fs_read("Read a file inside the sandbox /workspace directory", "File path inside /workspace (e.g. 'notes/report.md' or '/workspace/notes/report.md')"),
        ];
        if !read_only {
            tools.push(ws_fs_write("Write or append UTF-8 text content to a file inside /workspace (auto-creates parent directories)", false));
            tools.push(ws_fs_delete());
        }
        if include_sqlite { tools.extend(sqlite_tools(&db_path, read_only)); }
        let mode_s = if read_only { "read-only" } else { "read/write" };
        let desc = if include_sqlite { format!("Standard {mode_s} /workspace + SQLite sandbox ({db_path})") } else { format!("Standard {mode_s} /workspace file sandbox") };
        Self::build(name, desc, profile, session_mode, tools)
    }

    pub fn standard_sqlite(
        name: impl Into<String>, profile: impl Into<String>, db_path: impl Into<String>,
        session_mode: TypeSessionMode, read_only: bool,
    ) -> Self {
        let db_path = db_path.into();
        let desc = format!("Standard {} SQLite sandbox ({db_path})", if read_only { "read-only" } else { "read/write" });
        Self::build(name, desc, profile, session_mode, sqlite_tools(&db_path, read_only))
    }

    pub fn coding_agent(name: impl Into<String>, profile: impl Into<String>, session_mode: TypeSessionMode) -> Self {
        let mut tools = vec![
            ws_fs_glob("Find files in /workspace matching a glob pattern (e.g. '**/*.rs', 'src/**/*.ts')", true),
            ws_fs_grep(),
            ws_fs_list("List files and directories inside /workspace", "Optional relative path inside /workspace (defaults to /workspace)"),
            ws_fs_read("Read a text, image, or binary file inside /workspace (images return multimodal visual blocks)", "File path inside /workspace"),
            ws_fs_write("Write or append UTF-8 text or Base64 binary content to a file inside /workspace", true),
            ws_fs_patch(), ws_fs_delete(),
            ws_session_exec("shell_exec", "Run shell commands in a persistent stateful shell session (retains cwd, env vars, and functions across calls)", SessionKind::Shell, 60_000, false),
            ws_service_manage(),
        ];
        tools.extend(sqlite_tools(&default_sqlite_db_path(), false));
        Self::build(name, "Flagship Coding Agent preset: workspace glob/grep/patch/multimodal FS, persistent shell session, managed background services, and built-in SQLite", profile, session_mode, tools)
    }

    pub fn data_analyst(name: impl Into<String>, profile: impl Into<String>, session_mode: TypeSessionMode) -> Self {
        let mut tools = vec![
            ws_session_exec("python_exec", "Execute Python code in a persistent stateful REPL (retains variables, DataFrames, and imports; automatically attaches newly created workspace charts as visual images)", SessionKind::Python, 120_000, true),
            ws_fs_list("List files and directories inside /workspace", "Optional relative path inside /workspace"),
            ws_fs_glob("Find datasets, notebooks, or artifacts matching a glob pattern inside /workspace", false),
            ws_fs_read("Read a text, CSV, JSON, or image file inside /workspace (images return multimodal visual blocks)", "File path inside /workspace"),
            ws_fs_write("Write UTF-8 text or Base64 binary datasets/artifacts to a file inside /workspace", true),
        ];
        tools.extend(sqlite_tools(&default_sqlite_db_path(), false));
        Self::build(name, "Flagship Data Analyst preset: persistent Python REPL with automatic chart image attachment, multimodal workspace FS, and built-in SQLite", profile, session_mode, tools)
    }

    pub fn builtin_presets(profile: impl Into<String>) -> Vec<SandboxTypePreset> {
        let (p, db) = (profile.into(), default_sqlite_db_path());
        vec![
            SandboxTypePreset { id: "coding_agent".into(), title: "Coding Agent".into(), summary: "Full-featured coding workspace: glob/grep/patch, multimodal file I/O, persistent shell session, managed services, and SQLite".into(), template: Self::coding_agent("coding-agent", &p, TypeSessionMode::Stateful) },
            SandboxTypePreset { id: "data_analyst".into(), title: "Data Analyst".into(), summary: "Stateful Python data science REPL with auto-attached chart images, multimodal workspace FS, and SQLite".into(), template: Self::data_analyst("data-analyst", &p, TypeSessionMode::Stateful) },
            SandboxTypePreset { id: "standard_workspace".into(), title: "Standard Workspace + SQLite".into(), summary: "Read/write /workspace files plus built-in /workspace/data.db SQLite tools".into(), template: Self::standard_workspace("standard-workspace", &p, TypeSessionMode::Stateful, false, true, &db) },
            SandboxTypePreset { id: "standard_sqlite".into(), title: "Standard SQLite Only".into(), summary: "Strictly confined SQLite schema/query/exec tools against /workspace/data.db".into(), template: Self::standard_sqlite("standard-sqlite", &p, &db, TypeSessionMode::Stateful, false) },
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxTypePreset { pub id: String, pub title: String, pub summary: String, pub template: SandboxType }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolContentBlock {
    Text { text: String },
    Image { data: String, mime_type: String },
    Resource {
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")] mime_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")] blob: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecutionOutcome {
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub content_blocks: Vec<ToolContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub structured_content: Option<serde_json::Value>,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub node_id: Option<String>,
}

impl ToolExecutionOutcome {
    pub fn ok(text: impl Into<String>, structured_content: Option<serde_json::Value>, sandbox_id: Option<String>, node_id: Option<String>) -> Self {
        Self { text: text.into(), content_blocks: Vec::new(), structured_content, is_error: false, sandbox_id, node_id }
    }
    pub fn err(text: impl Into<String>, sandbox_id: Option<String>, node_id: Option<String>) -> Self {
        Self { text: text.into(), content_blocks: Vec::new(), structured_content: None, is_error: true, sandbox_id, node_id }
    }
}

fn is_zero_u64(v: &u64) -> bool { *v == 0 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInstance {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub pending_shutdown: Option<ShutdownSandboxRequest>,
    #[serde(default, skip_serializing_if = "is_zero_u64")] pub shutdown_generation: u64,
    #[serde(default, skip_serializing_if = "is_false")] pub is_warm_provisioning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub profile_updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub image_digest: Option<String>,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sandbox_type: Option<String>,
    pub state: SandboxState,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub rsandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub assigned_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub last_node: Option<String>,
    pub lease_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sync_revision: Option<u64>,
    pub encrypted: bool,
    pub sync_strategy: SyncStrategy,
    pub idle_ttl_secs: u64,
    #[serde(default)] pub mounts: Vec<VolumeMountRequest>,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default)] pub node_selector: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub forked_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub forked_from_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")] pub fork_pending_hibernate: bool,
    #[serde(default, skip_serializing_if = "is_false")] pub requires_versioned_blobs: bool,
    #[serde(default, skip_serializing_if = "is_false")] pub has_vault_keychain: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeState { Ready, Draining, Offline }

pub const WORKER_PROTOCOL: u16 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCapabilities {
    #[serde(default)] pub worker_protocol: u16,
    pub os: String,
    pub arch: String,
    pub linux_namespaces: bool,
    pub rootless_overlay: bool,
    #[serde(default)] pub cgroup_v2: bool,
    #[serde(default)] pub cgroup_controllers: Vec<String>,
    #[serde(default)] pub fs_create_new: bool,
    #[serde(default)] pub versioned_object_blobs: bool,
}

impl NodeCapabilities {
    pub fn supports_current_protocol(&self) -> bool { self.worker_protocol == WORKER_PROTOCOL }
    pub fn detect_local() -> Self { Self::detect_local_with_cgroup_root(None) }
    pub fn detect_local_with_cgroup_root(cgroup_root: Option<&std::path::Path>) -> Self {
        let linux_namespaces = cfg!(target_os = "linux");
        let cg = rsandbox::runtime::linux::cgroup::detect_capabilities(cgroup_root);
        Self {
            os: std::env::consts::OS.to_string(), arch: std::env::consts::ARCH.to_string(),
            worker_protocol: WORKER_PROTOCOL, linux_namespaces, rootless_overlay: linux_namespaces,
            cgroup_v2: cg.available, cgroup_controllers: cg.controllers,
            fs_create_new: true, versioned_object_blobs: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    #[serde(default)] pub image_digests: BTreeMap<String, String>,
    pub node_id: String,
    pub rpc_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub direct_url: Option<String>,
    pub state: NodeState,
    #[serde(default, skip_serializing_if = "is_false")] pub cordoned: bool,
    pub capabilities: NodeCapabilities,
    pub max_sandboxes: usize,
    pub active_sandboxes: usize,
    pub cache_used_bytes: u64,
    pub cache_budget_bytes: u64,
    #[serde(default)] pub labels: BTreeMap<String, String>,
    #[serde(default)] pub images: Vec<String>,
    #[serde(default)] pub cached_sandboxes: Vec<String>,
    #[serde(default)] pub cached_datasets: Vec<String>,
    pub registered_at: DateTime<Utc>,
    pub last_heartbeat_at: DateTime<Utc>,
}

// ---------------- API & RPC Payloads ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    #[serde(default)] pub profile: String,
    #[serde(default)] pub sandbox_type: Option<String>,
    #[serde(default)] pub name: Option<String>,
    #[serde(default)] pub mounts: Vec<VolumeMountRequest>,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default)] pub idle_ttl_secs: Option<u64>,
    #[serde(default = "default_true")] pub auto_start: bool,
    #[serde(default)] pub node_selector: BTreeMap<String, String>,
    #[serde(default)] pub require_linux_exec: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSandboxRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub from_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sandbox_type: Option<String>,
    #[serde(default = "default_true")] pub start: bool,
    #[serde(default)] pub copy_keychain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub mounts: Option<Vec<VolumeMountRequest>>,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub idle_ttl_secs: Option<u64>,
    #[serde(default)] pub node_selector: BTreeMap<String, String>,
    #[serde(default)] pub require_linux_exec: bool,
}

impl Default for ForkSandboxRequest {
    fn default() -> Self {
        Self {
            name: None, from_snapshot: None, profile: None, sandbox_type: None, start: true,
            copy_keychain: false, mounts: None, env: BTreeMap::new(), idle_ttl_secs: None,
            node_selector: BTreeMap::new(), require_linux_exec: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSandboxRequest { #[serde(default, skip_serializing_if = "Option::is_none")] pub idle_ttl_secs: Option<u64> }

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartSandboxRequest {
    #[serde(default)] pub mounts: Option<Vec<VolumeMountRequest>>,
    #[serde(default)] pub target_node: Option<String>,
    #[serde(default)] pub require_linux_exec: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShutdownSandboxRequest {
    #[serde(default = "default_shutdown_mode")] pub mode: ShutdownMode,
    #[serde(default = "default_u64::<5000>")] pub grace_ms: u64,
    #[serde(default)] pub keep_remote: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrateSandboxRequest {
    #[serde(default)] pub target_node: Option<String>,
    #[serde(default = "default_u64::<5000>")] pub grace_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub keychain_keys: Option<Vec<String>>,
    pub command: Vec<String>,
    #[serde(default = "default_workdir")] pub workdir: String,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default)] pub stdin: Option<String>,
    #[serde(default)] pub timeout_ms: Option<u64>,
    #[serde(default)] pub max_output_bytes: Option<usize>,
    #[serde(default = "default_true")] pub auto_wake: bool,
    #[serde(default)] pub extra_mounts: Vec<VolumeMountRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    pub sandbox_id: String, pub exec_id: String, pub node_id: String, pub lease_epoch: u64,
    pub exit_code: Option<i32>, pub signal: Option<i32>, pub timed_out: bool,
    #[serde(default)] pub oom_killed: bool,
    pub duration_ms: u64, pub stdout: String, pub stderr: String,
    pub stdout_truncated: bool, pub stderr_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sync_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub resource_usage: Option<ExecResourceUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ExecStreamEvent {
    Started { exec_id: String, sandbox_id: String, node_id: String, lease_epoch: u64 },
    Stdout { data: String },
    Stderr { data: String },
    Exit {
        exec_id: String, exit_code: Option<i32>, signal: Option<i32>, timed_out: bool,
        #[serde(default)] oom_killed: bool, duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")] sync_revision: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")] resource_usage: Option<ExecResourceUsage>,
    },
    Error { code: String, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveExecInfo { pub exec_id: String, pub sandbox_id: String, pub command: Vec<String>, pub started_at: DateTime<Utc> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadRequest {
    pub path: String,
    #[serde(default = "default_fs_max_bytes")] pub max_bytes: usize,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsDownloadRequest {
    pub path: String,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsWriteRequest {
    pub path: String, pub content: String,
    #[serde(default)] pub encoding: rsandbox::storage::patch::FsContentEncoding,
    #[serde(default)] pub append: bool,
    #[serde(default)] pub create_new: bool,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPatchRequest {
    pub path: String,
    #[serde(flatten)] pub spec: rsandbox::storage::patch::FsPatchSpec,
    #[serde(default)] pub dry_run: bool,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobRequest {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub base_path: Option<String>,
    #[serde(default)] pub include_dirs: bool,
    #[serde(default = "default_glob_max_results")] pub max_results: usize,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepRequest {
    pub pattern: String,
    #[serde(default)] pub fixed_strings: bool,
    #[serde(default)] pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub base_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub glob: Option<String>,
    #[serde(default)] pub context_before: usize,
    #[serde(default)] pub context_after: usize,
    #[serde(default = "default_grep_max_matches")] pub max_matches: usize,
    #[serde(default = "default_grep_max_file_bytes")] pub max_file_bytes: usize,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPathRequest {
    #[serde(default = "default_workdir")] pub path: String,
    #[serde(default)] pub recursive: bool,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMkdirRequest { pub path: String, #[serde(default = "default_true")] pub auto_wake: bool }

pub fn validate_fs_path(path: &str) -> crate::error::Result<String> {
    Ok(rsandbox::storage::fs_ops::workspace_rel_path(path)?.0)
}

pub fn validate_fs_read_max_bytes(max_bytes: usize) -> crate::error::Result<usize> {
    let cap = rsandbox::storage::fs_ops::MAX_FS_READ_BYTES;
    if max_bytes == 0 || max_bytes > cap {
        return Err(crate::error::OrchError::bad_request(format!(
            "max_bytes ({max_bytes}) must be between 1 and {cap}"
        )));
    }
    Ok(max_bytes)
}

impl FsReadRequest {
    pub fn into_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let path = validate_fs_path(&self.path)?;
        let max_bytes = validate_fs_read_max_bytes(self.max_bytes)?;
        Ok(WorkerFsRpcRequest { max_bytes, ..WorkerFsRpcRequest::new("read", path) })
    }
}

impl FsWriteRequest {
    pub fn into_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        if self.append && self.create_new {
            return Err(crate::error::OrchError::bad_request("cannot combine append and create_new"));
        }
        let path = validate_fs_path(&self.path)?;
        // Dedicated op name for `create_new` so legacy workers fail closed instead of silently overwriting.
        let op = if self.create_new { "create_new" } else { "write" };
        Ok(WorkerFsRpcRequest {
            content: Some(self.content),
            encoding: self.encoding,
            append: self.append,
            create_new: self.create_new,
            ..WorkerFsRpcRequest::new(op, path)
        })
    }
}

impl FsPatchRequest {
    pub fn into_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let path = validate_fs_path(&self.path)?;
        Ok(WorkerFsRpcRequest {
            patch_spec: Some(self.spec),
            dry_run: self.dry_run,
            ..WorkerFsRpcRequest::new("patch", path)
        })
    }
}

impl FsGlobRequest {
    pub fn into_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let base_path = self.base_path.as_deref().map(validate_fs_path).transpose()?;
        let path = base_path.clone().unwrap_or_else(|| "/workspace".to_string());
        let opts = rsandbox::storage::patch::FsGlobOptions {
            pattern: self.pattern,
            base_path,
            include_dirs: self.include_dirs,
            max_results: self.max_results,
        };
        Ok(WorkerFsRpcRequest { glob_opts: Some(opts), ..WorkerFsRpcRequest::new("glob", path) })
    }
}

impl FsGrepRequest {
    pub fn into_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let base_path = self.base_path.as_deref().map(validate_fs_path).transpose()?;
        let path = base_path.clone().unwrap_or_else(|| "/workspace".to_string());
        let opts = rsandbox::storage::patch::FsGrepOptions {
            pattern: self.pattern,
            fixed_strings: self.fixed_strings,
            case_insensitive: self.case_insensitive,
            base_path,
            glob: self.glob,
            context_before: self.context_before,
            context_after: self.context_after,
            max_matches: self.max_matches,
            max_file_bytes: self.max_file_bytes,
        };
        Ok(WorkerFsRpcRequest { grep_opts: Some(opts), ..WorkerFsRpcRequest::new("grep", path) })
    }
}

impl FsPathRequest {
    pub fn into_list_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let path = validate_fs_path(&self.path)?;
        Ok(WorkerFsRpcRequest::new("list", path))
    }
    pub fn into_delete_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let path = validate_fs_path(&self.path)?;
        Ok(WorkerFsRpcRequest { recursive: self.recursive, ..WorkerFsRpcRequest::new("delete", path) })
    }
}

impl FsMkdirRequest {
    pub fn into_worker_rpc(self) -> crate::error::Result<WorkerFsRpcRequest> {
        let path = validate_fs_path(&self.path)?;
        Ok(WorkerFsRpcRequest::new("mkdir", path))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbQueryRequest {
    #[serde(default = "default_sqlite_db_path")] pub db_path: String,
    pub sql: String,
    #[serde(default)] pub params: serde_json::Value,
    #[serde(default = "default_sqlite_max_rows")] pub max_rows: usize,
    #[serde(default)] pub timeout_ms: Option<u64>,
    #[serde(default = "default_true")] pub auto_wake: bool,
}
impl DbQueryRequest {
    pub fn into_sqlite_payload(self) -> rsandbox::storage::sqlite::SqlitePayload {
        rsandbox::storage::sqlite::SqlitePayload { db_path: self.db_path, sql: Some(self.sql), params: self.params, statements: Vec::new(), max_rows: self.max_rows, timeout_ms: self.timeout_ms }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbExecRequest {
    #[serde(default = "default_sqlite_db_path")] pub db_path: String,
    #[serde(default)] pub sql: Option<String>,
    #[serde(default)] pub params: serde_json::Value,
    #[serde(default)] pub statements: Vec<rsandbox::storage::sqlite::SqliteStatementInput>,
    #[serde(default)] pub timeout_ms: Option<u64>,
    #[serde(default = "default_true")] pub auto_wake: bool,
}
impl DbExecRequest {
    pub fn into_sqlite_payload(self) -> rsandbox::storage::sqlite::SqlitePayload {
        rsandbox::storage::sqlite::SqlitePayload { db_path: self.db_path, sql: self.sql, params: self.params, statements: self.statements, max_rows: 0, timeout_ms: self.timeout_ms }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbSchemaRequest {
    #[serde(default = "default_sqlite_db_path")] pub db_path: String,
    #[serde(default = "default_true")] pub auto_wake: bool,
}
impl DbSchemaRequest {
    pub fn into_sqlite_payload(self) -> rsandbox::storage::sqlite::SqlitePayload {
        rsandbox::storage::sqlite::SqlitePayload { db_path: self.db_path, sql: None, params: serde_json::Value::Null, statements: Vec::new(), max_rows: 0, timeout_ms: None }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeychainSetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub vault_ref: Option<String>,
    #[serde(default = "default_sqlite_db_path")] pub db_path: String,
    #[serde(default = "default_true")] pub auto_wake: bool,
}
redacted_debug!(KeychainSetRequest; fields: [vault_ref, db_path, auto_wake]; redact_str: []; redact_opt: [value]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseTicketRequest { #[serde(default = "default_u64::<60>")] pub ttl_secs: u64 }
impl Default for LeaseTicketRequest { fn default() -> Self { Self { ttl_secs: 60 } } }

#[derive(Clone, Serialize, Deserialize)]
pub struct LeaseTicketResponse {
    pub sandbox_id: String, pub node_id: String, pub lease_epoch: u64,
    pub worker_direct_url: String, pub ticket: String, pub expires_at: DateTime<Utc>,
    #[serde(default)] pub has_vault_keychain: bool,
}
redacted_debug!(LeaseTicketResponse; fields: [sandbox_id, node_id, lease_epoch, worker_direct_url, expires_at, has_vault_keychain]; redact_str: [ticket]; redact_opt: []);

// ---------------- Internal Worker RPC Payloads ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRegisterRequest {
    pub node_id: String, pub rpc_url: String,
    #[serde(default)] pub direct_url: Option<String>,
    pub capabilities: NodeCapabilities, pub max_sandboxes: usize, pub cache_budget_bytes: u64,
    #[serde(default)] pub labels: BTreeMap<String, String>,
    #[serde(default)] pub images: Vec<String>,
    #[serde(default)] pub image_digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHeartbeatRequest {
    #[serde(default)] pub image_digests: BTreeMap<String, String>,
    #[serde(default)] pub observed_at: Option<DateTime<Utc>>,
    pub node_id: String, pub active_sandboxes: usize, pub cache_used_bytes: u64,
    pub images: Vec<String>, pub cached_sandboxes: Vec<String>, pub cached_datasets: Vec<String>,
    pub held_leases: BTreeMap<String, u64>,
    #[serde(default)] pub lease_activity: BTreeMap<String, DateTime<Utc>>,
    #[serde(default)] pub busy_sandboxes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHeartbeatResponse {
    pub server_time: DateTime<Utc>,
    pub valid_leases: BTreeMap<String, u64>,
    pub node_state: NodeState,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerWakeRequest {
    pub sandbox_id: String,
    #[serde(default)] pub rsandbox_id: Option<String>,
    pub profile: SandboxProfile, pub lease_epoch: u64,
    pub mounts: Vec<VolumeMountRequest>, pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub kek_b64: Option<String>,
}
redacted_debug!(WorkerWakeRequest; fields: [sandbox_id, rsandbox_id, lease_epoch, mounts]; redact_str: []; redact_opt: [kek_b64]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerWakeResponse {
    #[serde(default)] pub image_digest: Option<String>,
    pub rsandbox_id: String, pub sync_revision: Option<u64>, pub hydrated_from_remote: bool,
    #[serde(default)] pub has_vault_keychain: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerForkRpcRequest {
    pub sandbox_id: String, pub lease_epoch: u64,
    pub source_sandbox_id: String, pub source_rsandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub source_lease_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub from_snapshot: Option<String>,
    #[serde(default)] pub copy_keychain: bool,
    pub profile: SandboxProfile, pub mounts: Vec<VolumeMountRequest>, pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub kek_b64: Option<String>,
}
redacted_debug!(WorkerForkRpcRequest; fields: [sandbox_id, lease_epoch, source_sandbox_id, source_rsandbox_id, from_snapshot, copy_keychain]; redact_str: []; redact_opt: [kek_b64]);

worker_kek_rpc!(WorkerExecRpcRequest; debug: []; redact_opt: [resolved_keychain_values]; {
    exec: ExecRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")] display_command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")] resolved_keychain_values: Option<BTreeMap<String, String>>,
});

worker_kek_rpc!(WorkerFsRpcRequest; debug: [op, path]; redact_opt: []; {
    op: String, path: String,
    #[serde(default)] content: Option<String>,
    #[serde(default)] encoding: rsandbox::storage::patch::FsContentEncoding,
    #[serde(default)] append: bool,
    #[serde(default)] create_new: bool,
    #[serde(default)] recursive: bool,
    #[serde(default = "default_fs_max_bytes")] max_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")] patch_spec: Option<rsandbox::storage::patch::FsPatchSpec>,
    #[serde(default)] dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] glob_opts: Option<rsandbox::storage::patch::FsGlobOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")] grep_opts: Option<rsandbox::storage::patch::FsGrepOptions>,
});

worker_kek_rpc!(WorkerFsDownloadRpcRequest; debug: [path]; redact_opt: []; {
    path: String,
});

impl Default for WorkerFsRpcRequest {
    fn default() -> Self {
        Self {
            sandbox_id: String::new(), rsandbox_id: String::new(), lease_epoch: 0,
            op: String::new(), path: String::new(), content: None, encoding: Default::default(),
            append: false, create_new: false, recursive: false, max_bytes: default_fs_max_bytes(),
            patch_spec: None, dry_run: false, glob_opts: None, grep_opts: None, kek_b64: None,
        }
    }
}
impl WorkerFsRpcRequest {
    pub fn new(op: impl Into<String>, path: impl Into<String>) -> Self {
        Self { op: op.into(), path: path.into(), ..Self::default() }
    }
}

worker_kek_rpc!(WorkerDbRpcRequest; debug: [op]; redact_opt: []; {
    op: String, payload: rsandbox::storage::sqlite::SqlitePayload,
});

worker_kek_rpc!(WorkerKeychainRpcRequest; debug: [op, db_path, key, keys, vault_ref, raw_ref]; redact_opt: [value]; {
    op: String,
    #[serde(default = "default_sqlite_db_path")] db_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] vault_ref: Option<String>,
    #[serde(default)] raw_ref: bool,
});

worker_kek_rpc!(WorkerShutdownRpcRequest; debug: [mode, keep_remote]; redact_opt: []; {
    #[serde(default)] mounts: Vec<VolumeMountRequest>,
    mode: ShutdownMode, grace_ms: u64, keep_remote: bool,
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerShutdownRpcResponse { pub sync_revision: Option<u64>, pub evicted: bool }

worker_kek_rpc!(WorkerCheckpointRpcRequest; debug: []; redact_opt: []; {});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCheckpointRpcResponse { pub sync_revision: Option<u64> }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerKillExecRpcRequest { pub sandbox_id: String, pub exec_id: String, pub lease_epoch: u64 }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadinessResponse {
    pub ok: bool, pub ha_mode: String, pub controller_id: String,
    pub is_reconcile_leader: bool, pub active_controllers: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleRole { Admin, Viewer }

impl ConsoleRole {
    pub fn as_str(self) -> &'static str {
        match self { Self::Admin => "admin", Self::Viewer => "viewer" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod { Oidc, ApiToken, McpToken, None }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcBootstrapInfo {
    pub enabled: bool,
    pub display_name: String,
    pub login_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthUserInfo {
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    pub role: ConsoleRole,
    pub auth_method: AuthMethod,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthMeResponse {
    pub authenticated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub user: Option<AuthUserInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogoutResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub logout_redirect_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiBootstrapResponse {
    pub version: String, pub auth_required: bool,
    #[serde(default)] pub token_login_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub oidc: Option<OidcBootstrapInfo>,
    pub ha_mode: String, pub store_configured: bool, pub metrics_enabled: bool, pub mcp_exposed: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome { Success, Failure, #[default] Unknown }

impl AuditOutcome {
    pub(crate) fn succeeded(self) -> Option<bool> {
        match self { Self::Success => Some(true), Self::Failure => Some(false), Self::Unknown => None }
    }
    pub(crate) fn from_succeeded(value: Option<bool>) -> Self {
        match value { Some(true) => Self::Success, Some(false) => Self::Failure, None => Self::Unknown }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditListQuery {
    #[serde(default)] pub limit: Option<usize>,
    #[serde(default)] pub sandbox_id: Option<String>,
    #[serde(default)] pub node_id: Option<String>,
    #[serde(default, alias = "action")] pub kind: Option<String>,
    #[serde(default)] pub actor: Option<String>,
    #[serde(default)] pub outcome: Option<AuditOutcome>,
    #[serde(default)] pub since_ts: Option<DateTime<Utc>>,
    #[serde(default)] pub before_ts: Option<DateTime<Utc>>,
}
impl AuditListQuery { pub fn clamped_limit(&self) -> usize { self.limit.unwrap_or(100).clamp(1, 500) } }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventView {
    #[serde(default, skip_serializing_if = "Option::is_none")] pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub controller: Option<String>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub actor: Option<String>,
    #[serde(default)] pub outcome: AuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub node_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditListResponse { pub events: Vec<AuditEventView>, pub has_more: bool }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub nodes_total: usize, pub nodes_ready: usize,
    pub sandboxes_total: usize, pub sandboxes_running: usize,
    pub sandboxes_hibernated: usize, pub sandboxes_warm_pooled: usize,
    pub singleflight_coalesced_total: u64, pub warm_pool_claims_total: u64,
    pub auto_hibernations_total: u64,
    #[serde(default)] pub sandbox_types_total: usize,
    #[serde(default)] pub mcp_tool_calls_total: u64,
    #[serde(default)] pub mcp_tool_errors_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub max_running_sandboxes: Option<usize>,
    #[serde(default)] pub rate_limited_rejections_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub controller_id: Option<String>,
    #[serde(default = "default_ha_mode")] pub ha_mode: String,
    #[serde(default)] pub is_reconcile_leader: bool,
    #[serde(default)] pub active_controllers: usize,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PullImageRequest {
    pub reference: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub registry_token: Option<String>,
    #[serde(default)] pub insecure_http: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub max_unpacked_mb: Option<u64>,
    #[serde(default = "default_true")] pub use_blob_cache: bool,
    #[serde(default)] pub force: bool,
}
redacted_debug!(PullImageRequest; fields: [reference, name, platform, username, insecure_http, max_unpacked_mb, use_blob_cache, force]; redact_str: []; redact_opt: [password, registry_token]);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum ImagePullStreamEvent {
    Resolving { reference: String, local_name: String, platform: String },
    ManifestResolved { digest: String, layer_count: usize, cached_layers: usize, to_download_layers: usize },
    Layer { index: usize, total: usize, digest: String, status: String },
    Publishing { local_name: String, file_count: usize, total_bytes: u64 },
    Completed { manifest: rsandbox::image::ImageManifest },
    Error { code: String, message: String },
}

// ---------------- Stateful Persistent Sessions & Managed Background Services ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind { Shell, Python, Node }
impl SessionKind {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Shell => "shell", Self::Python => "python", Self::Node => "node" }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus { Running, Busy, Exited, Failed }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub kind: SessionKind,
    #[serde(default = "default_workdir")] pub workdir: String,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub keychain_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub idle_timeout_secs: Option<u64>,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String, pub sandbox_id: String, pub kind: SessionKind, pub status: SessionStatus,
    pub cwd: String, pub exec_count: u64, pub idle_timeout_secs: u64,
    pub created_at: DateTime<Utc>, pub last_active_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub error: Option<String>,
    #[serde(default)] pub keychain_isolated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExecRequest {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub max_output_bytes: Option<usize>,
    #[serde(default)] pub auto_attach_images: bool,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachedImage { pub path: String, pub mime_type: String, pub data_base64: String, pub size_bytes: usize }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExecResponse {
    pub session_id: String, pub sandbox_id: String, pub exit_code: i32,
    pub stdout: String, pub stderr: String, pub stdout_truncated: bool, pub stderr_truncated: bool,
    pub timed_out: bool, pub cwd: String, pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")] pub attached_images: Vec<AttachedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionStreamEvent {
    Started { session_id: String, sandbox_id: String },
    Stdout { data: String },
    Stderr { data: String },
    Exit {
        session_id: String, exit_code: i32, timed_out: bool, cwd: String, duration_ms: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")] attached_images: Vec<AttachedImage>,
    },
    Error { code: String, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus { Starting, Ready, Running, Exited, Failed }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartServiceRequest {
    pub name: String, pub command: Vec<String>,
    #[serde(default = "default_workdir")] pub workdir: String,
    #[serde(default)] pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub keychain_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub ready_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub wait_ready_ms: Option<u64>,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String, pub sandbox_id: String, pub command: Vec<String>, pub workdir: String,
    pub status: ServiceStatus, pub started_at: DateTime<Utc>, pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub exit_code: Option<i32>,
    pub log_lines: usize, pub log_bytes: usize, pub ready_matched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub error: Option<String>,
    #[serde(default)] pub keychain_isolated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLogEntry { pub seq: u64, pub timestamp: DateTime<Utc>, pub stream: String, pub line: String }

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceLogsQuery {
    #[serde(default)] pub tail: Option<usize>,
    #[serde(default)] pub since_seq: Option<u64>,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLogsResponse {
    pub name: String, pub sandbox_id: String, pub status: ServiceStatus,
    pub next_seq: u64, pub entries: Vec<ServiceLogEntry>, pub truncated: bool,
}

worker_kek_rpc!(WorkerSessionCreateRpcRequest; debug: []; redact_opt: [resolved_keychain_values]; {
    req: CreateSessionRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")] resolved_keychain_values: Option<BTreeMap<String, String>>,
});
worker_kek_rpc!(WorkerSessionExecRpcRequest; debug: [session_id, require_keychain_isolated]; redact_opt: []; {
    session_id: String,
    req: SessionExecRequest,
    #[serde(default)] require_keychain_isolated: bool,
});
worker_kek_rpc!(WorkerServiceStartRpcRequest; debug: []; redact_opt: [resolved_keychain_values]; {
    req: StartServiceRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")] resolved_keychain_values: Option<BTreeMap<String, String>>,
});
worker_kek_rpc!(WorkerSnapshotRpcRequest; debug: [op, name]; redact_opt: []; {
    op: String, #[serde(default, skip_serializing_if = "Option::is_none")] name: Option<String>,
});
worker_kek_rpc!(WorkerNetEventsRpcRequest; debug: [limit, action]; redact_opt: []; {
    limit: usize, #[serde(default, skip_serializing_if = "Option::is_none")] action: Option<String>,
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSessionListRpcRequest { pub sandbox_id: String, pub lease_epoch: u64 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSessionControlRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
    pub session_id: String,
    #[serde(default)] pub require_keychain_isolated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerServiceListRpcRequest { pub sandbox_id: String, pub lease_epoch: u64 }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerServiceLogsRpcRequest {
    pub sandbox_id: String, pub lease_epoch: u64, pub name: String,
    #[serde(default)] pub tail: Option<usize>,
    #[serde(default)] pub since_seq: Option<u64>,
    #[serde(default)] pub require_keychain_isolated: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerServiceStopRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
    pub name: String,
    #[serde(default)] pub require_keychain_isolated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotCreateRequest { pub name: String, #[serde(default = "default_true")] pub auto_wake: bool }
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotOpQuery { #[serde(default = "default_true")] pub auto_wake: bool }

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetEventsQuery {
    #[serde(default)] pub limit: Option<usize>,
    #[serde(default)] pub action: Option<String>,
    #[serde(default = "default_true")] pub auto_wake: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PtyTicketRequest {
    #[serde(default = "default_true")] pub auto_wake: bool,
    #[serde(default)] pub ttl_secs: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PtyTicketResponse {
    pub ticket: String, pub sandbox_id: String, pub node_id: String, pub lease_epoch: u64,
    pub expires_at: DateTime<Utc>, pub ws_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")] pub direct_ws_url: Option<String>,
}
redacted_debug!(PtyTicketResponse; fields: [sandbox_id, node_id, lease_epoch, expires_at, ws_path, direct_ws_url]; redact_str: [ticket]; redact_opt: []);

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PtyWsQuery {
    /// Deprecated/forbidden in URL query strings; present only so the WS upgrade handler can
    /// explicitly reject `?ticket=...` with a descriptive 400 error instead of ignoring it.
    #[serde(default)] pub ticket: Option<String>,
    #[serde(default)] pub cols: Option<u16>,
    #[serde(default)] pub rows: Option<u16>,
    #[serde(default)] pub shell: Option<String>,
    #[serde(default)] pub workdir: Option<String>,
}
redacted_debug!(PtyWsQuery; fields: [cols, rows, shell, workdir]; redact_str: []; redact_opt: [ticket]);

#[cfg(test)]
mod fs_rpc_tests {
    use super::*;

    #[test]
    fn fs_requests_into_worker_rpc_validate_and_preserve_create_new() {
        let w = FsWriteRequest {
            path: "/workspace/a.txt".into(),
            content: "hi".into(),
            encoding: Default::default(),
            append: false,
            create_new: true,
            auto_wake: true,
        }
        .into_worker_rpc()
        .unwrap();
        assert_eq!(w.op, "create_new");
        assert!(w.create_new);

        assert!(FsWriteRequest {
            path: "/workspace/a.txt".into(),
            content: "hi".into(),
            encoding: Default::default(),
            append: true,
            create_new: true,
            auto_wake: true,
        }
        .into_worker_rpc()
        .is_err());

        assert!(FsReadRequest { path: "/workspace/a.txt".into(), max_bytes: 0, auto_wake: true }
            .into_worker_rpc()
            .is_err());
        assert!(FsReadRequest { path: "/etc/passwd".into(), max_bytes: 128, auto_wake: true }
            .into_worker_rpc()
            .is_err());

        let g = FsGlobRequest {
            pattern: "*.rs".into(),
            base_path: Some("/workspace/sub/".into()),
            include_dirs: false,
            max_results: 10,
            auto_wake: true,
        }
        .into_worker_rpc()
        .unwrap();
        assert_eq!(g.op, "glob");
        assert_eq!(g.path, "/workspace/sub");
        assert_eq!(g.glob_opts.unwrap().base_path.as_deref(), Some("/workspace/sub"));
    }
}
