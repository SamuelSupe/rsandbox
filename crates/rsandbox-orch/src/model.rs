use chrono::{DateTime, Utc};
use rsandbox::config::{
    ExecResourceUsage, MountAccessMode, NetworkPolicy, ResourceLimits, StorageDriverKind,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncStrategy {
    /// Local write-back during active lease (~11ms exec) + periodic async checkpoint + strong sync on hibernate/stop.
    #[default]
    WriteBack,
    /// Synchronous object-store push on every exec/fs mutation.
    WriteThrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeKind {
    ObjectStoreRo,
    ObjectStoreRw,
    HostPath,
}

/// High-level volume mount requested through the orchestrator API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeMountRequest {
    /// Logical volume identifier (used for cache key, RW staging path, and HKDF subkey derivation).
    pub name: String,
    pub kind: VolumeKind,
    /// Source URI/path:
    /// - For `object_store_ro` / `object_store_rw`: prefix inside the configured object store (e.g. `datasets/wiki-v1` or `volumes/job-42`).
    /// - For `host_path`: absolute path on the Worker host (must fall under `--allow-host-mount-root`).
    pub source: String,
    /// Sandbox target path beneath `/data/<name>` (defaults to `/data/<name>` if omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Access mode (`ro` default for `ObjectStoreRo`/`HostPath`, `rw` default for `ObjectStoreRw`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<MountAccessMode>,
    /// Allow executing binaries inside this mounted volume (default `false` -> `MS_NOEXEC`).
    #[serde(default)]
    pub allow_exec: bool,
    /// Explicit opt-out when mounting a plaintext RW volume inside an `--encrypted` sandbox.
    #[serde(default)]
    pub plaintext: bool,
}

impl VolumeMountRequest {
    pub fn resolved_target(&self) -> String {
        self.target
            .clone()
            .unwrap_or_else(|| format!("/data/{}", self.name))
    }

    pub fn resolved_mode(&self) -> MountAccessMode {
        self.mode.unwrap_or(match self.kind {
            VolumeKind::ObjectStoreRo | VolumeKind::HostPath => MountAccessMode::Ro,
            VolumeKind::ObjectStoreRw => MountAccessMode::Rw,
        })
    }
}

/// Reusable sandbox policy template managed by the Control Plane.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub name: String,
    #[serde(default = "default_image_name")]
    pub image: String,
    #[serde(default)]
    pub writable_rootfs: bool,
    #[serde(default)]
    pub storage_driver: StorageDriverKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cmds: Option<Vec<String>>,
    #[serde(default)]
    pub network_policy: NetworkPolicy,
    /// Inline CLI network rules (`<cli_path>=<rule1>;<rule2>`).
    #[serde(default)]
    pub bind_cli_net: Vec<String>,
    #[serde(default = "default_max_net_mb")]
    pub max_net_mb: u64,
    #[serde(default)]
    pub allow_private_net: bool,
    #[serde(default)]
    pub limits: ResourceLimits,
    #[serde(default)]
    pub encrypted: bool,
    /// Optional named key reference resolved by `KeyProvider`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<String>,
    #[serde(default)]
    pub sync_strategy: SyncStrategy,
    /// Periodic async checkpoint interval for Write-Back mode (0 disables background timer).
    #[serde(default = "default_checkpoint_interval_secs")]
    pub checkpoint_interval_secs: u64,
    /// Idle TTL before automatic hibernation (`sync push` + `sync evict`); 0 disables auto-hibernate.
    #[serde(default = "default_idle_ttl_secs")]
    pub idle_ttl_secs: u64,
    /// Number of pre-created warm sandboxes kept ready for instant claim.
    #[serde(default)]
    pub min_warm_pool: usize,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub default_mounts: Vec<VolumeMountRequest>,
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

fn default_image_name() -> String {
    "default".to_string()
}

fn default_max_net_mb() -> u64 {
    64
}

fn default_checkpoint_interval_secs() -> u64 {
    30
}

fn default_idle_ttl_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxState {
    WarmPooled,
    Created,
    Provisioning,
    Running,
    Hibernating,
    Hibernated,
    Stopping,
    Stopped,
    Migrating,
    Terminating,
    Terminated,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShutdownMode {
    Hibernate,
    Stop,
    Destroy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeSessionMode {
    /// Targets an existing sandbox instance of this type (pinned via `/mcp/sandboxes/{id}` or `sandbox_id` arg).
    #[default]
    Stateful,
    /// Claims a warm or fresh sandbox per tool invocation and automatically destroys it upon completion.
    Ephemeral,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolOutputFormat {
    #[default]
    Text,
    /// Parses command stdout as JSON and populates MCP `structuredContent` alongside text content.
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArgSpec {
    /// Fixed constant argv element (e.g. `"-c"` or `"--format=json"`).
    Literal { value: String },
    /// Binds a validated input parameter as discrete argv element(s) without shell parsing.
    Param {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
        #[serde(default)]
        omit_if_empty: bool,
    },
    /// Emits `flag` iff boolean parameter `name` is `true`.
    FlagIfTrue { name: String, flag: String },
    /// Injects a secret from the sandbox keychain directly into argv (never passes through the LLM API).
    Keychain {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prefix: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ToolBinding {
    /// Executes a fixed binary inside the sandbox with discrete argv array (100% shell-injection immune).
    ExecArgv {
        executable: String,
        #[serde(default)]
        args: Vec<ArgSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stdin_param: Option<String>,
        #[serde(default)]
        env_params: BTreeMap<String, String>,
        /// Maps target environment variable name -> sandbox keychain key name (injected at runtime without LLM visibility).
        #[serde(default)]
        keychain_env: BTreeMap<String, String>,
        #[serde(default = "default_workdir")]
        workdir: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default)]
        output_format: ToolOutputFormat,
    },
    /// Confined workspace file read (`path_template` beneath `base_dir`, e.g. `/workspace/out/{{file}}`).
    FsRead {
        base_dir: String,
        path_template: String,
        #[serde(default = "default_fs_max_bytes")]
        max_bytes: usize,
        /// When `true`, placeholder parameters may include nested relative subpaths (e.g. `dir/sub/file.txt`),
        /// while still strictly rejecting `..`, `\`, NUL, and escapes outside `base_dir`.
        #[serde(default)]
        allow_subpaths: bool,
        /// When `true`, image/binary files return MCP `ImageContent` / `EmbeddedResource` content blocks.
        #[serde(default)]
        multimodal: bool,
    },
    /// Confined workspace file write (`content_param` written to `path_template` beneath `base_dir`).
    FsWrite {
        base_dir: String,
        path_template: String,
        content_param: String,
        #[serde(default)]
        append: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        append_param: Option<String>,
        /// Optional parameter name controlling encoding (`"utf-8"` or `"base64"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        encoding_param: Option<String>,
        #[serde(default)]
        allow_subpaths: bool,
    },
    /// Confined workspace directory listing.
    FsList {
        base_dir: String,
        path_template: String,
        #[serde(default)]
        allow_subpaths: bool,
    },
    /// Confined workspace file/directory deletion (never allows deleting `base_dir` itself).
    FsDelete {
        base_dir: String,
        path_template: String,
        #[serde(default)]
        recursive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recursive_param: Option<String>,
        #[serde(default)]
        allow_subpaths: bool,
    },
    /// Confined atomic workspace file patch (`search_replace` or strict `unified_diff`, with `dry_run`).
    FsPatch {
        base_dir: String,
        path_template: String,
        #[serde(default)]
        allow_subpaths: bool,
    },
    /// Confined high-speed workspace regex/literal search (index-prefiltered on encrypted sandboxes).
    FsGrep {
        base_dir: String,
        #[serde(default = "default_grep_max_matches")]
        max_matches: usize,
        #[serde(default = "default_grep_max_file_bytes")]
        max_file_bytes: usize,
    },
    /// Confined high-speed workspace glob matching (zero-decryption index scan on encrypted sandboxes).
    FsGlob {
        base_dir: String,
        #[serde(default = "default_glob_max_results")]
        max_results: usize,
    },
    /// Stateful persistent execution session (`shell` / `python` / `node`) retaining state across calls.
    SessionExec {
        session_kind: SessionKind,
        #[serde(default = "default_workdir")]
        workdir: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
        #[serde(default)]
        auto_attach_images: bool,
    },
    /// Managed background service lifecycle (`start` / `list` / `logs` / `stop`).
    ServiceControl {
        #[serde(default = "default_workdir")]
        workdir: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_executables: Vec<String>,
    },
    /// Explicit sandbox fork / copy-on-write clone tool.
    SandboxFork {
        #[serde(default)]
        allow_copy_keychain: bool,
    },
    /// Strictly read-only parameterized SQLite query inside `/workspace` (`SQLITE_OPEN_READ_ONLY` + Authorizer).
    /// Supports either fixed prepared `sql` or dynamic `sql_param`.
    SqliteQuery {
        #[serde(default = "default_sqlite_db_path")]
        db_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sql: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sql_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params_param: Option<String>,
        #[serde(default = "default_sqlite_max_rows")]
        max_rows: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Parameterized SQLite write / DDL / atomic transaction inside `/workspace` (`journal_mode=DELETE` + Authorizer).
    SqliteExec {
        #[serde(default = "default_sqlite_db_path")]
        db_path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sql: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sql_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        params_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        statements_param: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout_ms: Option<u64>,
    },
    /// Inspect SQLite tables, views, columns, and indexes inside `/workspace`.
    SqliteSchema {
        #[serde(default = "default_sqlite_db_path")]
        db_path: String,
    },
}

fn default_sqlite_db_path() -> String {
    rsandbox::storage::sqlite::DEFAULT_SQLITE_DB_PATH.to_string()
}

fn default_sqlite_max_rows() -> usize {
    rsandbox::storage::sqlite::DEFAULT_SQLITE_MAX_ROWS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxToolSpec {
    /// Local tool name within the type (exposed on global `/mcp` as `<type_name>__<name>`, and on `/mcp/sandboxes/{id}` as `<name>`).
    pub name: String,
    pub description: String,
    /// Standard JSON Schema (`type: "object"`) validated strictly by Orchestrator before forwarding.
    pub input_schema: serde_json::Value,
    pub binding: ToolBinding,
}

/// High-level typed sandbox blueprint binding a `SandboxProfile` to declarative MCP tools.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxType {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub profile: String,
    #[serde(default)]
    pub session_mode: TypeSessionMode,
    #[serde(default)]
    pub default_mounts: Vec<VolumeMountRequest>,
    pub tools: Vec<SandboxToolSpec>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl SandboxType {
    /// Builds the standard built-in `/workspace` SandboxType exposing safe workspace file tools
    /// (`fs_list`, `fs_read`, and unless `read_only`, `fs_write`, `fs_delete`) plus optional
    /// built-in SQLite tools (`sqlite_schema`, `sqlite_query`, `sqlite_exec`).
    pub fn standard_workspace(
        name: impl Into<String>,
        profile: impl Into<String>,
        session_mode: TypeSessionMode,
        read_only: bool,
        include_sqlite: bool,
        db_path: impl Into<String>,
    ) -> Self {
        let db_path = db_path.into();
        let mut tools = vec![
            SandboxToolSpec {
                name: "fs_list".to_string(),
                description:
                    "List files and directories inside the sandbox /workspace directory".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Optional relative path inside /workspace (defaults to /workspace root)"
                        }
                    },
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsList {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    allow_subpaths: true,
                },
            },
            SandboxToolSpec {
                name: "fs_read".to_string(),
                description: "Read a file inside the sandbox /workspace directory".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "File path inside /workspace (e.g. 'notes/report.md' or '/workspace/notes/report.md')"
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsRead {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    max_bytes: default_fs_max_bytes(),
                    allow_subpaths: true,
                    multimodal: true,
                },
            },
        ];

        if !read_only {
            tools.push(SandboxToolSpec {
                name: "fs_write".to_string(),
                description:
                    "Write or append UTF-8 text content to a file inside /workspace (auto-creates parent directories)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Target file path inside /workspace (e.g. 'src/app.py' or '/workspace/src/app.py')"
                        },
                        "content": {
                            "type": "string",
                            "description": "UTF-8 file content to write"
                        },
                        "append": {
                            "type": "boolean",
                            "description": "Append to the file instead of overwriting (default: false)"
                        }
                    },
                    "required": ["path", "content"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsWrite {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    content_param: "content".to_string(),
                    append: false,
                    append_param: Some("append".to_string()),
                    encoding_param: None,
                    allow_subpaths: true,
                },
            });
            tools.push(SandboxToolSpec {
                name: "fs_delete".to_string(),
                description:
                    "Delete a file or directory inside /workspace (cannot delete /workspace root)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Target file or directory path inside /workspace"
                        },
                        "recursive": {
                            "type": "boolean",
                            "description": "Recursively delete directories (default: false)"
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsDelete {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    recursive: false,
                    recursive_param: Some("recursive".to_string()),
                    allow_subpaths: true,
                },
            });
        }

        if include_sqlite {
            let sqlite_preset =
                Self::standard_sqlite("tmp", "tmp", &db_path, session_mode, read_only);
            tools.extend(sqlite_preset.tools);
        }

        let desc = match (read_only, include_sqlite) {
            (true, true) => format!("Standard read-only /workspace + SQLite sandbox ({db_path})"),
            (false, true) => format!("Standard read/write /workspace + SQLite sandbox ({db_path})"),
            (true, false) => "Standard read-only /workspace file sandbox".to_string(),
            (false, false) => "Standard read/write /workspace file sandbox".to_string(),
        };

        Self {
            name: name.into(),
            description: desc,
            profile: profile.into(),
            session_mode,
            default_mounts: Vec::new(),
            tools,
            updated_at: Utc::now(),
        }
    }

    /// Builds the standard built-in SQLite MCP `SandboxType` exposing `sqlite_schema`,
    /// read-only `sqlite_query`, and (unless `read_only`) transactional read/write `sqlite_exec`.
    pub fn standard_sqlite(
        name: impl Into<String>,
        profile: impl Into<String>,
        db_path: impl Into<String>,
        session_mode: TypeSessionMode,
        read_only: bool,
    ) -> Self {
        let db_path = db_path.into();
        let mut tools = vec![
            SandboxToolSpec {
                name: "sqlite_schema".to_string(),
                description: format!(
                    "Inspect tables, views, columns, and indexes in SQLite database '{db_path}'"
                ),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }),
                binding: ToolBinding::SqliteSchema {
                    db_path: db_path.clone(),
                },
            },
            SandboxToolSpec {
                name: "sqlite_query".to_string(),
                description: format!(
                    "Execute a strictly read-only parameterized SQL SELECT query against '{db_path}'"
                ),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Read-only SQL SELECT query (supports ?1 or :name placeholders)"
                        },
                        "params": {
                            "description": "Optional JSON array (positional) or object (named) bound parameters"
                        }
                    },
                    "required": ["sql"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::SqliteQuery {
                    db_path: db_path.clone(),
                    sql: None,
                    sql_param: Some("sql".to_string()),
                    params_param: Some("params".to_string()),
                    max_rows: default_sqlite_max_rows(),
                    timeout_ms: Some(10_000),
                },
            },
        ];

        if !read_only {
            tools.push(SandboxToolSpec {
                name: "sqlite_exec".to_string(),
                description: format!(
                    "Execute parameterized write SQL (DDL/DML) or an atomic multi-statement transaction against '{db_path}'"
                ),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "sql": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Single parameterized SQL statement (or DDL script)"
                        },
                        "params": {
                            "description": "Optional JSON array (positional) or object (named) bound parameters for 'sql'"
                        },
                        "statements": {
                            "type": "array",
                            "maxItems": 200,
                            "description": "Optional atomic transaction batch of { sql, params } objects",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "sql": { "type": "string", "minLength": 1 },
                                    "params": {}
                                },
                                "required": ["sql"],
                                "additionalProperties": false
                            }
                        }
                    },
                    "additionalProperties": false
                }),
                binding: ToolBinding::SqliteExec {
                    db_path: db_path.clone(),
                    sql: None,
                    sql_param: Some("sql".to_string()),
                    params_param: Some("params".to_string()),
                    statements_param: Some("statements".to_string()),
                    timeout_ms: Some(15_000),
                },
            });
        }

        Self {
            name: name.into(),
            description: if read_only {
                format!("Standard read-only SQLite sandbox ({db_path})")
            } else {
                format!("Standard read/write SQLite sandbox ({db_path})")
            },
            profile: profile.into(),
            session_mode,
            default_mounts: Vec::new(),
            tools,
            updated_at: Utc::now(),
        }
    }

    /// Flagship preset for software engineering / coding AI agents:
    /// workspace glob/grep/list/read(multimodal)/write(utf8+base64)/patch/delete,
    /// persistent shell session, managed background services, and built-in SQLite tools.
    pub fn coding_agent(
        name: impl Into<String>,
        profile: impl Into<String>,
        session_mode: TypeSessionMode,
    ) -> Self {
        let mut tools = vec![
            SandboxToolSpec {
                name: "fs_glob".to_string(),
                description:
                    "Find files in /workspace matching a glob pattern (e.g. '**/*.rs', 'src/**/*.ts')"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "pattern": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Glob pattern relative to base_path (e.g. '**/*.py')"
                        },
                        "base_path": {
                            "type": "string",
                            "description": "Optional directory inside /workspace (defaults to /workspace)"
                        },
                        "include_dirs": {
                            "type": "boolean",
                            "description": "Include matching directories in results (default: false)"
                        },
                        "max_results": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 5000,
                            "description": "Maximum entries to return (default: 500)"
                        }
                    },
                    "required": ["pattern"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsGlob {
                    base_dir: "/workspace".to_string(),
                    max_results: default_glob_max_results(),
                },
            },
            SandboxToolSpec {
                name: "fs_grep".to_string(),
                description:
                    "Search text or regex matches across files inside /workspace with optional glob filter and context lines"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "pattern": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Regex or literal search pattern"
                        },
                        "fixed_strings": {
                            "type": "boolean",
                            "description": "Treat pattern as a literal string instead of regex (default: false)"
                        },
                        "case_insensitive": {
                            "type": "boolean",
                            "description": "Case-insensitive matching (default: false)"
                        },
                        "base_path": {
                            "type": "string",
                            "description": "Optional directory inside /workspace (defaults to /workspace)"
                        },
                        "glob": {
                            "type": "string",
                            "description": "Optional file glob filter (e.g. '*.rs' or 'src/**/*.ts')"
                        },
                        "context_before": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 5,
                            "description": "Context lines before each match (0..5)"
                        },
                        "context_after": {
                            "type": "integer",
                            "minimum": 0,
                            "maximum": 5,
                            "description": "Context lines after each match (0..5)"
                        },
                        "max_matches": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 2000,
                            "description": "Maximum matches to return (default: 100)"
                        }
                    },
                    "required": ["pattern"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsGrep {
                    base_dir: "/workspace".to_string(),
                    max_matches: default_grep_max_matches(),
                    max_file_bytes: default_grep_max_file_bytes(),
                },
            },
            SandboxToolSpec {
                name: "fs_list".to_string(),
                description:
                    "List files and directories inside /workspace".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Optional relative path inside /workspace (defaults to /workspace)"
                        }
                    },
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsList {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    allow_subpaths: true,
                },
            },
            SandboxToolSpec {
                name: "fs_read".to_string(),
                description:
                    "Read a text, image, or binary file inside /workspace (images return multimodal visual blocks)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "File path inside /workspace"
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsRead {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    max_bytes: default_fs_max_bytes(),
                    allow_subpaths: true,
                    multimodal: true,
                },
            },
            SandboxToolSpec {
                name: "fs_write".to_string(),
                description:
                    "Write or append UTF-8 text or Base64 binary content to a file inside /workspace"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Target file path inside /workspace"
                        },
                        "content": {
                            "type": "string",
                            "description": "UTF-8 text or Base64-encoded bytes when encoding='base64'"
                        },
                        "encoding": {
                            "type": "string",
                            "enum": ["utf-8", "base64"],
                            "description": "Content encoding (default: 'utf-8')"
                        },
                        "append": {
                            "type": "boolean",
                            "description": "Append instead of overwriting (default: false)"
                        }
                    },
                    "required": ["path", "content"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsWrite {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    content_param: "content".to_string(),
                    append: false,
                    append_param: Some("append".to_string()),
                    encoding_param: Some("encoding".to_string()),
                    allow_subpaths: true,
                },
            },
            SandboxToolSpec {
                name: "fs_patch".to_string(),
                description:
                    "Atomically patch an existing UTF-8 file in /workspace using exact search_replace edits or strict unified_diff"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Target file path inside /workspace"
                        },
                        "mode": {
                            "type": "string",
                            "enum": ["search_replace", "unified_diff"],
                            "description": "Patch mode (inferred from edits/diff if omitted)"
                        },
                        "edits": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 200,
                            "description": "Ordered exact search-and-replace edits for mode='search_replace'",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "old_string": { "type": "string", "minLength": 1 },
                                    "new_string": { "type": "string" },
                                    "replace_all": { "type": "boolean" },
                                    "expected_occurrences": { "type": "integer", "minimum": 1 }
                                },
                                "required": ["old_string", "new_string"],
                                "additionalProperties": false
                            }
                        },
                        "diff": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Unified diff text for mode='unified_diff'"
                        },
                        "dry_run": {
                            "type": "boolean",
                            "description": "Preview patch diff and stats without modifying disk (default: false)"
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsPatch {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    allow_subpaths: true,
                },
            },
            SandboxToolSpec {
                name: "fs_delete".to_string(),
                description:
                    "Delete a file or directory inside /workspace (cannot delete /workspace root)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Target path inside /workspace"
                        },
                        "recursive": {
                            "type": "boolean",
                            "description": "Recursively delete directories (default: false)"
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsDelete {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    recursive: false,
                    recursive_param: Some("recursive".to_string()),
                    allow_subpaths: true,
                },
            },
            SandboxToolSpec {
                name: "shell_exec".to_string(),
                description:
                    "Run shell commands in a persistent stateful shell session (retains cwd, env vars, and functions across calls)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Shell command(s) to execute in the persistent session"
                        },
                        "session_id": {
                            "type": "string",
                            "description": "Optional specific session ID to target (defaults to reusing or creating a shell session)"
                        },
                        "reset": {
                            "type": "boolean",
                            "description": "Close existing shell session and start a clean one before executing"
                        },
                        "timeout_ms": {
                            "type": "integer",
                            "minimum": 100,
                            "maximum": 300000,
                            "description": "Execution timeout in milliseconds (default: 60000)"
                        }
                    },
                    "required": ["code"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::SessionExec {
                    session_kind: SessionKind::Shell,
                    workdir: "/workspace".to_string(),
                    timeout_ms: Some(60_000),
                    auto_attach_images: false,
                },
            },
            SandboxToolSpec {
                name: "service_manage".to_string(),
                description:
                    "Start, list, read logs from, or stop managed background services inside the sandbox"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": ["start", "list", "logs", "stop"],
                            "description": "Service operation to perform"
                        },
                        "name": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Service name (required for start, logs, stop)"
                        },
                        "command": {
                            "type": "array",
                            "minItems": 1,
                            "maxItems": 64,
                            "items": { "type": "string" },
                            "description": "Argv command to launch for action='start'"
                        },
                        "workdir": {
                            "type": "string",
                            "description": "Working directory inside sandbox (default: /workspace)"
                        },
                        "ready_regex": {
                            "type": "string",
                            "description": "Optional regex matched against stdout/stderr to mark service ready"
                        },
                        "wait_ready_ms": {
                            "type": "integer",
                            "minimum": 100,
                            "maximum": 30000,
                            "description": "Optional wait duration in ms for ready_regex match"
                        },
                        "tail": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": 1000,
                            "description": "Number of trailing log lines for action='logs'"
                        },
                        "since_seq": {
                            "type": "integer",
                            "minimum": 0,
                            "description": "Fetch logs strictly after this sequence number for action='logs'"
                        }
                    },
                    "required": ["action"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::ServiceControl {
                    workdir: "/workspace".to_string(),
                    allowed_executables: Vec::new(),
                },
            },
        ];

        let sqlite_preset = Self::standard_sqlite(
            "tmp",
            "tmp",
            default_sqlite_db_path(),
            session_mode,
            false,
        );
        tools.extend(sqlite_preset.tools);

        Self {
            name: name.into(),
            description:
                "Flagship Coding Agent preset: workspace glob/grep/patch/multimodal FS, persistent shell session, managed background services, and built-in SQLite"
                    .to_string(),
            profile: profile.into(),
            session_mode,
            default_mounts: Vec::new(),
            tools,
            updated_at: Utc::now(),
        }
    }

    /// Flagship preset for data analysis / visualization AI agents:
    /// persistent stateful Python REPL with auto-attached chart images, multimodal workspace FS,
    /// binary Base64 upload, and built-in SQLite tools.
    pub fn data_analyst(
        name: impl Into<String>,
        profile: impl Into<String>,
        session_mode: TypeSessionMode,
    ) -> Self {
        let mut tools = vec![
            SandboxToolSpec {
                name: "python_exec".to_string(),
                description:
                    "Execute Python code in a persistent stateful REPL (retains variables, DataFrames, and imports; automatically attaches newly created workspace charts as visual images)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "code": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Python code to execute in the persistent session"
                        },
                        "session_id": {
                            "type": "string",
                            "description": "Optional specific session ID to target"
                        },
                        "reset": {
                            "type": "boolean",
                            "description": "Reset the Python session state before executing"
                        },
                        "timeout_ms": {
                            "type": "integer",
                            "minimum": 100,
                            "maximum": 300000,
                            "description": "Execution timeout in milliseconds (default: 120000)"
                        },
                        "auto_attach_images": {
                            "type": "boolean",
                            "description": "Auto-attach newly created PNG/JPEG/WebP charts in /workspace (default: true)"
                        }
                    },
                    "required": ["code"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::SessionExec {
                    session_kind: SessionKind::Python,
                    workdir: "/workspace".to_string(),
                    timeout_ms: Some(120_000),
                    auto_attach_images: true,
                },
            },
            SandboxToolSpec {
                name: "fs_list".to_string(),
                description: "List files and directories inside /workspace".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Optional relative path inside /workspace"
                        }
                    },
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsList {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    allow_subpaths: true,
                },
            },
            SandboxToolSpec {
                name: "fs_glob".to_string(),
                description: "Find datasets, notebooks, or artifacts matching a glob pattern inside /workspace".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "pattern": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Glob pattern (e.g. '**/*.csv', '**/*.png')"
                        },
                        "base_path": { "type": "string" },
                        "max_results": { "type": "integer", "minimum": 1, "maximum": 5000 }
                    },
                    "required": ["pattern"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsGlob {
                    base_dir: "/workspace".to_string(),
                    max_results: default_glob_max_results(),
                },
            },
            SandboxToolSpec {
                name: "fs_read".to_string(),
                description:
                    "Read a text, CSV, JSON, or image file inside /workspace (images return multimodal visual blocks)"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "File path inside /workspace"
                        }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsRead {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    max_bytes: default_fs_max_bytes(),
                    allow_subpaths: true,
                    multimodal: true,
                },
            },
            SandboxToolSpec {
                name: "fs_write".to_string(),
                description:
                    "Write UTF-8 text or Base64 binary datasets/artifacts to a file inside /workspace"
                        .to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "properties": {
                        "path": {
                            "type": "string",
                            "minLength": 1,
                            "description": "Target file path inside /workspace"
                        },
                        "content": {
                            "type": "string",
                            "description": "UTF-8 text or Base64-encoded bytes"
                        },
                        "encoding": {
                            "type": "string",
                            "enum": ["utf-8", "base64"],
                            "description": "Content encoding (default: 'utf-8')"
                        },
                        "append": { "type": "boolean" }
                    },
                    "required": ["path", "content"],
                    "additionalProperties": false
                }),
                binding: ToolBinding::FsWrite {
                    base_dir: "/workspace".to_string(),
                    path_template: "/workspace/{{path}}".to_string(),
                    content_param: "content".to_string(),
                    append: false,
                    append_param: Some("append".to_string()),
                    encoding_param: Some("encoding".to_string()),
                    allow_subpaths: true,
                },
            },
        ];

        let sqlite_preset = Self::standard_sqlite(
            "tmp",
            "tmp",
            default_sqlite_db_path(),
            session_mode,
            false,
        );
        tools.extend(sqlite_preset.tools);

        Self {
            name: name.into(),
            description:
                "Flagship Data Analyst preset: persistent Python REPL with automatic chart image attachment, multimodal workspace FS, and built-in SQLite"
                    .to_string(),
            profile: profile.into(),
            session_mode,
            default_mounts: Vec::new(),
            tools,
            updated_at: Utc::now(),
        }
    }

    /// Returns the catalog of built-in `SandboxType` presets for `GET /v1/types/presets`.
    pub fn builtin_presets(profile: impl Into<String>) -> Vec<SandboxTypePreset> {
        let profile = profile.into();
        vec![
            SandboxTypePreset {
                id: "coding_agent".to_string(),
                title: "Coding Agent".to_string(),
                summary: "Full-featured coding workspace: glob/grep/patch, multimodal file I/O, persistent shell session, managed services, and SQLite".to_string(),
                template: Self::coding_agent("coding-agent", &profile, TypeSessionMode::Stateful),
            },
            SandboxTypePreset {
                id: "data_analyst".to_string(),
                title: "Data Analyst".to_string(),
                summary: "Stateful Python data science REPL with auto-attached chart images, multimodal workspace FS, and SQLite".to_string(),
                template: Self::data_analyst("data-analyst", &profile, TypeSessionMode::Stateful),
            },
            SandboxTypePreset {
                id: "standard_workspace".to_string(),
                title: "Standard Workspace + SQLite".to_string(),
                summary: "Read/write /workspace files plus built-in /workspace/data.db SQLite tools".to_string(),
                template: Self::standard_workspace(
                    "standard-workspace",
                    &profile,
                    TypeSessionMode::Stateful,
                    false,
                    true,
                    default_sqlite_db_path(),
                ),
            },
            SandboxTypePreset {
                id: "standard_sqlite".to_string(),
                title: "Standard SQLite Only".to_string(),
                summary: "Strictly confined SQLite schema/query/exec tools against /workspace/data.db".to_string(),
                template: Self::standard_sqlite(
                    "standard-sqlite",
                    &profile,
                    default_sqlite_db_path(),
                    TypeSessionMode::Stateful,
                    false,
                ),
            },
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxTypePreset {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub template: SandboxType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolContentBlock {
    Text {
        text: String,
    },
    Image {
        data: String,
        mime_type: String,
    },
    Resource {
        uri: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mime_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        blob: Option<String>,
    },
}

/// Result of executing a registered SandboxType tool through the Orchestrator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecutionOutcome {
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content_blocks: Vec<ToolContentBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<serde_json::Value>,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInstance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_shutdown: Option<ShutdownSandboxRequest>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_warm_provisioning: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_updated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_digest: Option<String>,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_type: Option<String>,
    pub state: SandboxState,
    /// Underlying `rsandbox` ID (e.g. `sbx_...`), assigned once created on a Worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rsandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_node: Option<String>,
    /// Monotonically increasing fencing epoch written to `_meta/fence.json` before every node assignment.
    pub lease_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_revision: Option<u64>,
    pub encrypted: bool,
    pub sync_strategy: SyncStrategy,
    pub idle_ttl_secs: u64,
    #[serde(default)]
    pub mounts: Vec<VolumeMountRequest>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forked_from_snapshot: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeState {
    Ready,
    Draining,
    Offline,
}

pub const WORKER_PROTOCOL: u16 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCapabilities {
    /// Absent on legacy workers, which cannot read pinned images or private Keychains.
    #[serde(default)]
    pub worker_protocol: u16,
    pub os: String,
    pub arch: String,
    pub linux_namespaces: bool,
    pub rootless_overlay: bool,
    /// True when the worker has a writable Linux cgroups v2 subtree for hard resource limits.
    #[serde(default)]
    pub cgroup_v2: bool,
    /// Delegated cgroups v2 controllers enabled on this worker (e.g. `["cpu", "memory", "pids"]`).
    #[serde(default)]
    pub cgroup_controllers: Vec<String>,
}

impl NodeCapabilities {
    pub fn supports_current_protocol(&self) -> bool {
        self.worker_protocol == WORKER_PROTOCOL
    }

    pub fn detect_local() -> Self {
        Self::detect_local_with_cgroup_root(None)
    }

    pub fn detect_local_with_cgroup_root(cgroup_root: Option<&std::path::Path>) -> Self {
        let os = std::env::consts::OS.to_string();
        let arch = std::env::consts::ARCH.to_string();
        let linux_namespaces = cfg!(target_os = "linux");
        let cg = rsandbox::runtime::linux::cgroup::detect_capabilities(cgroup_root);
        Self {
            os,
            arch,
            worker_protocol: WORKER_PROTOCOL,
            linux_namespaces,
            rootless_overlay: linux_namespaces,
            cgroup_v2: cg.available,
            cgroup_controllers: cg.controllers,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRecord {
    #[serde(default)]
    pub image_digests: BTreeMap<String, String>,
    pub node_id: String,
    /// Internal HTTP endpoint used by Controller to call Worker RPCs (empty in pure standalone mode).
    pub rpc_url: String,
    /// Optional externally reachable Worker endpoint for 1-hop `LeaseTicket` direct clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_url: Option<String>,
    pub state: NodeState,
    pub capabilities: NodeCapabilities,
    pub max_sandboxes: usize,
    pub active_sandboxes: usize,
    pub cache_used_bytes: u64,
    pub cache_budget_bytes: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub images: Vec<String>,
    /// Sandbox IDs currently cached locally on this node (used for locality scoring).
    #[serde(default)]
    pub cached_sandboxes: Vec<String>,
    /// Read-only dataset sources currently hot in this node's shared cache.
    #[serde(default)]
    pub cached_datasets: Vec<String>,
    pub registered_at: DateTime<Utc>,
    pub last_heartbeat_at: DateTime<Utc>,
}

// ---------------- API & RPC Payloads ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub sandbox_type: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub mounts: Vec<VolumeMountRequest>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub idle_ttl_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_start: bool,
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    /// Require a Linux namespace-capable execution node (defaults to false so cross-platform FS/Sync works; true on exec).
    #[serde(default)]
    pub require_linux_exec: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForkSandboxRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_snapshot: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_type: Option<String>,
    #[serde(default = "default_true")]
    pub start: bool,
    #[serde(default)]
    pub copy_keychain: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mounts: Option<Vec<VolumeMountRequest>>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_secs: Option<u64>,
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    #[serde(default)]
    pub require_linux_exec: bool,
}

impl Default for ForkSandboxRequest {
    fn default() -> Self {
        Self {
            name: None,
            from_snapshot: None,
            profile: None,
            sandbox_type: None,
            start: true,
            copy_keychain: false,
            mounts: None,
            env: BTreeMap::new(),
            idle_ttl_secs: None,
            node_selector: BTreeMap::new(),
            require_linux_exec: false,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateSandboxRequest {
    /// Update idle auto-hibernation timeout in seconds (`0` disables auto-hibernation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartSandboxRequest {
    #[serde(default)]
    pub mounts: Option<Vec<VolumeMountRequest>>,
    #[serde(default)]
    pub target_node: Option<String>,
    #[serde(default)]
    pub require_linux_exec: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShutdownSandboxRequest {
    #[serde(default = "default_shutdown_mode")]
    pub mode: ShutdownMode,
    #[serde(default = "default_grace_ms")]
    pub grace_ms: u64,
    #[serde(default)]
    pub keep_remote: bool,
}

fn default_shutdown_mode() -> ShutdownMode {
    ShutdownMode::Hibernate
}

fn default_grace_ms() -> u64 {
    5_000
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrateSandboxRequest {
    #[serde(default)]
    pub target_node: Option<String>,
    #[serde(default = "default_grace_ms")]
    pub grace_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Keys visible through the guest keychain endpoint. None preserves administrative exec access.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_keys: Option<Vec<String>>,
    pub command: Vec<String>,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub stdin: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
    /// Optional extra ephemeral mounts attached only for this execution.
    #[serde(default)]
    pub extra_mounts: Vec<VolumeMountRequest>,
}

fn default_workdir() -> String {
    "/workspace".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResponse {
    pub sandbox_id: String,
    pub exec_id: String,
    pub node_id: String,
    pub lease_epoch: u64,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    #[serde(default)]
    pub oom_killed: bool,
    pub duration_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_usage: Option<ExecResourceUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ExecStreamEvent {
    Started {
        exec_id: String,
        sandbox_id: String,
        node_id: String,
        lease_epoch: u64,
    },
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exit {
        exec_id: String,
        exit_code: Option<i32>,
        signal: Option<i32>,
        timed_out: bool,
        #[serde(default)]
        oom_killed: bool,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sync_revision: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resource_usage: Option<ExecResourceUsage>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveExecInfo {
    pub exec_id: String,
    pub sandbox_id: String,
    pub command: Vec<String>,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsReadRequest {
    pub path: String,
    #[serde(default = "default_fs_max_bytes")]
    pub max_bytes: usize,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

fn default_fs_max_bytes() -> usize {
    4 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsWriteRequest {
    pub path: String,
    pub content: String,
    #[serde(default)]
    pub encoding: rsandbox::storage::patch::FsContentEncoding,
    #[serde(default)]
    pub append: bool,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPatchRequest {
    pub path: String,
    #[serde(flatten)]
    pub spec: rsandbox::storage::patch::FsPatchSpec,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGlobRequest {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(default)]
    pub include_dirs: bool,
    #[serde(default = "default_glob_max_results")]
    pub max_results: usize,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

fn default_glob_max_results() -> usize {
    rsandbox::storage::patch::DEFAULT_GLOB_MAX_RESULTS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsGrepRequest {
    pub pattern: String,
    #[serde(default)]
    pub fixed_strings: bool,
    #[serde(default)]
    pub case_insensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob: Option<String>,
    #[serde(default)]
    pub context_before: usize,
    #[serde(default)]
    pub context_after: usize,
    #[serde(default = "default_grep_max_matches")]
    pub max_matches: usize,
    #[serde(default = "default_grep_max_file_bytes")]
    pub max_file_bytes: usize,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

fn default_grep_max_matches() -> usize {
    rsandbox::storage::patch::DEFAULT_GREP_MAX_MATCHES
}

fn default_grep_max_file_bytes() -> usize {
    rsandbox::storage::patch::DEFAULT_GREP_MAX_FILE_BYTES
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPathRequest {
    #[serde(default = "default_workdir")]
    pub path: String,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbQueryRequest {
    #[serde(default = "default_sqlite_db_path")]
    pub db_path: String,
    pub sql: String,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default = "default_sqlite_max_rows")]
    pub max_rows: usize,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

impl DbQueryRequest {
    pub fn into_sqlite_payload(self) -> rsandbox::storage::sqlite::SqlitePayload {
        rsandbox::storage::sqlite::SqlitePayload {
            db_path: self.db_path,
            sql: Some(self.sql),
            params: self.params,
            statements: Vec::new(),
            max_rows: self.max_rows,
            timeout_ms: self.timeout_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbExecRequest {
    #[serde(default = "default_sqlite_db_path")]
    pub db_path: String,
    #[serde(default)]
    pub sql: Option<String>,
    #[serde(default)]
    pub params: serde_json::Value,
    #[serde(default)]
    pub statements: Vec<rsandbox::storage::sqlite::SqliteStatementInput>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

impl DbExecRequest {
    pub fn into_sqlite_payload(self) -> rsandbox::storage::sqlite::SqlitePayload {
        rsandbox::storage::sqlite::SqlitePayload {
            db_path: self.db_path,
            sql: self.sql,
            params: self.params,
            statements: self.statements,
            max_rows: 0,
            timeout_ms: self.timeout_ms,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbSchemaRequest {
    #[serde(default = "default_sqlite_db_path")]
    pub db_path: String,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

impl DbSchemaRequest {
    pub fn into_sqlite_payload(self) -> rsandbox::storage::sqlite::SqlitePayload {
        rsandbox::storage::sqlite::SqlitePayload {
            db_path: self.db_path,
            sql: None,
            params: serde_json::Value::Null,
            statements: Vec::new(),
            max_rows: 0,
            timeout_ms: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct KeychainSetRequest {
    pub value: String,
    #[serde(default = "default_sqlite_db_path")]
    pub db_path: String,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

impl std::fmt::Debug for KeychainSetRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeychainSetRequest")
            .field("value", &"[REDACTED]")
            .field("db_path", &self.db_path)
            .field("auto_wake", &self.auto_wake)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseTicketRequest {
    #[serde(default = "default_ticket_ttl_secs")]
    pub ttl_secs: u64,
}

fn default_ticket_ttl_secs() -> u64 {
    60
}

impl Default for LeaseTicketRequest {
    fn default() -> Self {
        Self {
            ttl_secs: default_ticket_ttl_secs(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LeaseTicketResponse {
    pub sandbox_id: String,
    pub node_id: String,
    pub lease_epoch: u64,
    pub worker_direct_url: String,
    pub ticket: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for LeaseTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseTicketResponse")
            .field("sandbox_id", &self.sandbox_id)
            .field("node_id", &self.node_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("worker_direct_url", &self.worker_direct_url)
            .field("ticket", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

// ---------------- Internal Worker RPC Payloads ----------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRegisterRequest {
    pub node_id: String,
    pub rpc_url: String,
    #[serde(default)]
    pub direct_url: Option<String>,
    pub capabilities: NodeCapabilities,
    pub max_sandboxes: usize,
    pub cache_budget_bytes: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub images: Vec<String>,
    #[serde(default)]
    pub image_digests: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHeartbeatRequest {
    #[serde(default)]
    pub image_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub observed_at: Option<DateTime<Utc>>,
    pub node_id: String,
    pub active_sandboxes: usize,
    pub cache_used_bytes: u64,
    pub images: Vec<String>,
    pub cached_sandboxes: Vec<String>,
    pub cached_datasets: Vec<String>,
    /// Map of `sandbox_id -> lease_epoch` currently held by this worker.
    pub held_leases: BTreeMap<String, u64>,
    /// Last activity timestamps observed directly on this worker (including 1-hop LeaseTicket traffic).
    #[serde(default)]
    pub lease_activity: BTreeMap<String, DateTime<Utc>>,
    /// Sandbox IDs currently executing an in-flight command (protected from Idle TTL reaping).
    #[serde(default)]
    pub busy_sandboxes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHeartbeatResponse {
    pub server_time: DateTime<Utc>,
    /// Authoritative `sandbox_id -> lease_epoch` map for leases currently assigned to this worker.
    /// Any locally cached sandbox not matching this epoch must be quarantined/evicted by the worker.
    pub valid_leases: BTreeMap<String, u64>,
    pub node_state: NodeState,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerWakeRequest {
    pub sandbox_id: String,
    #[serde(default)]
    pub rsandbox_id: Option<String>,
    pub profile: SandboxProfile,
    pub lease_epoch: u64,
    pub mounts: Vec<VolumeMountRequest>,
    pub env: BTreeMap<String, String>,
    /// Base64-encoded KEK material delivered strictly in-memory over authenticated channel when encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerWakeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerWakeRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("profile", &self.profile.name)
            .field("lease_epoch", &self.lease_epoch)
            .field("mounts", &self.mounts)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerWakeResponse {
    #[serde(default)]
    pub image_digest: Option<String>,
    pub rsandbox_id: String,
    pub sync_revision: Option<u64>,
    pub hydrated_from_remote: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerExecRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub exec: ExecRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerExecRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerExecRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerForkRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
    pub source_sandbox_id: String,
    pub source_rsandbox_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_lease_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_snapshot: Option<String>,
    #[serde(default)]
    pub copy_keychain: bool,
    pub profile: SandboxProfile,
    pub mounts: Vec<VolumeMountRequest>,
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerForkRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerForkRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("source_sandbox_id", &self.source_sandbox_id)
            .field("source_rsandbox_id", &self.source_rsandbox_id)
            .field("from_snapshot", &self.from_snapshot)
            .field("copy_keychain", &self.copy_keychain)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerFsRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub op: String, // "read" | "write" | "list" | "delete" | "mkdir" | "patch" | "glob" | "grep"
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub encoding: rsandbox::storage::patch::FsContentEncoding,
    #[serde(default)]
    pub append: bool,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default = "default_fs_max_bytes")]
    pub max_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_spec: Option<rsandbox::storage::patch::FsPatchSpec>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub glob_opts: Option<rsandbox::storage::patch::FsGlobOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grep_opts: Option<rsandbox::storage::patch::FsGrepOptions>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerFsRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerFsRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("op", &self.op)
            .field("path", &self.path)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerDbRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub op: String, // "query" | "exec" | "schema"
    pub payload: rsandbox::storage::sqlite::SqlitePayload,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerDbRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerDbRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("op", &self.op)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerKeychainRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub op: String, // "set" | "get" | "get_many" | "list" | "delete"
    #[serde(default = "default_sqlite_db_path")]
    pub db_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerKeychainRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerKeychainRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("op", &self.op)
            .field("db_path", &self.db_path)
            .field("key", &self.key)
            .field("keys", &self.keys)
            .field("value", &self.value.as_ref().map(|_| "[REDACTED]"))
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerShutdownRpcRequest {
    #[serde(default)]
    pub mounts: Vec<VolumeMountRequest>,
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub mode: ShutdownMode,
    pub grace_ms: u64,
    pub keep_remote: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerShutdownRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerShutdownRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("mode", &self.mode)
            .field("keep_remote", &self.keep_remote)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerShutdownRpcResponse {
    pub sync_revision: Option<u64>,
    pub evicted: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerCheckpointRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerCheckpointRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerCheckpointRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerCheckpointRpcResponse {
    pub sync_revision: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerKillExecRpcRequest {
    pub sandbox_id: String,
    pub exec_id: String,
    pub lease_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadinessResponse {
    pub ok: bool,
    pub ha_mode: String,
    pub controller_id: String,
    pub is_reconcile_leader: bool,
    pub active_controllers: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiBootstrapResponse {
    pub version: String,
    pub auth_required: bool,
    pub ha_mode: String,
    pub store_configured: bool,
    pub metrics_enabled: bool,
    pub mcp_exposed: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditListQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub sandbox_id: Option<String>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub before_ts: Option<DateTime<Utc>>,
}

impl AuditListQuery {
    pub fn clamped_limit(&self) -> usize {
        self.limit.unwrap_or(100).clamp(1, 500)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventView {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub timestamp: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller: Option<String>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditListResponse {
    pub events: Vec<AuditEventView>,
    pub has_more: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub nodes_total: usize,
    pub nodes_ready: usize,
    pub sandboxes_total: usize,
    pub sandboxes_running: usize,
    pub sandboxes_hibernated: usize,
    pub sandboxes_warm_pooled: usize,
    pub singleflight_coalesced_total: u64,
    pub warm_pool_claims_total: u64,
    pub auto_hibernations_total: u64,
    #[serde(default)]
    pub sandbox_types_total: usize,
    #[serde(default)]
    pub mcp_tool_calls_total: u64,
    #[serde(default)]
    pub mcp_tool_errors_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_running_sandboxes: Option<usize>,
    #[serde(default)]
    pub rate_limited_rejections_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_id: Option<String>,
    #[serde(default = "default_ha_mode")]
    pub ha_mode: String,
    #[serde(default)]
    pub is_reconcile_leader: bool,
    #[serde(default)]
    pub active_controllers: usize,
}

fn default_ha_mode() -> String {
    "local".to_string()
}

fn default_true_flag() -> bool {
    true
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PullImageRequest {
    /// OCI image reference (e.g. `oci://python:3.12-slim`, `ghcr.io/org/tool:v1`)
    pub reference: String,
    /// Optional local/cluster image alias (derived automatically from reference when omitted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Target platform (`linux/amd64`, `linux/arm64`, etc.; defaults to `linux/<host_arch>`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// Optional registry username for private repositories
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Optional registry password for private repositories (never logged or persisted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Optional registry bearer/identity token for private repositories (never logged or persisted)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_token: Option<String>,
    /// Allow plain HTTP registries (disabled by default)
    #[serde(default)]
    pub insecure_http: bool,
    /// Maximum cumulative unpacked rootfs size in MiB (default: 2048, hard cap: 8192)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_unpacked_mb: Option<u64>,
    /// Reuse local OCI layer blob cache (default: true)
    #[serde(default = "default_true_flag")]
    pub use_blob_cache: bool,
    /// Overwrite an existing image alias
    #[serde(default)]
    pub force: bool,
}

impl std::fmt::Debug for PullImageRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PullImageRequest")
            .field("reference", &self.reference)
            .field("name", &self.name)
            .field("platform", &self.platform)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "registry_token",
                &self.registry_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("insecure_http", &self.insecure_http)
            .field("max_unpacked_mb", &self.max_unpacked_mb)
            .field("use_blob_cache", &self.use_blob_cache)
            .field("force", &self.force)
            .finish()
    }
}

/// NDJSON progress event emitted by `POST /v1/images/pull/stream`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum ImagePullStreamEvent {
    Resolving {
        reference: String,
        local_name: String,
        platform: String,
    },
    ManifestResolved {
        digest: String,
        layer_count: usize,
        cached_layers: usize,
        to_download_layers: usize,
    },
    Layer {
        index: usize,
        total: usize,
        digest: String,
        status: String,
    },
    Publishing {
        local_name: String,
        file_count: usize,
        total_bytes: u64,
    },
    Completed {
        manifest: rsandbox::image::ImageManifest,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsMkdirRequest {
    pub path: String,
    #[serde(default = "default_true_flag")]
    pub auto_wake: bool,
}

// ---------------- Stateful Persistent Sessions & Managed Background Services ----------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    Shell,
    Python,
    Node,
}

impl SessionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Python => "python",
            Self::Node => "node",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Running,
    Busy,
    Exited,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionRequest {
    pub kind: SessionKind,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional allowlist of Keychain keys exposed inside this session.
    /// `None` (default for admin REST callers) preserves sandbox default behavior;
    /// `Some(vec![])` strictly disables guest Keychain access (enforced by MCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub sandbox_id: String,
    pub kind: SessionKind,
    pub status: SessionStatus,
    pub cwd: String,
    pub exec_count: u64,
    pub idle_timeout_secs: u64,
    pub created_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExecRequest {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub auto_attach_images: bool,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachedImage {
    pub path: String,
    pub mime_type: String,
    pub data_base64: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionExecResponse {
    pub session_id: String,
    pub sandbox_id: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub cwd: String,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_images: Vec<AttachedImage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum SessionStreamEvent {
    Started {
        session_id: String,
        sandbox_id: String,
    },
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Exit {
        session_id: String,
        exit_code: i32,
        timed_out: bool,
        cwd: String,
        duration_ms: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attached_images: Vec<AttachedImage>,
    },
    Error {
        code: String,
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Starting,
    Ready,
    Running,
    Exited,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartServiceRequest {
    pub name: String,
    pub command: Vec<String>,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional allowlist of Keychain keys exposed inside this service (`Some(vec![])` disables access).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_keys: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_ready_ms: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub sandbox_id: String,
    pub command: Vec<String>,
    pub workdir: String,
    pub status: ServiceStatus,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub log_lines: usize,
    pub log_bytes: usize,
    pub ready_matched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLogEntry {
    pub seq: u64,
    pub timestamp: DateTime<Utc>,
    pub stream: String,
    pub line: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServiceLogsQuery {
    #[serde(default)]
    pub tail: Option<usize>,
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default = "default_true")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLogsResponse {
    pub name: String,
    pub sandbox_id: String,
    pub status: ServiceStatus,
    pub next_seq: u64,
    pub entries: Vec<ServiceLogEntry>,
    pub truncated: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerSessionCreateRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub req: CreateSessionRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSessionListRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerSessionExecRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub session_id: String,
    pub req: SessionExecRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSessionControlRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
    pub session_id: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerServiceStartRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub req: StartServiceRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerServiceListRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerServiceLogsRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
    pub name: String,
    #[serde(default)]
    pub tail: Option<usize>,
    #[serde(default)]
    pub since_seq: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerServiceStopRpcRequest {
    pub sandbox_id: String,
    pub lease_epoch: u64,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotCreateRequest {
    pub name: String,
    #[serde(default = "default_true_flag")]
    pub auto_wake: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotOpQuery {
    #[serde(default = "default_true_flag")]
    pub auto_wake: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerSnapshotRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    /// One of: `list` | `create` | `restore` | `delete`
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerSnapshotRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerSnapshotRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("op", &self.op)
            .field("name", &self.name)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetEventsQuery {
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default = "default_true_flag")]
    pub auto_wake: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct WorkerNetEventsRpcRequest {
    pub sandbox_id: String,
    pub rsandbox_id: String,
    pub lease_epoch: u64,
    pub limit: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kek_b64: Option<String>,
}

impl std::fmt::Debug for WorkerNetEventsRpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerNetEventsRpcRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("rsandbox_id", &self.rsandbox_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("limit", &self.limit)
            .field("action", &self.action)
            .field("kek_b64", &self.kek_b64.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PtyTicketRequest {
    #[serde(default = "default_true_flag")]
    pub auto_wake: bool,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PtyTicketResponse {
    pub ticket: String,
    pub sandbox_id: String,
    pub node_id: String,
    pub lease_epoch: u64,
    pub expires_at: DateTime<Utc>,
    /// Relative WebSocket path on the controller (standalone mode).
    pub ws_path: String,
    /// Optional direct Worker WebSocket URL when running in multi-node cluster mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_ws_url: Option<String>,
}

impl std::fmt::Debug for PtyTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyTicketResponse")
            .field("ticket", &"[REDACTED]")
            .field("sandbox_id", &self.sandbox_id)
            .field("node_id", &self.node_id)
            .field("lease_epoch", &self.lease_epoch)
            .field("expires_at", &self.expires_at)
            .field("ws_path", &self.ws_path)
            .field("direct_ws_url", &self.direct_ws_url)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct PtyWsQuery {
    pub ticket: String,
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub workdir: Option<String>,
}

impl std::fmt::Debug for PtyWsQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyWsQuery")
            .field("ticket", &"[REDACTED]")
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .field("shell", &self.shell)
            .field("workdir", &self.workdir)
            .finish()
    }
}
