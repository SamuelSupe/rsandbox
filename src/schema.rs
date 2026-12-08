use crate::cli::SchemaFormat;
use serde_json::{Map, Value, json};

fn obj_schema(props: Vec<(&str, Value)>, required: &[&str]) -> Value {
    let map: Map<String, Value> = props.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let mut root = json!({ "type": "object", "properties": Value::Object(map), "additionalProperties": false });
    if !required.is_empty() { root["required"] = json!(required); }
    root
}

fn p_sbx() -> (&'static str, Value) { ("sandbox", json!({ "type": "string", "description": "Sandbox ID or alias" })) }
fn p_str(name: &'static str, desc: &str) -> (&'static str, Value) { (name, json!({ "type": "string", "description": desc })) }
fn p_str_def(name: &'static str, def: &str, desc: &str) -> (&'static str, Value) { (name, json!({ "type": "string", "default": def, "description": desc })) }
fn p_ws_path() -> (&'static str, Value) { p_str("path", "Path inside /workspace") }
fn p_db() -> (&'static str, Value) { p_str_def("db", "/workspace/data.db", "SQLite database path inside /workspace") }
fn p_params() -> (&'static str, Value) { ("params", json!({ "description": "Optional positional JSON array or named JSON object bound parameters" })) }
fn p_str_arr(name: &'static str) -> (&'static str, Value) { (name, json!({ "type": "array", "items": { "type": "string" } })) }

pub fn generate_tool_schema(format: SchemaFormat, include_admin: bool) -> Value {
    let mut tools: Vec<(&'static str, &'static str, Value, &'static str)> = vec![
        ("rsandbox_exec",
         "Execute an isolated command inside the Linux sandbox. Only CLIs explicitly bound to network rules by host policy can access external endpoints; all other binaries run completely offline.",
         obj_schema(vec![
             p_sbx(),
             ("command", json!({ "type": "array", "items": { "type": "string" }, "description": "Command executable and arguments inside the sandbox (e.g. [\"sh\", \"-c\", \"ls -la /workspace\"])" })),
             p_str_def("workdir", "/workspace", "Working directory inside sandbox"),
             ("timeout_ms", json!({ "type": "integer", "description": "Optional execution timeout in milliseconds" })),
             p_str("stdin", "Optional UTF-8 text piped to command stdin"),
         ], &["sandbox", "command"]),
         "rsandbox --json exec <sandbox> [--workdir <dir>] [--timeout-ms <ms>] [--stdin <str>] -- <command...>"),
        ("rsandbox_cli_list",
         "List independent CLI executables available inside the sandbox and see which CLIs have bound network access.",
         obj_schema(vec![p_sbx()], &["sandbox"]),
         "rsandbox --json cli list <sandbox>"),
        ("rsandbox_fs_ls",
         "List files and directories inside the sandbox's isolated /workspace storage.",
         obj_schema(vec![p_sbx(), p_str_def("path", "/workspace", "Path inside /workspace")], &["sandbox"]),
         "rsandbox --json fs ls <sandbox> [path]"),
        ("rsandbox_fs_stat",
         "Inspect existence, type, size, permissions, and SHA-256 digest of a path inside /workspace.",
         obj_schema(vec![p_sbx(), p_ws_path()], &["sandbox", "path"]),
         "rsandbox --json fs stat <sandbox> <path>"),
        ("rsandbox_fs_mkdir",
         "Create a directory (including parent directories) inside /workspace.",
         obj_schema(vec![p_sbx(), p_str("path", "Directory path inside /workspace")], &["sandbox", "path"]),
         "rsandbox --json fs mkdir <sandbox> <path>"),
        ("rsandbox_fs_read",
         "Read a file (or specific 1-based line range) safely from the sandbox's isolated /workspace storage.",
         obj_schema(vec![
             p_sbx(), p_ws_path(),
             ("max_bytes", json!({ "type": "integer", "default": 4194304, "description": "Maximum bytes to read" })),
             ("start_line", json!({ "type": "integer", "description": "Optional 1-based inclusive start line" })),
             ("end_line", json!({ "type": "integer", "description": "Optional 1-based inclusive end line" })),
         ], &["sandbox", "path"]),
         "rsandbox --json fs read <sandbox> <path> [--start-line <n>] [--end-line <m>] [--max-bytes <b>]"),
        ("rsandbox_fs_write",
         "Write or append content to a file inside the sandbox's isolated /workspace storage (auto-synced 1:1 to object storage when configured).",
         obj_schema(vec![
             p_sbx(), p_ws_path(), p_str("content", "UTF-8 file content to write"),
             ("append", json!({ "type": "boolean", "default": false })), p_str("mode", "Optional octal permissions such as '0755'"),
         ], &["sandbox", "path", "content"]),
         "rsandbox --json fs write <sandbox> <path> --content <content> [--append] [--mode <octal>]"),
        ("rsandbox_fs_rm",
         "Delete a file or directory inside the sandbox's isolated /workspace storage.",
         obj_schema(vec![p_sbx(), p_ws_path(), ("recursive", json!({ "type": "boolean", "default": false }))], &["sandbox", "path"]),
         "rsandbox --json fs rm <sandbox> <path> [-r]"),
        ("rsandbox_db_schema",
         "Inspect tables, views, columns, and indexes of a built-in SQLite database inside /workspace.",
         obj_schema(vec![p_sbx(), p_db()], &["sandbox"]),
         "rsandbox --json db schema <sandbox> [--db /workspace/data.db]"),
        ("rsandbox_db_query",
         "Execute a strictly read-only parameterized SQL SELECT query against a built-in SQLite database inside /workspace.",
         obj_schema(vec![p_sbx(), p_db(), p_str("sql", "Read-only SQL SELECT query"), p_params(), ("max_rows", json!({ "type": "integer", "default": 500 }))], &["sandbox", "sql"]),
         "rsandbox --json db query <sandbox> --sql <sql> [--db /workspace/data.db] [--params <json>]"),
        ("rsandbox_db_exec",
         "Execute parameterized SQLite write DDL/DML statements against a built-in SQLite database inside /workspace.",
         obj_schema(vec![p_sbx(), p_db(), p_str("sql", "Parameterized SQL statement"), p_params()], &["sandbox", "sql"]),
         "rsandbox --json db exec <sandbox> --sql <sql> [--db /workspace/data.db] [--params <json>]"),
        ("rsandbox_snapshot",
         "Create, list, restore, or remove point-in-time snapshots of the sandbox's isolated storage.",
         obj_schema(vec![("action", json!({ "type": "string", "enum": ["create", "list", "restore", "rm"] })), p_sbx(), p_str("name", "Snapshot name (required for create/restore/rm)")], &["action", "sandbox"]),
         "rsandbox --json snapshot <create|list|restore|rm> <sandbox> [name]"),
        ("rsandbox_reset",
         "Reset the sandbox's writable storage (/workspace and upper layer) back to its clean initial state.",
         obj_schema(vec![p_sbx()], &["sandbox"]),
         "rsandbox --json reset <sandbox>"),
    ];

    if include_admin {
        tools.extend([
            ("rsandbox_admin_image_pull",
             "[Admin] Pull an OCI / Docker image directly from a registry without Docker daemon and publish it locally (and to Object Storage when configured).",
             obj_schema(vec![
                 p_str("reference", "OCI image reference (e.g. oci://python:3.12-slim)"),
                 p_str("name", "Optional local image alias (--as)"),
                 p_str("platform", "Target platform (e.g. linux/amd64, linux/arm64)"),
                 ("force", json!({ "type": "boolean", "default": false })),
             ], &["reference"]),
             "rsandbox --json image pull <reference> [--as <name>] [--platform <os/arch>] [--force]"),
            ("rsandbox_admin_create",
             "[Admin] Create a new isolated sandbox instance with optional command allowlist and per-CLI network bindings.",
             obj_schema(vec![
                 ("name", json!({ "type": "string" })), ("image", json!({ "type": "string", "default": "default" })),
                 p_str_arr("allow_cmds"), p_str_arr("bind_cli_net"), ("quota_mb", json!({ "type": "integer", "default": 512 })),
             ], &[]),
             "rsandbox --json create [options]"),
            ("rsandbox_admin_cli_bind_net",
             "[Admin] Bind or update network whitelist rules for a specific trusted ELF binary inside the sandbox.",
             obj_schema(vec![
                 ("sandbox", json!({ "type": "string" })), ("cli_path", json!({ "type": "string" })),
                 p_str_arr("allow"), ("max_net_mb", json!({ "type": "integer", "default": 64 })),
             ], &["sandbox", "cli_path", "allow"]),
             "rsandbox --json cli bind-net <sandbox> <cli_path> --allow <rule>..."),
        ]);
    }

    match format {
        SchemaFormat::Openai => json!({
            "schema_format": "openai_tools", "agent_safe": !include_admin,
            "tools": tools.into_iter().map(|(name, desc, schema, tpl)| json!({
                "type": "function", "function": { "name": name, "description": desc, "parameters": schema }, "x_cli_template": tpl,
            })).collect::<Vec<_>>()
        }),
        SchemaFormat::Mcp => json!({
            "schema_format": "mcp_tools", "agent_safe": !include_admin,
            "tools": tools.into_iter().map(|(name, desc, schema, tpl)| json!({
                "name": name, "description": desc, "inputSchema": schema, "annotations": { "cliTemplate": tpl },
            })).collect::<Vec<_>>()
        }),
    }
}
