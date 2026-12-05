use crate::cli::SchemaFormat;
use serde_json::{Value, json};

pub fn generate_tool_schema(format: SchemaFormat, include_admin: bool) -> Value {
    let mut tools = vec![
        tool_def(
            "rsandbox_exec",
            "Execute an isolated command inside the Linux sandbox. Only CLIs explicitly bound to network rules by host policy can access external endpoints; all other binaries run completely offline.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "command": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Command executable and arguments inside the sandbox (e.g. [\"sh\", \"-c\", \"ls -la /workspace\"])"
                    },
                    "workdir": { "type": "string", "default": "/workspace", "description": "Working directory inside sandbox" },
                    "timeout_ms": { "type": "integer", "description": "Optional execution timeout in milliseconds" },
                    "stdin": { "type": "string", "description": "Optional UTF-8 text piped to command stdin" }
                },
                "required": ["sandbox", "command"],
                "additionalProperties": false
            }),
            "rsandbox --json exec <sandbox> [--workdir <dir>] [--timeout-ms <ms>] [--stdin <str>] -- <command...>",
        ),
        tool_def(
            "rsandbox_cli_list",
            "List independent CLI executables available inside the sandbox and see which CLIs have bound network access.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" }
                },
                "required": ["sandbox"],
                "additionalProperties": false
            }),
            "rsandbox --json cli list <sandbox>",
        ),
        tool_def(
            "rsandbox_fs_ls",
            "List files and directories inside the sandbox's isolated /workspace storage.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "path": { "type": "string", "default": "/workspace", "description": "Path inside /workspace" }
                },
                "required": ["sandbox"],
                "additionalProperties": false
            }),
            "rsandbox --json fs ls <sandbox> [path]",
        ),
        tool_def(
            "rsandbox_fs_stat",
            "Inspect existence, type, size, permissions, and SHA-256 digest of a path inside /workspace.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "path": { "type": "string", "description": "Path inside /workspace" }
                },
                "required": ["sandbox", "path"],
                "additionalProperties": false
            }),
            "rsandbox --json fs stat <sandbox> <path>",
        ),
        tool_def(
            "rsandbox_fs_mkdir",
            "Create a directory (including parent directories) inside /workspace.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "path": { "type": "string", "description": "Directory path inside /workspace" }
                },
                "required": ["sandbox", "path"],
                "additionalProperties": false
            }),
            "rsandbox --json fs mkdir <sandbox> <path>",
        ),
        tool_def(
            "rsandbox_fs_read",
            "Read a file (or specific 1-based line range) safely from the sandbox's isolated /workspace storage.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "path": { "type": "string", "description": "Path inside /workspace" },
                    "max_bytes": { "type": "integer", "default": 4194304, "description": "Maximum bytes to read" },
                    "start_line": { "type": "integer", "description": "Optional 1-based inclusive start line" },
                    "end_line": { "type": "integer", "description": "Optional 1-based inclusive end line" }
                },
                "required": ["sandbox", "path"],
                "additionalProperties": false
            }),
            "rsandbox --json fs read <sandbox> <path> [--start-line <n>] [--end-line <m>] [--max-bytes <b>]",
        ),
        tool_def(
            "rsandbox_fs_write",
            "Write or append content to a file inside the sandbox's isolated /workspace storage (auto-synced 1:1 to object storage when configured).",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "path": { "type": "string", "description": "Path inside /workspace" },
                    "content": { "type": "string", "description": "UTF-8 file content to write" },
                    "append": { "type": "boolean", "default": false },
                    "mode": { "type": "string", "description": "Optional octal permissions such as '0755'" }
                },
                "required": ["sandbox", "path", "content"],
                "additionalProperties": false
            }),
            "rsandbox --json fs write <sandbox> <path> --content <content> [--append] [--mode <octal>]",
        ),
        tool_def(
            "rsandbox_fs_rm",
            "Delete a file or directory inside the sandbox's isolated /workspace storage.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "path": { "type": "string", "description": "Path inside /workspace" },
                    "recursive": { "type": "boolean", "default": false }
                },
                "required": ["sandbox", "path"],
                "additionalProperties": false
            }),
            "rsandbox --json fs rm <sandbox> <path> [-r]",
        ),
        tool_def(
            "rsandbox_db_schema",
            "Inspect tables, views, columns, and indexes of a built-in SQLite database inside /workspace.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "db": { "type": "string", "default": "/workspace/data.db", "description": "SQLite database path inside /workspace" }
                },
                "required": ["sandbox"],
                "additionalProperties": false
            }),
            "rsandbox --json db schema <sandbox> [--db /workspace/data.db]",
        ),
        tool_def(
            "rsandbox_db_query",
            "Execute a strictly read-only parameterized SQL SELECT query against a built-in SQLite database inside /workspace.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "db": { "type": "string", "default": "/workspace/data.db", "description": "SQLite database path inside /workspace" },
                    "sql": { "type": "string", "description": "Read-only SQL SELECT query" },
                    "params": { "description": "Optional positional JSON array or named JSON object bound parameters" },
                    "max_rows": { "type": "integer", "default": 500 }
                },
                "required": ["sandbox", "sql"],
                "additionalProperties": false
            }),
            "rsandbox --json db query <sandbox> --sql <sql> [--db /workspace/data.db] [--params <json>]",
        ),
        tool_def(
            "rsandbox_db_exec",
            "Execute parameterized SQLite write DDL/DML statements against a built-in SQLite database inside /workspace.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "db": { "type": "string", "default": "/workspace/data.db", "description": "SQLite database path inside /workspace" },
                    "sql": { "type": "string", "description": "Parameterized SQL statement" },
                    "params": { "description": "Optional positional JSON array or named JSON object bound parameters" }
                },
                "required": ["sandbox", "sql"],
                "additionalProperties": false
            }),
            "rsandbox --json db exec <sandbox> --sql <sql> [--db /workspace/data.db] [--params <json>]",
        ),
        tool_def(
            "rsandbox_snapshot",
            "Create, list, restore, or remove point-in-time snapshots of the sandbox's isolated storage.",
            json!({
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["create", "list", "restore", "rm"] },
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" },
                    "name": { "type": "string", "description": "Snapshot name (required for create/restore/rm)" }
                },
                "required": ["action", "sandbox"],
                "additionalProperties": false
            }),
            "rsandbox --json snapshot <create|list|restore|rm> <sandbox> [name]",
        ),
        tool_def(
            "rsandbox_reset",
            "Reset the sandbox's writable storage (/workspace and upper layer) back to its clean initial state.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string", "description": "Sandbox ID or alias" }
                },
                "required": ["sandbox"],
                "additionalProperties": false
            }),
            "rsandbox --json reset <sandbox>",
        ),
    ];

    if include_admin {
        tools.push(tool_def(
            "rsandbox_admin_image_pull",
            "[Admin] Pull an OCI / Docker image directly from a registry without Docker daemon and publish it locally (and to Object Storage when configured).",
            json!({
                "type": "object",
                "properties": {
                    "reference": { "type": "string", "description": "OCI image reference (e.g. oci://python:3.12-slim)" },
                    "name": { "type": "string", "description": "Optional local image alias (--as)" },
                    "platform": { "type": "string", "description": "Target platform (e.g. linux/amd64, linux/arm64)" },
                    "force": { "type": "boolean", "default": false }
                },
                "required": ["reference"],
                "additionalProperties": false
            }),
            "rsandbox --json image pull <reference> [--as <name>] [--platform <os/arch>] [--force]",
        ));
        tools.push(tool_def(
            "rsandbox_admin_create",
            "[Admin] Create a new isolated sandbox instance with optional command allowlist and per-CLI network bindings.",
            json!({
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "image": { "type": "string", "default": "default" },
                    "allow_cmds": { "type": "array", "items": { "type": "string" } },
                    "bind_cli_net": { "type": "array", "items": { "type": "string" } },
                    "quota_mb": { "type": "integer", "default": 512 }
                },
                "additionalProperties": false
            }),
            "rsandbox --json create [options]",
        ));
        tools.push(tool_def(
            "rsandbox_admin_cli_bind_net",
            "[Admin] Bind or update network whitelist rules for a specific trusted ELF binary inside the sandbox.",
            json!({
                "type": "object",
                "properties": {
                    "sandbox": { "type": "string" },
                    "cli_path": { "type": "string" },
                    "allow": { "type": "array", "items": { "type": "string" } },
                    "max_net_mb": { "type": "integer", "default": 64 }
                },
                "required": ["sandbox", "cli_path", "allow"],
                "additionalProperties": false
            }),
            "rsandbox --json cli bind-net <sandbox> <cli_path> --allow <rule>...",
        ));
    }

    match format {
        SchemaFormat::Openai => json!({
            "schema_format": "openai_tools",
            "agent_safe": !include_admin,
            "tools": tools.into_iter().map(|t| json!({
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["input_schema"],
                },
                "x_cli_template": t["cli_template"],
            })).collect::<Vec<_>>()
        }),
        SchemaFormat::Mcp => json!({
            "schema_format": "mcp_tools",
            "agent_safe": !include_admin,
            "tools": tools.into_iter().map(|t| json!({
                "name": t["name"],
                "description": t["description"],
                "inputSchema": t["input_schema"],
                "annotations": {
                    "cliTemplate": t["cli_template"]
                }
            })).collect::<Vec<_>>()
        }),
    }
}

fn tool_def(name: &str, description: &str, input_schema: Value, cli_template: &str) -> Value {
    json!({
        "name": name,
        "description": description,
        "input_schema": input_schema,
        "cli_template": cli_template,
    })
}
