from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from ..errors import NotFoundError
from ..sandbox import Sandbox

IMAGE_MIME_TYPES = {"image/png", "image/jpeg", "image/webp", "image/gif"}


@dataclass(slots=True)
class ToolExecutionOutput:
    text: str
    is_error: bool = False
    images: list[dict[str, str]] = field(default_factory=list)
    data: Any = None


@dataclass(slots=True)
class SandboxToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Callable[[dict[str, Any]], ToolExecutionOutput]


def _combine_stream_output(stdout: str, stderr: str) -> str:
    if stdout and stderr:
        sep = "" if stdout.endswith("\n") else "\n"
        return f"{stdout}{sep}[stderr]\n{stderr}"
    return stdout or stderr or "(ok)"


def _require_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"Missing or invalid required string argument '{key}'")
    return val


def build_sandbox_tool_definitions(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
) -> list[SandboxToolDefinition]:
    """Builds high-level agent tool specifications bound to a Sandbox handle."""
    session_cache: dict[str, str] = {}

    def _get_or_create_session(kind: str, reset: bool = False) -> str:
        sid = session_cache.get(kind)
        if sid and reset:
            try:
                sandbox.sessions.close(sid)
            except Exception:
                pass
            session_cache.pop(kind, None)
            sid = None
        if not sid:
            created = sandbox.sessions.create(kind=kind)
            sid = created.session_id
            session_cache[kind] = sid
        return sid

    def _exec_in_cached_session(
        kind: str,
        code: str,
        *,
        reset: bool = False,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ):
        sid = _get_or_create_session(kind, reset=reset)
        try:
            return sandbox.sessions.exec(
                sid,
                code,
                timeout_ms=timeout_ms,
                auto_attach_images=auto_attach_images,
            )
        except NotFoundError:
            # Session expired on idle or sandbox was hibernated/restarted; auto-recover once.
            session_cache.pop(kind, None)
            sid = _get_or_create_session(kind, reset=False)
            return sandbox.sessions.exec(
                sid,
                code,
                timeout_ms=timeout_ms,
                auto_attach_images=auto_attach_images,
            )

    def _run_fs_read(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.read(_require_str(args, "path"))
        if res.encoding == "base64" and res.mime_type in IMAGE_MIME_TYPES:
            return ToolExecutionOutput(
                text=f"Read image {res.path} ({res.mime_type}, {res.size_bytes} bytes)",
                images=[{"mime_type": res.mime_type, "data": res.content}],
                data={"path": res.path, "mime_type": res.mime_type, "size_bytes": res.size_bytes},
            )
        return ToolExecutionOutput(
            text=res.content, data={"path": res.path, "size_bytes": res.size_bytes}
        )

    def _run_fs_write(args: dict[str, Any]) -> ToolExecutionOutput:
        path = _require_str(args, "path")
        content = args.get("content")
        if not isinstance(content, str):
            raise ValueError("Missing or invalid required string argument 'content'")
        out = sandbox.fs.write(
            path,
            content,
            encoding=args.get("encoding", "utf-8"),
            append=bool(args.get("append", False)),
        )
        return ToolExecutionOutput(text=json.dumps(out), data=out)

    def _run_fs_patch(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.patch(
            _require_str(args, "path"),
            edits=args.get("edits"),
            diff=args.get("diff"),
            dry_run=bool(args.get("dry_run", False)),
        )
        return ToolExecutionOutput(
            text=res.diff_preview or f"Patched {res.path} ({res.replacements} replacements)",
            data=res,
        )

    def _run_fs_glob(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.glob(
            _require_str(args, "pattern"),
            base_path=args.get("base_path"),
            include_dirs=bool(args.get("include_dirs", False)),
            max_results=int(args.get("max_results", 500)),
        )
        lines = [e.path for e in res.entries]
        return ToolExecutionOutput(text="\n".join(lines) if lines else "(no matches)", data=res)

    def _run_fs_grep(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.grep(
            _require_str(args, "pattern"),
            fixed_strings=bool(args.get("fixed_strings", False)),
            case_insensitive=bool(args.get("case_insensitive", False)),
            base_path=args.get("base_path"),
            glob=args.get("glob"),
            max_matches=int(args.get("max_matches", 100)),
        )
        lines = [f"{m.path}:{m.line}:{m.column}: {m.text}" for m in res.matches]
        return ToolExecutionOutput(text="\n".join(lines) if lines else "(no matches)", data=res)

    def _run_fs_list(args: dict[str, Any]) -> ToolExecutionOutput:
        out = sandbox.fs.list(args.get("path", "/workspace"))
        return ToolExecutionOutput(text=json.dumps(out, indent=2), data=out)

    tools: list[SandboxToolDefinition] = [
        SandboxToolDefinition(
            name="fs_read",
            description="Read a file inside the sandbox /workspace directory (supports text and images).",
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string", "description": "Path inside /workspace"}},
                "required": ["path"],
                "additionalProperties": False,
            },
            handler=_run_fs_read,
        ),
        SandboxToolDefinition(
            name="fs_write",
            description="Write UTF-8 text or Base64 binary content to a file in /workspace.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                    "encoding": {"type": "string", "enum": ["utf-8", "base64"]},
                    "append": {"type": "boolean"},
                },
                "required": ["path", "content"],
                "additionalProperties": False,
            },
            handler=_run_fs_write,
        ),
        SandboxToolDefinition(
            name="fs_patch",
            description="Atomically patch a UTF-8 file in /workspace via search_replace edits or unified_diff.",
            input_schema={
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old_string": {"type": "string"},
                                "new_string": {"type": "string"},
                                "replace_all": {"type": "boolean"},
                            },
                            "required": ["old_string", "new_string"],
                        },
                    },
                    "diff": {"type": "string"},
                    "dry_run": {"type": "boolean"},
                },
                "required": ["path"],
                "additionalProperties": False,
            },
            handler=_run_fs_patch,
        ),
        SandboxToolDefinition(
            name="fs_glob",
            description="Find files matching a glob pattern inside /workspace.",
            input_schema={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "base_path": {"type": "string"},
                    "include_dirs": {"type": "boolean"},
                    "max_results": {"type": "integer"},
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
            handler=_run_fs_glob,
        ),
        SandboxToolDefinition(
            name="fs_grep",
            description="Search regex or literal patterns across files inside /workspace.",
            input_schema={
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "fixed_strings": {"type": "boolean"},
                    "case_insensitive": {"type": "boolean"},
                    "base_path": {"type": "string"},
                    "glob": {"type": "string"},
                    "max_matches": {"type": "integer"},
                },
                "required": ["pattern"],
                "additionalProperties": False,
            },
            handler=_run_fs_grep,
        ),
        SandboxToolDefinition(
            name="fs_list",
            description="List files and directories inside /workspace.",
            input_schema={
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "additionalProperties": False,
            },
            handler=_run_fs_list,
        ),
    ]

    if include_shell:

        def _run_shell(args: dict[str, Any]) -> ToolExecutionOutput:
            res = _exec_in_cached_session(
                "shell",
                _require_str(args, "code"),
                reset=bool(args.get("reset", False)),
                timeout_ms=args.get("timeout_ms"),
            )
            text = _combine_stream_output(res.stdout, res.stderr)
            return ToolExecutionOutput(
                text=text, is_error=(res.timed_out or res.exit_code != 0), data=res
            )

        tools.append(
            SandboxToolDefinition(
                name="shell_exec",
                description="Run shell commands in a persistent shell session (retains cwd & env).",
                input_schema={
                    "type": "object",
                    "properties": {
                        "code": {"type": "string"},
                        "reset": {"type": "boolean"},
                        "timeout_ms": {"type": "integer"},
                    },
                    "required": ["code"],
                    "additionalProperties": False,
                },
                handler=_run_shell,
            )
        )

    if include_python:

        def _run_python(args: dict[str, Any]) -> ToolExecutionOutput:
            res = _exec_in_cached_session(
                "python",
                _require_str(args, "code"),
                reset=bool(args.get("reset", False)),
                timeout_ms=args.get("timeout_ms"),
                auto_attach_images=bool(args.get("auto_attach_images", True)),
            )
            text = _combine_stream_output(res.stdout, res.stderr)
            imgs = [
                {"mime_type": img.mime_type, "data": img.data_base64}
                for img in res.attached_images
            ]
            return ToolExecutionOutput(
                text=text,
                is_error=(res.timed_out or res.exit_code != 0),
                images=imgs,
                data=res,
            )

        tools.append(
            SandboxToolDefinition(
                name="python_exec",
                description="Execute Python code in a persistent REPL session (retains variables & auto-attaches charts).",
                input_schema={
                    "type": "object",
                    "properties": {
                        "code": {"type": "string"},
                        "reset": {"type": "boolean"},
                        "timeout_ms": {"type": "integer"},
                        "auto_attach_images": {"type": "boolean"},
                    },
                    "required": ["code"],
                    "additionalProperties": False,
                },
                handler=_run_python,
            )
        )

    if include_services:

        def _run_service(args: dict[str, Any]) -> ToolExecutionOutput:
            action = _require_str(args, "action")
            if action == "list":
                res = sandbox.services.list()
                return ToolExecutionOutput(
                    text=json.dumps([asdict(s) for s in res], indent=2), data=res
                )
            if action == "start":
                name = _require_str(args, "name")
                command = args.get("command")
                if not isinstance(command, list) or not command:
                    raise ValueError("service_manage action='start' requires non-empty 'command' list")
                info = sandbox.services.start(
                    name,
                    [str(c) for c in command],
                    workdir=args.get("workdir", "/workspace"),
                    ready_regex=args.get("ready_regex"),
                    wait_ready_ms=args.get("wait_ready_ms"),
                )
                return ToolExecutionOutput(text=json.dumps(asdict(info), indent=2), data=info)
            if action == "logs":
                logs = sandbox.services.logs(
                    _require_str(args, "name"),
                    tail=args.get("tail"),
                    since_seq=args.get("since_seq"),
                )
                lines = [f"[{e.seq} {e.stream}] {e.line}" for e in logs.entries]
                return ToolExecutionOutput(text="\n".join(lines) or "(no logs)", data=logs)
            if action == "stop":
                out = sandbox.services.stop(_require_str(args, "name"))
                return ToolExecutionOutput(text=json.dumps(out), data=out)
            return ToolExecutionOutput(text=f"Unknown service action: {action}", is_error=True)

        tools.append(
            SandboxToolDefinition(
                name="service_manage",
                description="Start, list, inspect logs of, or stop managed background services in the sandbox.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "action": {"type": "string", "enum": ["start", "list", "logs", "stop"]},
                        "name": {"type": "string"},
                        "command": {"type": "array", "items": {"type": "string"}},
                        "workdir": {"type": "string"},
                        "ready_regex": {"type": "string"},
                        "wait_ready_ms": {"type": "integer"},
                        "tail": {"type": "integer"},
                        "since_seq": {"type": "integer"},
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
                handler=_run_service,
            )
        )

    if include_sqlite:

        def _run_sqlite_schema(_args: dict[str, Any]) -> ToolExecutionOutput:
            out = sandbox.db.schema()
            return ToolExecutionOutput(text=json.dumps(out, indent=2), data=out)

        def _run_sqlite_query(args: dict[str, Any]) -> ToolExecutionOutput:
            out = sandbox.db.query(_require_str(args, "sql"), params=args.get("params"))
            return ToolExecutionOutput(text=json.dumps(out, indent=2), data=out)

        def _run_sqlite_exec(args: dict[str, Any]) -> ToolExecutionOutput:
            out = sandbox.db.exec(
                args.get("sql"), params=args.get("params"), statements=args.get("statements")
            )
            return ToolExecutionOutput(text=json.dumps(out, indent=2), data=out)

        tools.extend(
            [
                SandboxToolDefinition(
                    name="sqlite_schema",
                    description="Inspect tables and columns in /workspace/data.db.",
                    input_schema={"type": "object", "properties": {}, "additionalProperties": False},
                    handler=_run_sqlite_schema,
                ),
                SandboxToolDefinition(
                    name="sqlite_query",
                    description="Run a read-only parameterized SQL SELECT query against /workspace/data.db.",
                    input_schema={
                        "type": "object",
                        "properties": {"sql": {"type": "string"}, "params": {}},
                        "required": ["sql"],
                        "additionalProperties": False,
                    },
                    handler=_run_sqlite_query,
                ),
                SandboxToolDefinition(
                    name="sqlite_exec",
                    description="Run parameterized DDL/DML SQL statements against /workspace/data.db.",
                    input_schema={
                        "type": "object",
                        "properties": {
                            "sql": {"type": "string"},
                            "params": {},
                            "statements": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "sql": {"type": "string"},
                                        "params": {},
                                    },
                                    "required": ["sql"],
                                },
                            },
                        },
                        "additionalProperties": False,
                    },
                    handler=_run_sqlite_exec,
                ),
            ]
        )

    return tools
