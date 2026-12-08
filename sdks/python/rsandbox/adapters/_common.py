from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from ..errors import NotFoundError
from ..sandbox import Sandbox

IMAGE_MIME_TYPES = {"image/png", "image/jpeg", "image/webp", "image/gif"}
_S, _B, _I = {"type": "string"}, {"type": "boolean"}, {"type": "integer"}


def _schema(properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        out["required"] = required
    return out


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
        return f"{stdout}{'' if stdout.endswith(chr(10)) else chr(10)}[stderr]\n{stderr}"
    return stdout or stderr or "(ok)"


def _require_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"Missing or invalid required string argument '{key}'")
    return val


def _json_out(data: Any, *, dump: Any = None) -> ToolExecutionOutput:
    return ToolExecutionOutput(text=json.dumps(data if dump is None else dump, indent=2), data=data)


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

    def _get_session(kind: str, reset: bool = False) -> str:
        sid = session_cache.get(kind)
        if sid and reset:
            try:
                sandbox.sessions.close(sid)
            except Exception:
                pass
            session_cache.pop(kind, None)
            sid = None
        if not sid:
            sid = sandbox.sessions.create(kind=kind).session_id
            session_cache[kind] = sid
        return sid

    def _exec_session(kind: str, code: str, *, reset: bool = False, timeout_ms: int | None = None, auto_attach_images: bool = False):
        def _run(do_reset: bool):
            return sandbox.sessions.exec(_get_session(kind, do_reset), code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images)
        try:
            return _run(reset)
        except NotFoundError:
            session_cache.pop(kind, None)
            return _run(False)

    def _make_session_tool(kind: str, name: str, description: str, with_images: bool) -> SandboxToolDefinition:
        props: dict[str, Any] = {"code": _S, "reset": _B, "timeout_ms": _I}
        if with_images:
            props["auto_attach_images"] = _B

        def _handler(args: dict[str, Any]) -> ToolExecutionOutput:
            res = _exec_session(
                kind, _require_str(args, "code"), reset=bool(args.get("reset", False)),
                timeout_ms=args.get("timeout_ms"),
                auto_attach_images=bool(args.get("auto_attach_images", True)) if with_images else False,
            )
            imgs = [{"mime_type": img.mime_type, "data": img.data_base64} for img in res.attached_images] if with_images else []
            return ToolExecutionOutput(text=_combine_stream_output(res.stdout, res.stderr), is_error=(res.timed_out or res.exit_code != 0), images=imgs, data=res)

        return SandboxToolDefinition(name=name, description=description, input_schema=_schema(props, ["code"]), handler=_handler)

    def _run_fs_read(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.read(_require_str(args, "path"))
        if res.encoding == "base64" and res.mime_type in IMAGE_MIME_TYPES:
            return ToolExecutionOutput(
                text=f"Read image {res.path} ({res.mime_type}, {res.size_bytes} bytes)",
                images=[{"mime_type": res.mime_type, "data": res.content}],
                data={"path": res.path, "mime_type": res.mime_type, "size_bytes": res.size_bytes},
            )
        return ToolExecutionOutput(text=res.content, data={"path": res.path, "size_bytes": res.size_bytes})

    def _run_fs_write(args: dict[str, Any]) -> ToolExecutionOutput:
        path, content = _require_str(args, "path"), args.get("content")
        if not isinstance(content, str):
            raise ValueError("Missing or invalid required string argument 'content'")
        out = sandbox.fs.write(path, content, encoding=args.get("encoding", "utf-8"), append=bool(args.get("append", False)))
        return ToolExecutionOutput(text=json.dumps(out), data=out)

    def _run_fs_patch(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.patch(_require_str(args, "path"), edits=args.get("edits"), diff=args.get("diff"), dry_run=bool(args.get("dry_run", False)))
        return ToolExecutionOutput(text=res.diff_preview or f"Patched {res.path} ({res.replacements} replacements)", data=res)

    def _run_fs_glob(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.glob(_require_str(args, "pattern"), base_path=args.get("base_path"), include_dirs=bool(args.get("include_dirs", False)), max_results=int(args.get("max_results", 500)))
        return ToolExecutionOutput(text="\n".join(e.path for e in res.entries) or "(no matches)", data=res)

    def _run_fs_grep(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.grep(_require_str(args, "pattern"), fixed_strings=bool(args.get("fixed_strings", False)), case_insensitive=bool(args.get("case_insensitive", False)), base_path=args.get("base_path"), glob=args.get("glob"), max_matches=int(args.get("max_matches", 100)))
        return ToolExecutionOutput(text="\n".join(f"{m.path}:{m.line}:{m.column}: {m.text}" for m in res.matches) or "(no matches)", data=res)

    tools: list[SandboxToolDefinition] = [
        SandboxToolDefinition("fs_read", "Read a file inside the sandbox /workspace directory (supports text and images).",
            _schema({"path": {"type": "string", "description": "Path inside /workspace"}}, ["path"]), _run_fs_read),
        SandboxToolDefinition("fs_write", "Write UTF-8 text or Base64 binary content to a file in /workspace.",
            _schema({"path": _S, "content": _S, "encoding": {"type": "string", "enum": ["utf-8", "base64"]}, "append": _B}, ["path", "content"]), _run_fs_write),
        SandboxToolDefinition("fs_patch", "Atomically patch a UTF-8 file in /workspace via search_replace edits or unified_diff.",
            _schema({"path": _S, "edits": {"type": "array", "items": {"type": "object", "properties": {"old_string": _S, "new_string": _S, "replace_all": _B}, "required": ["old_string", "new_string"]}}, "diff": _S, "dry_run": _B}, ["path"]), _run_fs_patch),
        SandboxToolDefinition("fs_glob", "Find files matching a glob pattern inside /workspace.",
            _schema({"pattern": _S, "base_path": _S, "include_dirs": _B, "max_results": _I}, ["pattern"]), _run_fs_glob),
        SandboxToolDefinition("fs_grep", "Search regex or literal patterns across files inside /workspace.",
            _schema({"pattern": _S, "fixed_strings": _B, "case_insensitive": _B, "base_path": _S, "glob": _S, "max_matches": _I}, ["pattern"]), _run_fs_grep),
        SandboxToolDefinition("fs_list", "List files and directories inside /workspace.",
            _schema({"path": _S}), lambda a: _json_out(sandbox.fs.list(a.get("path", "/workspace")))),
    ]

    if include_shell:
        tools.append(_make_session_tool("shell", "shell_exec", "Run shell commands in a persistent shell session (retains cwd & env).", False))
    if include_python:
        tools.append(_make_session_tool("python", "python_exec", "Execute Python code in a persistent REPL session (retains variables & auto-attaches charts).", True))

    if include_services:
        def _run_service(args: dict[str, Any]) -> ToolExecutionOutput:
            action = _require_str(args, "action")
            if action == "list":
                res = sandbox.services.list()
                return _json_out(res, dump=[asdict(s) for s in res])
            if action == "start":
                name, command = _require_str(args, "name"), args.get("command")
                if not isinstance(command, list) or not command:
                    raise ValueError("service_manage action='start' requires non-empty 'command' list")
                info = sandbox.services.start(name, [str(c) for c in command], workdir=args.get("workdir", "/workspace"), ready_regex=args.get("ready_regex"), wait_ready_ms=args.get("wait_ready_ms"))
                return _json_out(info, dump=asdict(info))
            if action == "logs":
                logs = sandbox.services.logs(_require_str(args, "name"), tail=args.get("tail"), since_seq=args.get("since_seq"))
                return ToolExecutionOutput(text="\n".join(f"[{e.seq} {e.stream}] {e.line}" for e in logs.entries) or "(no logs)", data=logs)
            if action == "stop":
                out = sandbox.services.stop(_require_str(args, "name"))
                return ToolExecutionOutput(text=json.dumps(out), data=out)
            return ToolExecutionOutput(text=f"Unknown service action: {action}", is_error=True)

        tools.append(SandboxToolDefinition("service_manage", "Start, list, inspect logs of, or stop managed background services in the sandbox.",
            _schema({"action": {"type": "string", "enum": ["start", "list", "logs", "stop"]}, "name": _S, "command": {"type": "array", "items": _S}, "workdir": _S, "ready_regex": _S, "wait_ready_ms": _I, "tail": _I, "since_seq": _I}, ["action"]), _run_service))

    if include_sqlite:
        tools.extend([
            SandboxToolDefinition("sqlite_schema", "Inspect tables and columns in /workspace/data.db.", _schema({}), lambda _a: _json_out(sandbox.db.schema())),
            SandboxToolDefinition("sqlite_query", "Run a read-only parameterized SQL SELECT query against /workspace/data.db.",
                _schema({"sql": _S, "params": {}}, ["sql"]), lambda a: _json_out(sandbox.db.query(_require_str(a, "sql"), params=a.get("params")))),
            SandboxToolDefinition("sqlite_exec", "Run parameterized DDL/DML SQL statements against /workspace/data.db.",
                _schema({"sql": _S, "params": {}, "statements": {"type": "array", "items": {"type": "object", "properties": {"sql": _S, "params": {}}, "required": ["sql"]}}}),
                lambda a: _json_out(sandbox.db.exec(a.get("sql"), params=a.get("params"), statements=a.get("statements")))),
        ])

    return tools
