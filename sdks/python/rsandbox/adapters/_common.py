from __future__ import annotations

import json
import math
import threading
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from ..client import _validate_path_segment
from ..errors import NotFoundError, RSandboxError
from ..sandbox import Sandbox

IMAGE_MIME_TYPES = {"image/png", "image/jpeg", "image/webp", "image/gif"}
_S, _B, _I = {"type": "string"}, {"type": "boolean"}, {"type": "integer"}
_FS_WRITE_ENCODINGS = frozenset({"utf-8", "base64"})

MIN_TIMEOUT_MS = 100
MAX_TIMEOUT_MS = 300_000
MAX_GLOB_RESULTS = 5_000
MAX_GREP_MATCHES = 2_000
MAX_WAIT_READY_MS = 30_000
MAX_LOG_TAIL = 1_000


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


class SandboxToolList(list[Any]):
    """List of tool definitions/wrappers with lifecycle cleanup for cached sandbox sessions."""

    def __init__(self, items: list[Any], close_fn: Callable[[], None]) -> None:
        super().__init__(items)
        self._close_fn = close_fn

    def close(self) -> None:
        self._close_fn()

    def __enter__(self) -> SandboxToolList:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def normalize_tool_args(raw_args: Any, *, allow_json_str: bool = False) -> dict[str, Any]:
    if raw_args is None:
        return {}
    if allow_json_str and isinstance(raw_args, str):
        parsed = json.loads(raw_args) if raw_args.strip() else {}
    else:
        parsed = raw_args
    if not isinstance(parsed, dict):
        raise ValueError("Tool arguments must decode to a JSON object")
    return dict(parsed)


class _ToolkitBase:
    """Shared lifecycle and lookup base for Python agent framework toolkits."""

    def __init__(self, tools: list[SandboxToolDefinition]) -> None:
        self._defs = tools
        self._by_name = {t.name: t for t in tools}

    def close(self) -> None:
        if isinstance(self._defs, SandboxToolList):
            self._defs.close()

    def __enter__(self):
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _combine_stream_output(
    stdout: str,
    stderr: str,
    *,
    exit_code: int | None = None,
    timed_out: bool = False,
) -> str:
    if stdout and stderr:
        body = f"{stdout}{'' if stdout.endswith(chr(10)) else chr(10)}[stderr]\n{stderr}"
    else:
        body = stdout or stderr
    if timed_out:
        suffix = f" (exit_code={exit_code})" if exit_code is not None else ""
        prefix = f"[error: timed out{suffix}]"
        return f"{prefix}\n{body}" if body else prefix
    if exit_code is not None and exit_code != 0:
        prefix = f"[error: exit_code={exit_code}]"
        return f"{prefix}\n{body}" if body else prefix
    return body or "(ok)"


def format_tool_output_text(out: ToolExecutionOutput) -> str:
    if not out.is_error:
        return out.text
    text = out.text or "tool execution failed"
    if text.startswith("[error"):
        return text
    return f"[error] {text}"


def _require_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val:
        raise ValueError(f"Missing or invalid required string argument '{key}'")
    return val


def _opt_str(args: dict[str, Any], key: str, default: str | None = None) -> str | None:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, str):
        raise ValueError(f"Invalid argument '{key}': expected string")
    return val


def _opt_enum(args: dict[str, Any], key: str, allowed: frozenset[str], default: str) -> str:
    val = _opt_str(args, key, None)
    if val is None:
        return default
    if val not in allowed:
        choices = ", ".join(sorted(allowed))
        raise ValueError(f"Invalid argument '{key}': expected one of {choices}")
    return val


def _require_str_list(args: dict[str, Any], key: str) -> list[str]:
    val = args.get(key)
    if not isinstance(val, list) or not val or not all(isinstance(item, str) for item in val):
        raise ValueError(f"Invalid argument '{key}': expected non-empty array of strings")
    return list(val)


def _opt_patch_edits(args: dict[str, Any]) -> list[dict[str, Any]] | None:
    raw = args.get("edits")
    if raw is None:
        return None
    if not isinstance(raw, list) or not raw:
        raise ValueError("Invalid argument 'edits': expected non-empty array of edit objects")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid argument 'edits[{idx}]': expected object")
        old_s = item.get("old_string")
        new_s = item.get("new_string")
        if not isinstance(old_s, str) or not old_s:
            raise ValueError(f"Invalid argument 'edits[{idx}].old_string': expected non-empty string")
        if not isinstance(new_s, str):
            raise ValueError(f"Invalid argument 'edits[{idx}].new_string': expected string")
        edit: dict[str, Any] = {"old_string": old_s, "new_string": new_s}
        if item.get("replace_all") is not None:
            if not isinstance(item["replace_all"], bool):
                raise ValueError(f"Invalid argument 'edits[{idx}].replace_all': expected boolean")
            edit["replace_all"] = item["replace_all"]
        if item.get("expected_occurrences") is not None:
            occ = _opt_int(item, "expected_occurrences", min_val=1)
            edit["expected_occurrences"] = occ
        out.append(edit)
    return out


def _opt_sql_statements(args: dict[str, Any]) -> list[dict[str, Any]] | None:
    raw = args.get("statements")
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise ValueError("Invalid argument 'statements': expected array")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"Invalid argument 'statements[{idx}]': expected object")
        sql = item.get("sql")
        if not isinstance(sql, str) or not sql:
            raise ValueError(f"Invalid argument 'statements[{idx}].sql': expected non-empty string")
        stmt: dict[str, Any] = {"sql": sql}
        if "params" in item:
            stmt["params"] = item["params"]
        out.append(stmt)
    return out


def _opt_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    val = args.get(key)
    if val is None:
        return default
    if not isinstance(val, bool):
        raise ValueError(f"Invalid argument '{key}': expected boolean")
    return val


def _opt_int(
    args: dict[str, Any],
    key: str,
    default: int | None = None,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int | None:
    val = args.get(key)
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Invalid argument '{key}': expected integer")
    if isinstance(val, float) and (not math.isfinite(val) or not val.is_integer()):
        raise ValueError(f"Invalid argument '{key}': expected integer")
    ival = int(val)
    if min_val is not None:
        ival = max(min_val, ival)
    if max_val is not None:
        ival = min(max_val, ival)
    return ival


def _json_out(data: Any, *, dump: Any = None) -> ToolExecutionOutput:
    return ToolExecutionOutput(text=json.dumps(data if dump is None else dump, indent=2), data=data)


def build_sandbox_tool_definitions(
    sandbox: Sandbox,
    *,
    include_shell: bool = True,
    include_python: bool = False,
    include_services: bool = False,
    include_sqlite: bool = True,
) -> SandboxToolList:
    """Builds high-level agent tool specifications bound to a Sandbox handle."""
    session_cache: dict[str, str] = {}
    session_lock = threading.Lock()
    kind_locks: dict[str, threading.Lock] = {}
    closed = False

    def _kind_lock(kind: str) -> threading.Lock:
        with session_lock:
            lock = kind_locks.get(kind)
            if lock is None:
                lock = threading.Lock()
                kind_locks[kind] = lock
            return lock

    def _get_session(kind: str, reset: bool = False) -> str:
        with session_lock:
            if closed:
                raise RSandboxError("Sandbox tool sessions have been closed")
            if not reset and (cached := session_cache.get(kind)) is not None:
                return cached
        with _kind_lock(kind):
            with session_lock:
                if closed:
                    raise RSandboxError("Sandbox tool sessions have been closed")
                sid = session_cache.get(kind)
            if sid and reset:
                try:
                    sandbox.sessions.close(sid)
                except Exception:
                    pass
                with session_lock:
                    if session_cache.get(kind) == sid:
                        session_cache.pop(kind, None)
                sid = None
            if not sid:
                created_sid = sandbox.sessions.create(kind=kind).session_id
                with session_lock:
                    if closed:
                        should_close = True
                    else:
                        session_cache[kind] = created_sid
                        should_close = False
                if should_close:
                    try:
                        sandbox.sessions.close(created_sid)
                    except Exception:
                        pass
                    raise RSandboxError("Sandbox tool sessions have been closed")
                sid = created_sid
            return sid

    def _close_sessions() -> None:
        nonlocal closed
        with session_lock:
            closed = True
            locks = list(kind_locks.values())
            sids = list(session_cache.values())
            session_cache.clear()
        # Drain any in-flight create/reset holding a per-kind lock before final sweep.
        for lock in locks:
            with lock:
                pass
        with session_lock:
            sids.extend(session_cache.values())
            session_cache.clear()
        seen: set[str] = set()
        for sid in sids:
            if sid in seen:
                continue
            seen.add(sid)
            try:
                sandbox.sessions.close(sid)
            except Exception:
                pass

    def _exec_session(kind: str, code: str, *, reset: bool = False, timeout_ms: int | None = None, auto_attach_images: bool = False):
        used_sid = _get_session(kind, reset)
        try:
            return sandbox.sessions.exec(used_sid, code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images)
        except NotFoundError:
            with session_lock:
                if session_cache.get(kind) == used_sid:
                    session_cache.pop(kind, None)
            retry_sid = _get_session(kind, False)
            return sandbox.sessions.exec(retry_sid, code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images)

    def _make_session_tool(kind: str, name: str, description: str, with_images: bool) -> SandboxToolDefinition:
        props: dict[str, Any] = {"code": _S, "reset": _B, "timeout_ms": _I}
        if with_images:
            props["auto_attach_images"] = _B

        def _handler(args: dict[str, Any]) -> ToolExecutionOutput:
            res = _exec_session(
                kind,
                _require_str(args, "code"),
                reset=_opt_bool(args, "reset", False),
                timeout_ms=_opt_int(args, "timeout_ms", None, min_val=MIN_TIMEOUT_MS, max_val=MAX_TIMEOUT_MS),
                auto_attach_images=_opt_bool(args, "auto_attach_images", True) if with_images else False,
            )
            imgs = [{"mime_type": img.mime_type, "data": img.data_base64} for img in res.attached_images] if with_images else []
            is_err = bool(res.timed_out or res.exit_code != 0)
            text = _combine_stream_output(res.stdout, res.stderr, exit_code=res.exit_code, timed_out=res.timed_out)
            return ToolExecutionOutput(text=text, is_error=is_err, images=imgs, data=res)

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
        encoding = _opt_enum(args, "encoding", _FS_WRITE_ENCODINGS, "utf-8")
        out = sandbox.fs.write(path, content, encoding=encoding, append=_opt_bool(args, "append", False))
        return ToolExecutionOutput(text=json.dumps(out), data=out)

    def _run_fs_patch(args: dict[str, Any]) -> ToolExecutionOutput:
        res = sandbox.fs.patch(
            _require_str(args, "path"),
            edits=_opt_patch_edits(args),
            diff=_opt_str(args, "diff", None),
            dry_run=_opt_bool(args, "dry_run", False),
        )
        return ToolExecutionOutput(text=res.diff_preview or f"Patched {res.path} ({res.replacements} replacements)", data=res)

    def _run_fs_glob(args: dict[str, Any]) -> ToolExecutionOutput:
        max_results = _opt_int(args, "max_results", 500, min_val=1, max_val=MAX_GLOB_RESULTS)
        res = sandbox.fs.glob(
            _require_str(args, "pattern"),
            base_path=_opt_str(args, "base_path", None),
            include_dirs=_opt_bool(args, "include_dirs", False),
            max_results=max_results if max_results is not None else 500,
        )
        return ToolExecutionOutput(text="\n".join(e.path for e in res.entries) or "(no matches)", data=res)

    def _run_fs_grep(args: dict[str, Any]) -> ToolExecutionOutput:
        max_matches = _opt_int(args, "max_matches", 100, min_val=1, max_val=MAX_GREP_MATCHES)
        res = sandbox.fs.grep(
            _require_str(args, "pattern"),
            fixed_strings=_opt_bool(args, "fixed_strings", False),
            case_insensitive=_opt_bool(args, "case_insensitive", False),
            base_path=_opt_str(args, "base_path", None),
            glob=_opt_str(args, "glob", None),
            max_matches=max_matches if max_matches is not None else 100,
        )
        return ToolExecutionOutput(text="\n".join(f"{m.path}:{m.line}:{m.column}: {m.text}" for m in res.matches) or "(no matches)", data=res)

    def _run_fs_list(args: dict[str, Any]) -> ToolExecutionOutput:
        path = _opt_str(args, "path", "/workspace") or "/workspace"
        return _json_out(sandbox.fs.list(path))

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
            _schema({"path": _S}), _run_fs_list),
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
                name = _validate_path_segment(_require_str(args, "name"), "service_name")
                command = _require_str_list(args, "command")
                workdir = _opt_str(args, "workdir", "/workspace") or "/workspace"
                info = sandbox.services.start(
                    name,
                    command,
                    workdir=workdir,
                    ready_regex=_opt_str(args, "ready_regex", None),
                    wait_ready_ms=_opt_int(args, "wait_ready_ms", None, min_val=MIN_TIMEOUT_MS, max_val=MAX_WAIT_READY_MS),
                )
                return _json_out(info, dump=asdict(info))
            if action == "logs":
                name = _validate_path_segment(_require_str(args, "name"), "service_name")
                logs = sandbox.services.logs(
                    name,
                    tail=_opt_int(args, "tail", None, min_val=1, max_val=MAX_LOG_TAIL),
                    since_seq=_opt_int(args, "since_seq", None, min_val=0),
                )
                return ToolExecutionOutput(text="\n".join(f"[{e.seq} {e.stream}] {e.line}" for e in logs.entries) or "(no logs)", data=logs)
            if action == "stop":
                name = _validate_path_segment(_require_str(args, "name"), "service_name")
                out = sandbox.services.stop(name)
                return ToolExecutionOutput(text=json.dumps(out), data=out)
            return ToolExecutionOutput(text=f"Unknown service action: {action}", is_error=True)

        tools.append(SandboxToolDefinition("service_manage", "Start, list, inspect logs of, or stop managed background services in the sandbox.",
            _schema({"action": {"type": "string", "enum": ["start", "list", "logs", "stop"]}, "name": _S, "command": {"type": "array", "items": _S}, "workdir": _S, "ready_regex": _S, "wait_ready_ms": _I, "tail": _I, "since_seq": _I}, ["action"]), _run_service))

    if include_sqlite:
        def _run_sqlite_exec(args: dict[str, Any]) -> ToolExecutionOutput:
            stmts = _opt_sql_statements(args)
            return _json_out(sandbox.db.exec(_opt_str(args, "sql", None), params=args.get("params"), statements=stmts))

        tools.extend([
            SandboxToolDefinition("sqlite_schema", "Inspect tables and columns in /workspace/data.db.", _schema({}), lambda _a: _json_out(sandbox.db.schema())),
            SandboxToolDefinition("sqlite_query", "Run a read-only parameterized SQL SELECT query against /workspace/data.db.",
                _schema({"sql": _S, "params": {}}, ["sql"]), lambda a: _json_out(sandbox.db.query(_require_str(a, "sql"), params=a.get("params")))),
            SandboxToolDefinition("sqlite_exec", "Run parameterized DDL/DML SQL statements against /workspace/data.db.",
                _schema({"sql": _S, "params": {}, "statements": {"type": "array", "items": {"type": "object", "properties": {"sql": _S, "params": {}}, "required": ["sql"]}}}),
                _run_sqlite_exec),
        ])

    return SandboxToolList(tools, _close_sessions)
