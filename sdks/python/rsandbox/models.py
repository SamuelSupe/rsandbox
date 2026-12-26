from __future__ import annotations

import base64
from dataclasses import MISSING, dataclass, field, fields
from typing import Any, ClassVar, TypeVar

T = TypeVar("T", bound="_Model")
_SCALAR: dict[str, Any] = {"str": str, "int": int, "bool": bool}
_ZERO: dict[str, Any] = {"str": "", "int": 0, "bool": False}


def _coerce(ftype: str, val: Any) -> Any:
    if val is None:
        return None
    if ftype in _SCALAR:
        return _SCALAR[ftype](val)
    if ftype == "list[str]":
        return [str(x) for x in val]
    if ftype.startswith("list[") and ftype.endswith("]"):
        inner = globals().get(ftype[5:-1])
        return [inner.from_dict(x) for x in val] if isinstance(inner, type) and issubclass(inner, _Model) else list(val)
    return val


class _Model:
    __slots__ = ()
    _required: ClassVar[tuple[str, ...]] = ()
    _defaults: ClassVar[dict[str, Any]] = {}

    @classmethod
    def from_dict(cls: type[T], data: dict[str, Any]) -> T:
        kw: dict[str, Any] = {}
        for f in fields(cls):  # type: ignore[arg-type]
            name, ftype = f.name, str(f.type)
            if name == "raw":
                kw[name] = data
            elif name in cls._required:
                kw[name] = _coerce(ftype, data[name])
            elif name in data and data[name] is not None:
                kw[name] = _coerce(ftype, data[name])
            elif name in cls._defaults:
                kw[name] = _coerce(ftype, cls._defaults[name])
            elif f.default is not MISSING:
                kw[name] = _coerce(ftype, f.default)
            elif f.default_factory is not MISSING:
                kw[name] = f.default_factory()
            else:
                kw[name] = [] if ftype.startswith("list[") else _ZERO.get(ftype)
        return cls(**kw)


@dataclass(slots=True)
class LeaseTicket(_Model):
    sandbox_id: str
    node_id: str
    lease_epoch: int
    worker_direct_url: str
    ticket: str
    expires_at: str
    has_vault_keychain: bool = False
    _required: ClassVar[tuple[str, ...]] = ("sandbox_id", "node_id", "lease_epoch", "worker_direct_url", "ticket", "expires_at")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LeaseTicket:
        # slots=True replaces the class captured by zero-argument super().
        obj = super(LeaseTicket, cls).from_dict(data)
        obj.worker_direct_url = obj.worker_direct_url.rstrip("/")
        return obj

@dataclass(slots=True)
class SandboxInfo(_Model):
    id: str
    profile: str
    state: str
    encrypted: bool
    name: str | None = None
    sandbox_type: str | None = None
    assigned_node: str | None = None
    lease_epoch: int = 0
    sync_revision: int | None = None
    forked_from: str | None = None
    forked_from_snapshot: str | None = None
    has_vault_keychain: bool = False
    raw: dict[str, Any] = field(default_factory=dict)
    _required: ClassVar[tuple[str, ...]] = ("id",)

@dataclass(slots=True)
class ExecResult(_Model):
    sandbox_id: str
    exec_id: str
    node_id: str
    lease_epoch: int
    exit_code: int | None
    signal: int | None
    timed_out: bool
    oom_killed: bool
    duration_ms: int
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    sync_revision: int | None = None
    resource_usage: dict[str, Any] | None = None

@dataclass(slots=True)
class FsReadResult(_Model):
    path: str
    size_bytes: int
    truncated: bool
    encoding: str
    content: str
    mime_type: str | None = None
    _defaults: ClassVar[dict[str, Any]] = {"encoding": "utf-8"}

    def as_bytes(self) -> bytes:
        return base64.b64decode(self.content) if self.encoding == "base64" else self.content.encode("utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsReadResult:
        if data.get("size_bytes") is None:
            data = {**data, "size_bytes": data.get("size", 0)}
        return super(FsReadResult, cls).from_dict(data)

@dataclass(slots=True)
class FsPatchResult(_Model):
    path: str
    applied: bool
    dry_run: bool
    hunks_applied: int
    replacements: int
    bytes_before: int
    bytes_after: int
    lines_added: int
    lines_removed: int
    diff_preview: str

@dataclass(slots=True)
class FsGlobEntry(_Model):
    path: str
    kind: str
    size: int
    _required: ClassVar[tuple[str, ...]] = ("path",)
    _defaults: ClassVar[dict[str, Any]] = {"kind": "file"}

@dataclass(slots=True)
class FsGlobResult(_Model):
    base_path: str
    pattern: str
    entries: list[FsGlobEntry]
    truncated: bool
    _defaults: ClassVar[dict[str, Any]] = {"base_path": "/workspace"}

@dataclass(slots=True)
class FsGrepMatch(_Model):
    path: str
    line: int
    column: int
    text: str
    context_before: list[str] = field(default_factory=list)
    context_after: list[str] = field(default_factory=list)
    _required: ClassVar[tuple[str, ...]] = ("path", "line")
    _defaults: ClassVar[dict[str, Any]] = {"column": 1}

@dataclass(slots=True)
class FsGrepResult(_Model):
    base_path: str
    pattern: str
    matches: list[FsGrepMatch]
    files_scanned: int
    bytes_scanned: int
    truncated: bool
    _defaults: ClassVar[dict[str, Any]] = {"base_path": "/workspace"}

@dataclass(slots=True)
class AttachedImage(_Model):
    path: str
    mime_type: str
    data_base64: str
    size_bytes: int
    _required: ClassVar[tuple[str, ...]] = ("path", "mime_type", "data_base64")

    def as_bytes(self) -> bytes:
        return base64.b64decode(self.data_base64)

@dataclass(slots=True)
class SessionInfo(_Model):
    session_id: str
    sandbox_id: str
    kind: str
    status: str
    cwd: str
    exec_count: int
    idle_timeout_secs: int
    created_at: str
    last_active_at: str
    exit_code: int | None = None
    error: str | None = None
    keychain_isolated: bool = False
    _required: ClassVar[tuple[str, ...]] = ("session_id", "sandbox_id", "kind", "status")
    _defaults: ClassVar[dict[str, Any]] = {"cwd": "/workspace", "idle_timeout_secs": 900}

@dataclass(slots=True)
class SessionExecResult(_Model):
    session_id: str
    sandbox_id: str
    exit_code: int
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    timed_out: bool
    cwd: str
    duration_ms: int
    attached_images: list[AttachedImage] = field(default_factory=list)
    _required: ClassVar[tuple[str, ...]] = ("session_id", "sandbox_id")
    _defaults: ClassVar[dict[str, Any]] = {"cwd": "/workspace"}

@dataclass(slots=True)
class ServiceInfo(_Model):
    name: str
    sandbox_id: str
    command: list[str]
    workdir: str
    status: str
    started_at: str
    updated_at: str
    log_lines: int
    log_bytes: int
    ready_matched: bool
    exit_code: int | None = None
    error: str | None = None
    keychain_isolated: bool = False
    _required: ClassVar[tuple[str, ...]] = ("name", "sandbox_id", "status")
    _defaults: ClassVar[dict[str, Any]] = {"workdir": "/workspace"}

@dataclass(slots=True)
class ServiceLogEntry(_Model):
    seq: int
    timestamp: str
    stream: str
    line: str
    _required: ClassVar[tuple[str, ...]] = ("seq",)
    _defaults: ClassVar[dict[str, Any]] = {"stream": "stdout"}

@dataclass(slots=True)
class ServiceLogsResult(_Model):
    name: str
    sandbox_id: str
    status: str
    next_seq: int
    entries: list[ServiceLogEntry]
    truncated: bool
    _required: ClassVar[tuple[str, ...]] = ("name", "sandbox_id", "status")
