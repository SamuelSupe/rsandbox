from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class LeaseTicket:
    sandbox_id: str
    node_id: str
    lease_epoch: int
    worker_direct_url: str
    ticket: str
    expires_at: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LeaseTicket:
        return cls(
            sandbox_id=str(data["sandbox_id"]),
            node_id=str(data["node_id"]),
            lease_epoch=int(data["lease_epoch"]),
            worker_direct_url=str(data["worker_direct_url"]).rstrip("/"),
            ticket=str(data["ticket"]),
            expires_at=str(data["expires_at"]),
        )


@dataclass(slots=True)
class SandboxInfo:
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
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SandboxInfo:
        return cls(
            id=str(data["id"]),
            profile=str(data.get("profile", "")),
            state=str(data.get("state", "")),
            encrypted=bool(data.get("encrypted", False)),
            name=data.get("name"),
            sandbox_type=data.get("sandbox_type"),
            assigned_node=data.get("assigned_node"),
            lease_epoch=int(data.get("lease_epoch", 0)),
            sync_revision=data.get("sync_revision"),
            forked_from=data.get("forked_from"),
            forked_from_snapshot=data.get("forked_from_snapshot"),
            raw=data,
        )


@dataclass(slots=True)
class ExecResult:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecResult:
        return cls(
            sandbox_id=str(data.get("sandbox_id", "")),
            exec_id=str(data.get("exec_id", "")),
            node_id=str(data.get("node_id", "")),
            lease_epoch=int(data.get("lease_epoch", 0)),
            exit_code=data.get("exit_code"),
            signal=data.get("signal"),
            timed_out=bool(data.get("timed_out", False)),
            oom_killed=bool(data.get("oom_killed", False)),
            duration_ms=int(data.get("duration_ms", 0)),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            stdout_truncated=bool(data.get("stdout_truncated", False)),
            stderr_truncated=bool(data.get("stderr_truncated", False)),
            sync_revision=data.get("sync_revision"),
            resource_usage=data.get("resource_usage"),
        )


@dataclass(slots=True)
class FsReadResult:
    path: str
    size_bytes: int
    truncated: bool
    encoding: str
    content: str
    mime_type: str | None = None

    def as_bytes(self) -> bytes:
        if self.encoding == "base64":
            return base64.b64decode(self.content)
        return self.content.encode("utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsReadResult:
        raw_size = data.get("size_bytes")
        if raw_size is None:
            raw_size = data.get("size", 0)
        return cls(
            path=str(data.get("path", "")),
            size_bytes=int(raw_size),
            truncated=bool(data.get("truncated", False)),
            encoding=str(data.get("encoding", "utf-8")),
            content=str(data.get("content", "")),
            mime_type=data.get("mime_type"),
        )


@dataclass(slots=True)
class FsPatchResult:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsPatchResult:
        return cls(
            path=str(data.get("path", "")),
            applied=bool(data.get("applied", False)),
            dry_run=bool(data.get("dry_run", False)),
            hunks_applied=int(data.get("hunks_applied", 0)),
            replacements=int(data.get("replacements", 0)),
            bytes_before=int(data.get("bytes_before", 0)),
            bytes_after=int(data.get("bytes_after", 0)),
            lines_added=int(data.get("lines_added", 0)),
            lines_removed=int(data.get("lines_removed", 0)),
            diff_preview=str(data.get("diff_preview", "")),
        )


@dataclass(slots=True)
class FsGlobEntry:
    path: str
    kind: str
    size: int

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsGlobEntry:
        return cls(
            path=str(data["path"]),
            kind=str(data.get("kind", "file")),
            size=int(data.get("size", 0)),
        )


@dataclass(slots=True)
class FsGlobResult:
    base_path: str
    pattern: str
    entries: list[FsGlobEntry]
    truncated: bool

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsGlobResult:
        return cls(
            base_path=str(data.get("base_path", "/workspace")),
            pattern=str(data.get("pattern", "")),
            entries=[FsGlobEntry.from_dict(e) for e in data.get("entries", [])],
            truncated=bool(data.get("truncated", False)),
        )


@dataclass(slots=True)
class FsGrepMatch:
    path: str
    line: int
    column: int
    text: str
    context_before: list[str] = field(default_factory=list)
    context_after: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsGrepMatch:
        return cls(
            path=str(data["path"]),
            line=int(data["line"]),
            column=int(data.get("column", 1)),
            text=str(data.get("text", "")),
            context_before=list(data.get("context_before", [])),
            context_after=list(data.get("context_after", [])),
        )


@dataclass(slots=True)
class FsGrepResult:
    base_path: str
    pattern: str
    matches: list[FsGrepMatch]
    files_scanned: int
    bytes_scanned: int
    truncated: bool

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FsGrepResult:
        return cls(
            base_path=str(data.get("base_path", "/workspace")),
            pattern=str(data.get("pattern", "")),
            matches=[FsGrepMatch.from_dict(m) for m in data.get("matches", [])],
            files_scanned=int(data.get("files_scanned", 0)),
            bytes_scanned=int(data.get("bytes_scanned", 0)),
            truncated=bool(data.get("truncated", False)),
        )


@dataclass(slots=True)
class AttachedImage:
    path: str
    mime_type: str
    data_base64: str
    size_bytes: int

    def as_bytes(self) -> bytes:
        return base64.b64decode(self.data_base64)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttachedImage:
        return cls(
            path=str(data["path"]),
            mime_type=str(data["mime_type"]),
            data_base64=str(data["data_base64"]),
            size_bytes=int(data.get("size_bytes", 0)),
        )


@dataclass(slots=True)
class SessionInfo:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionInfo:
        return cls(
            session_id=str(data["session_id"]),
            sandbox_id=str(data["sandbox_id"]),
            kind=str(data["kind"]),
            status=str(data["status"]),
            cwd=str(data.get("cwd", "/workspace")),
            exec_count=int(data.get("exec_count", 0)),
            idle_timeout_secs=int(data.get("idle_timeout_secs", 900)),
            created_at=str(data.get("created_at", "")),
            last_active_at=str(data.get("last_active_at", "")),
            exit_code=data.get("exit_code"),
            error=data.get("error"),
        )


@dataclass(slots=True)
class SessionExecResult:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionExecResult:
        return cls(
            session_id=str(data["session_id"]),
            sandbox_id=str(data["sandbox_id"]),
            exit_code=int(data.get("exit_code", 0)),
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            stdout_truncated=bool(data.get("stdout_truncated", False)),
            stderr_truncated=bool(data.get("stderr_truncated", False)),
            timed_out=bool(data.get("timed_out", False)),
            cwd=str(data.get("cwd", "/workspace")),
            duration_ms=int(data.get("duration_ms", 0)),
            attached_images=[
                AttachedImage.from_dict(img) for img in data.get("attached_images", [])
            ],
        )


@dataclass(slots=True)
class ServiceInfo:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceInfo:
        return cls(
            name=str(data["name"]),
            sandbox_id=str(data["sandbox_id"]),
            command=[str(c) for c in data.get("command", [])],
            workdir=str(data.get("workdir", "/workspace")),
            status=str(data["status"]),
            started_at=str(data.get("started_at", "")),
            updated_at=str(data.get("updated_at", "")),
            log_lines=int(data.get("log_lines", 0)),
            log_bytes=int(data.get("log_bytes", 0)),
            ready_matched=bool(data.get("ready_matched", False)),
            exit_code=data.get("exit_code"),
            error=data.get("error"),
        )


@dataclass(slots=True)
class ServiceLogEntry:
    seq: int
    timestamp: str
    stream: str
    line: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceLogEntry:
        return cls(
            seq=int(data["seq"]),
            timestamp=str(data.get("timestamp", "")),
            stream=str(data.get("stream", "stdout")),
            line=str(data.get("line", "")),
        )


@dataclass(slots=True)
class ServiceLogsResult:
    name: str
    sandbox_id: str
    status: str
    next_seq: int
    entries: list[ServiceLogEntry]
    truncated: bool

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ServiceLogsResult:
        return cls(
            name=str(data["name"]),
            sandbox_id=str(data["sandbox_id"]),
            status=str(data["status"]),
            next_seq=int(data.get("next_seq", 0)),
            entries=[ServiceLogEntry.from_dict(e) for e in data.get("entries", [])],
            truncated=bool(data.get("truncated", False)),
        )
