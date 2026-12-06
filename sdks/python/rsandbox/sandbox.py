from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Iterator
from typing import TYPE_CHECKING, Any

logger = logging.getLogger(__name__)

from .models import (
    ExecResult,
    FsGlobResult,
    FsGrepResult,
    FsPatchResult,
    FsReadResult,
    SandboxInfo,
    ServiceInfo,
    ServiceLogsResult,
    SessionExecResult,
    SessionInfo,
)

if TYPE_CHECKING:
    from .client import AsyncRSandboxClient, RSandboxClient


class SandboxFs:
    def __init__(self, client: RSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    def read(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> FsReadResult:
        return self._client.fs_read(self._id, path, max_bytes=max_bytes)

    def read_bytes(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
        return self.read(path, max_bytes=max_bytes).as_bytes()

    def write(self, path: str, content: str, *, encoding: str = "utf-8", append: bool = False) -> dict[str, Any]:
        return self._client.fs_write(self._id, path, content, encoding=encoding, append=append)

    def write_bytes(self, path: str, data: bytes, *, append: bool = False) -> dict[str, Any]:
        return self._client.fs_write_bytes(self._id, path, data, append=append)

    def patch(
        self,
        path: str,
        *,
        edits: list[dict[str, Any]] | None = None,
        diff: str | None = None,
        dry_run: bool = False,
    ) -> FsPatchResult:
        return self._client.fs_patch(self._id, path, edits=edits, diff=diff, dry_run=dry_run)

    def glob(
        self,
        pattern: str,
        *,
        base_path: str | None = None,
        include_dirs: bool = False,
        max_results: int = 500,
    ) -> FsGlobResult:
        return self._client.fs_glob(
            self._id, pattern, base_path=base_path, include_dirs=include_dirs, max_results=max_results
        )

    def grep(
        self,
        pattern: str,
        *,
        fixed_strings: bool = False,
        case_insensitive: bool = False,
        base_path: str | None = None,
        glob: str | None = None,
        context_before: int = 0,
        context_after: int = 0,
        max_matches: int = 100,
    ) -> FsGrepResult:
        return self._client.fs_grep(
            self._id,
            pattern,
            fixed_strings=fixed_strings,
            case_insensitive=case_insensitive,
            base_path=base_path,
            glob=glob,
            context_before=context_before,
            context_after=context_after,
            max_matches=max_matches,
        )

    def list(self, path: str = "/workspace") -> list[dict[str, Any]]:
        return self._client.fs_list(self._id, path)

    def mkdir(self, path: str) -> dict[str, Any]:
        return self._client.fs_mkdir(self._id, path)

    def delete(self, path: str, *, recursive: bool = False) -> dict[str, Any]:
        return self._client.fs_delete(self._id, path, recursive=recursive)


class SandboxDb:
    def __init__(self, client: RSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    def query(self, sql: str, *, params: Any = None, db_path: str = "/workspace/data.db", max_rows: int = 500) -> dict[str, Any]:
        return self._client.db_query(self._id, sql, params=params, db_path=db_path, max_rows=max_rows)

    def exec(
        self,
        sql: str | None = None,
        *,
        params: Any = None,
        statements: list[dict[str, Any]] | None = None,
        db_path: str = "/workspace/data.db",
    ) -> dict[str, Any]:
        return self._client.db_exec(self._id, sql, params=params, statements=statements, db_path=db_path)

    def schema(self, *, db_path: str = "/workspace/data.db") -> dict[str, Any]:
        return self._client.db_schema(self._id, db_path=db_path)


class SandboxSession:
    def __init__(self, client: RSandboxClient, sandbox_id: str, info: SessionInfo) -> None:
        self._client = client
        self.sandbox_id = sandbox_id
        self.info = info
        self.session_id = info.session_id

    def exec(
        self,
        code: str,
        *,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ) -> SessionExecResult:
        return self._client.session_exec(
            self.sandbox_id,
            self.session_id,
            code,
            timeout_ms=timeout_ms,
            auto_attach_images=auto_attach_images,
        )

    def exec_stream(
        self,
        code: str,
        *,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ) -> Iterator[dict[str, Any]]:
        return self._client.session_exec_stream(
            self.sandbox_id,
            self.session_id,
            code,
            timeout_ms=timeout_ms,
            auto_attach_images=auto_attach_images,
        )

    def interrupt(self) -> dict[str, Any]:
        return self._client.session_interrupt(self.sandbox_id, self.session_id)

    def close(self) -> dict[str, Any]:
        return self._client.session_close(self.sandbox_id, self.session_id)

    def __enter__(self) -> SandboxSession:
        return self

    def __exit__(self, *_exc: object) -> None:
        try:
            self.close()
        except Exception as exc:
            logger.debug("Failed to close session %s on context exit: %s", self.session_id, exc)


class SandboxSessions:
    def __init__(self, client: RSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    def create(
        self,
        *,
        kind: str = "shell",
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        idle_timeout_secs: int | None = None,
    ) -> SandboxSession:
        info = self._client.session_create(
            self._id, kind=kind, workdir=workdir, env=env, idle_timeout_secs=idle_timeout_secs
        )
        return SandboxSession(self._client, self._id, info)

    def list(self) -> list[SessionInfo]:
        return self._client.session_list(self._id)

    def exec(
        self,
        session_id: str,
        code: str,
        *,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ) -> SessionExecResult:
        return self._client.session_exec(
            self._id, session_id, code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images
        )

    def interrupt(self, session_id: str) -> dict[str, Any]:
        return self._client.session_interrupt(self._id, session_id)

    def close(self, session_id: str) -> dict[str, Any]:
        return self._client.session_close(self._id, session_id)


class SandboxServices:
    def __init__(self, client: RSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    def start(
        self,
        name: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        ready_regex: str | None = None,
        wait_ready_ms: int | None = None,
    ) -> ServiceInfo:
        return self._client.service_start(
            self._id,
            name,
            command,
            workdir=workdir,
            env=env,
            ready_regex=ready_regex,
            wait_ready_ms=wait_ready_ms,
        )

    def list(self) -> list[ServiceInfo]:
        return self._client.service_list(self._id)

    def logs(
        self, name: str, *, tail: int | None = None, since_seq: int | None = None
    ) -> ServiceLogsResult:
        return self._client.service_logs(self._id, name, tail=tail, since_seq=since_seq)

    def stop(self, name: str) -> dict[str, Any]:
        return self._client.service_stop(self._id, name)


class SandboxSnapshots:
    def __init__(self, client: RSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    def list(self) -> dict[str, Any]:
        return self._client.snapshot_list(self._id)

    def create(self, name: str) -> dict[str, Any]:
        return self._client.snapshot_create(self._id, name)

    def restore(self, name: str) -> dict[str, Any]:
        return self._client.snapshot_restore(self._id, name)

    def delete(self, name: str) -> dict[str, Any]:
        return self._client.snapshot_delete(self._id, name)


class SandboxKeychain:
    def __init__(self, client: RSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    def list(self) -> dict[str, Any]:
        return self._client.keychain_list(self._id)

    def get(self, key: str) -> dict[str, Any]:
        return self._client.keychain_get(self._id, key)

    def set(self, key: str, value: str) -> dict[str, Any]:
        return self._client.keychain_set(self._id, key, value)

    def delete(self, key: str) -> dict[str, Any]:
        return self._client.keychain_delete(self._id, key)


class Sandbox:
    """High-level synchronous handle for a single rsandbox instance."""

    def __init__(
        self,
        client: RSandboxClient,
        info: SandboxInfo,
        *,
        auto_hibernate: bool = False,
        auto_destroy: bool = False,
    ) -> None:
        self._client = client
        self.info = info
        self.id = info.id
        self._auto_hibernate = auto_hibernate
        self._auto_destroy = auto_destroy
        self.fs = SandboxFs(client, self.id)
        self.db = SandboxDb(client, self.id)
        self.sessions = SandboxSessions(client, self.id)
        self.services = SandboxServices(client, self.id)
        self.snapshots = SandboxSnapshots(client, self.id)
        self.keychain = SandboxKeychain(client, self.id)

    def refresh(self) -> SandboxInfo:
        self.info = self._client.get_sandbox(self.id)
        return self.info

    def exec(
        self,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
    ) -> ExecResult:
        return self._client.exec(
            self.id, command, workdir=workdir, env=env, stdin=stdin, timeout_ms=timeout_ms
        )

    def exec_stream(
        self,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        return self._client.exec_stream(
            self.id, command, workdir=workdir, env=env, stdin=stdin, timeout_ms=timeout_ms
        )

    def list_execs(self) -> list[dict[str, Any]]:
        return self._client.list_execs(self.id)

    def kill_exec(self, exec_id: str) -> dict[str, Any]:
        return self._client.kill_exec(self.id, exec_id)

    def fork(
        self,
        *,
        name: str | None = None,
        from_snapshot: str | None = None,
        profile: str | None = None,
        sandbox_type: str | None = None,
        start: bool = True,
        copy_keychain: bool = False,
        env: dict[str, str] | None = None,
        idle_ttl_secs: int | None = None,
    ) -> Sandbox:
        return self._client.fork_sandbox(
            self.id,
            name=name,
            from_snapshot=from_snapshot,
            profile=profile,
            sandbox_type=sandbox_type,
            start=start,
            copy_keychain=copy_keychain,
            env=env,
            idle_ttl_secs=idle_ttl_secs,
        )

    def checkpoint(self) -> dict[str, Any]:
        return self._client.checkpoint_sandbox(self.id)

    def hibernate(self) -> dict[str, Any]:
        return self._client.shutdown_sandbox(self.id, mode="hibernate")

    def stop(self) -> dict[str, Any]:
        return self._client.shutdown_sandbox(self.id, mode="stop")

    def destroy(self, *, keep_remote: bool = False) -> dict[str, Any]:
        return self._client.delete_sandbox(self.id, keep_remote=keep_remote)

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *_exc: object) -> None:
        if self._auto_destroy:
            try:
                self.destroy()
            except Exception as exc:
                logger.debug("Auto-destroy failed for sandbox %s: %s", self.id, exc)
        elif self._auto_hibernate:
            try:
                self.hibernate()
            except Exception as exc:
                logger.debug("Auto-hibernate failed for sandbox %s: %s", self.id, exc)


class AsyncSandboxFs:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    async def read(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> FsReadResult:
        return await self._client.fs_read(self._id, path, max_bytes=max_bytes)

    async def read_bytes(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
        return (await self.read(path, max_bytes=max_bytes)).as_bytes()

    async def write(
        self, path: str, content: str, *, encoding: str = "utf-8", append: bool = False
    ) -> dict[str, Any]:
        return await self._client.fs_write(
            self._id, path, content, encoding=encoding, append=append
        )

    async def write_bytes(self, path: str, data: bytes, *, append: bool = False) -> dict[str, Any]:
        return await self._client.fs_write_bytes(self._id, path, data, append=append)

    async def patch(
        self,
        path: str,
        *,
        edits: list[dict[str, Any]] | None = None,
        diff: str | None = None,
        dry_run: bool = False,
    ) -> FsPatchResult:
        return await self._client.fs_patch(
            self._id, path, edits=edits, diff=diff, dry_run=dry_run
        )

    async def glob(
        self,
        pattern: str,
        *,
        base_path: str | None = None,
        include_dirs: bool = False,
        max_results: int = 500,
    ) -> FsGlobResult:
        return await self._client.fs_glob(
            self._id, pattern, base_path=base_path, include_dirs=include_dirs, max_results=max_results
        )

    async def grep(
        self,
        pattern: str,
        *,
        fixed_strings: bool = False,
        case_insensitive: bool = False,
        base_path: str | None = None,
        glob: str | None = None,
        context_before: int = 0,
        context_after: int = 0,
        max_matches: int = 100,
    ) -> FsGrepResult:
        return await self._client.fs_grep(
            self._id,
            pattern,
            fixed_strings=fixed_strings,
            case_insensitive=case_insensitive,
            base_path=base_path,
            glob=glob,
            context_before=context_before,
            context_after=context_after,
            max_matches=max_matches,
        )

    async def list(self, path: str = "/workspace") -> list[dict[str, Any]]:
        return await self._client.fs_list(self._id, path)

    async def mkdir(self, path: str) -> dict[str, Any]:
        return await self._client.fs_mkdir(self._id, path)

    async def delete(self, path: str, *, recursive: bool = False) -> dict[str, Any]:
        return await self._client.fs_delete(self._id, path, recursive=recursive)


class AsyncSandboxDb:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    async def query(
        self, sql: str, *, params: Any = None, db_path: str = "/workspace/data.db", max_rows: int = 500
    ) -> dict[str, Any]:
        return await self._client.db_query(
            self._id, sql, params=params, db_path=db_path, max_rows=max_rows
        )

    async def exec(
        self,
        sql: str | None = None,
        *,
        params: Any = None,
        statements: list[dict[str, Any]] | None = None,
        db_path: str = "/workspace/data.db",
    ) -> dict[str, Any]:
        return await self._client.db_exec(
            self._id, sql, params=params, statements=statements, db_path=db_path
        )

    async def schema(self, *, db_path: str = "/workspace/data.db") -> dict[str, Any]:
        return await self._client.db_schema(self._id, db_path=db_path)


class AsyncSandboxSession:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str, info: SessionInfo) -> None:
        self._client = client
        self.sandbox_id = sandbox_id
        self.info = info
        self.session_id = info.session_id

    async def exec(
        self,
        code: str,
        *,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ) -> SessionExecResult:
        return await self._client.session_exec(
            self.sandbox_id,
            self.session_id,
            code,
            timeout_ms=timeout_ms,
            auto_attach_images=auto_attach_images,
        )

    async def exec_stream(
        self,
        code: str,
        *,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ) -> AsyncIterator[dict[str, Any]]:
        async for ev in self._client.session_exec_stream(
            self.sandbox_id,
            self.session_id,
            code,
            timeout_ms=timeout_ms,
            auto_attach_images=auto_attach_images,
        ):
            yield ev

    async def interrupt(self) -> dict[str, Any]:
        return await self._client.session_interrupt(self.sandbox_id, self.session_id)

    async def close(self) -> dict[str, Any]:
        return await self._client.session_close(self.sandbox_id, self.session_id)

    async def __aenter__(self) -> AsyncSandboxSession:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        try:
            await self.close()
        except Exception as exc:
            logger.debug("Failed to close async session %s on exit: %s", self.session_id, exc)


class AsyncSandboxSessions:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    async def create(
        self,
        *,
        kind: str = "shell",
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        idle_timeout_secs: int | None = None,
    ) -> AsyncSandboxSession:
        info = await self._client.session_create(
            self._id, kind=kind, workdir=workdir, env=env, idle_timeout_secs=idle_timeout_secs
        )
        return AsyncSandboxSession(self._client, self._id, info)

    async def list(self) -> list[SessionInfo]:
        return await self._client.session_list(self._id)

    async def exec(
        self,
        session_id: str,
        code: str,
        *,
        timeout_ms: int | None = None,
        auto_attach_images: bool = False,
    ) -> SessionExecResult:
        return await self._client.session_exec(
            self._id, session_id, code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images
        )

    async def interrupt(self, session_id: str) -> dict[str, Any]:
        return await self._client.session_interrupt(self._id, session_id)

    async def close(self, session_id: str) -> dict[str, Any]:
        return await self._client.session_close(self._id, session_id)


class AsyncSandboxServices:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    async def start(
        self,
        name: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        ready_regex: str | None = None,
        wait_ready_ms: int | None = None,
    ) -> ServiceInfo:
        return await self._client.service_start(
            self._id,
            name,
            command,
            workdir=workdir,
            env=env,
            ready_regex=ready_regex,
            wait_ready_ms=wait_ready_ms,
        )

    async def list(self) -> list[ServiceInfo]:
        return await self._client.service_list(self._id)

    async def logs(
        self, name: str, *, tail: int | None = None, since_seq: int | None = None
    ) -> ServiceLogsResult:
        return await self._client.service_logs(self._id, name, tail=tail, since_seq=since_seq)

    async def stop(self, name: str) -> dict[str, Any]:
        return await self._client.service_stop(self._id, name)


class AsyncSandboxSnapshots:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    async def list(self) -> dict[str, Any]:
        return await self._client.snapshot_list(self._id)

    async def create(self, name: str) -> dict[str, Any]:
        return await self._client.snapshot_create(self._id, name)

    async def restore(self, name: str) -> dict[str, Any]:
        return await self._client.snapshot_restore(self._id, name)

    async def delete(self, name: str) -> dict[str, Any]:
        return await self._client.snapshot_delete(self._id, name)


class AsyncSandboxKeychain:
    def __init__(self, client: AsyncRSandboxClient, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id

    async def list(self) -> dict[str, Any]:
        return await self._client.keychain_list(self._id)

    async def get(self, key: str) -> dict[str, Any]:
        return await self._client.keychain_get(self._id, key)

    async def set(self, key: str, value: str) -> dict[str, Any]:
        return await self._client.keychain_set(self._id, key, value)

    async def delete(self, key: str) -> dict[str, Any]:
        return await self._client.keychain_delete(self._id, key)


class AsyncSandbox:
    """High-level asynchronous handle for a single rsandbox instance."""

    def __init__(
        self,
        client: AsyncRSandboxClient,
        info: SandboxInfo,
        *,
        auto_hibernate: bool = False,
        auto_destroy: bool = False,
    ) -> None:
        self._client = client
        self.info = info
        self.id = info.id
        self._auto_hibernate = auto_hibernate
        self._auto_destroy = auto_destroy
        self.fs = AsyncSandboxFs(client, self.id)
        self.db = AsyncSandboxDb(client, self.id)
        self.sessions = AsyncSandboxSessions(client, self.id)
        self.services = AsyncSandboxServices(client, self.id)
        self.snapshots = AsyncSandboxSnapshots(client, self.id)
        self.keychain = AsyncSandboxKeychain(client, self.id)

    async def refresh(self) -> SandboxInfo:
        self.info = await self._client.get_sandbox(self.id)
        return self.info

    async def exec(
        self,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
    ) -> ExecResult:
        return await self._client.exec(
            self.id, command, workdir=workdir, env=env, stdin=stdin, timeout_ms=timeout_ms
        )

    async def exec_stream(
        self,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        async for ev in self._client.exec_stream(
            self.id, command, workdir=workdir, env=env, stdin=stdin, timeout_ms=timeout_ms
        ):
            yield ev

    async def list_execs(self) -> list[dict[str, Any]]:
        return await self._client.list_execs(self.id)

    async def kill_exec(self, exec_id: str) -> dict[str, Any]:
        return await self._client.kill_exec(self.id, exec_id)

    async def fork(
        self,
        *,
        name: str | None = None,
        from_snapshot: str | None = None,
        profile: str | None = None,
        sandbox_type: str | None = None,
        start: bool = True,
        copy_keychain: bool = False,
        env: dict[str, str] | None = None,
        idle_ttl_secs: int | None = None,
    ) -> AsyncSandbox:
        return await self._client.fork_sandbox(
            self.id,
            name=name,
            from_snapshot=from_snapshot,
            profile=profile,
            sandbox_type=sandbox_type,
            start=start,
            copy_keychain=copy_keychain,
            env=env,
            idle_ttl_secs=idle_ttl_secs,
        )

    async def checkpoint(self) -> dict[str, Any]:
        return await self._client.checkpoint_sandbox(self.id)

    async def hibernate(self) -> dict[str, Any]:
        return await self._client.shutdown_sandbox(self.id, mode="hibernate")

    async def stop(self) -> dict[str, Any]:
        return await self._client.shutdown_sandbox(self.id, mode="stop")

    async def destroy(self, *, keep_remote: bool = False) -> dict[str, Any]:
        return await self._client.delete_sandbox(self.id, keep_remote=keep_remote)

    async def __aenter__(self) -> AsyncSandbox:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._auto_destroy:
            try:
                await self.destroy()
            except Exception as exc:
                logger.debug("Auto-destroy failed for async sandbox %s: %s", self.id, exc)
        elif self._auto_hibernate:
            try:
                await self.hibernate()
            except Exception as exc:
                logger.debug("Auto-hibernate failed for async sandbox %s: %s", self.id, exc)
