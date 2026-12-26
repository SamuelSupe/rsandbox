from __future__ import annotations

import logging
from typing import Any, ClassVar

from .models import SandboxInfo, SessionInfo

logger = logging.getLogger(__name__)


class _Handle:
    def __init__(self, client: Any, sandbox_id: str) -> None:
        self._client = client
        self._id = sandbox_id


class _FsBase(_Handle):
    def read(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> Any:
        return self._client.fs_read(self._id, path, max_bytes=max_bytes)

    def download(self, path: str, *, auto_wake: bool = True) -> Any:
        return self._client.fs_download(self._id, path, auto_wake=auto_wake)

    def write(self, path: str, content: str, *, encoding: str = "utf-8", append: bool = False, create_new: bool = False) -> Any:
        return self._client.fs_write(self._id, path, content, encoding=encoding, append=append, create_new=create_new)

    def write_bytes(self, path: str, data: bytes, *, append: bool = False, create_new: bool = False) -> Any:
        return self._client.fs_write_bytes(self._id, path, data, append=append, create_new=create_new)

    def patch(self, path: str, *, edits: list[dict[str, Any]] | None = None, diff: str | None = None, dry_run: bool = False) -> Any:
        return self._client.fs_patch(self._id, path, edits=edits, diff=diff, dry_run=dry_run)

    def glob(self, pattern: str, *, base_path: str | None = None, include_dirs: bool = False, max_results: int = 500) -> Any:
        return self._client.fs_glob(self._id, pattern, base_path=base_path, include_dirs=include_dirs, max_results=max_results)

    def grep(
        self, pattern: str, *, fixed_strings: bool = False, case_insensitive: bool = False,
        base_path: str | None = None, glob: str | None = None, context_before: int = 0,
        context_after: int = 0, max_matches: int = 100,
    ) -> Any:
        return self._client.fs_grep(
            self._id, pattern, fixed_strings=fixed_strings, case_insensitive=case_insensitive,
            base_path=base_path, glob=glob, context_before=context_before, context_after=context_after, max_matches=max_matches,
        )

    def list(self, path: str = "/workspace") -> Any: return self._client.fs_list(self._id, path)
    def mkdir(self, path: str) -> Any: return self._client.fs_mkdir(self._id, path)
    def delete(self, path: str, *, recursive: bool = False) -> Any: return self._client.fs_delete(self._id, path, recursive=recursive)


class SandboxFs(_FsBase):
    def read_bytes(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
        return self.read(path, max_bytes=max_bytes).as_bytes()


class AsyncSandboxFs(_FsBase):
    async def read_bytes(self, path: str, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
        return (await self.read(path, max_bytes=max_bytes)).as_bytes()


class _DbBase(_Handle):
    def query(self, sql: str, *, params: Any = None, db_path: str = "/workspace/data.db", max_rows: int = 500) -> Any:
        return self._client.db_query(self._id, sql, params=params, db_path=db_path, max_rows=max_rows)

    def exec(self, sql: str | None = None, *, params: Any = None, statements: list[dict[str, Any]] | None = None, db_path: str = "/workspace/data.db") -> Any:
        return self._client.db_exec(self._id, sql, params=params, statements=statements, db_path=db_path)

    def schema(self, *, db_path: str = "/workspace/data.db") -> Any:
        return self._client.db_schema(self._id, db_path=db_path)


class SandboxDb(_DbBase): pass
class AsyncSandboxDb(_DbBase): pass


class _SessionBase:
    def __init__(self, client: Any, sandbox_id: str, info: SessionInfo) -> None:
        self._client = client
        self.sandbox_id = sandbox_id
        self.info = info
        self.session_id = info.session_id

    def exec(self, code: str, *, timeout_ms: int | None = None, auto_attach_images: bool = False) -> Any:
        return self._client.session_exec(self.sandbox_id, self.session_id, code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images)

    def exec_stream(
        self, code: str, *, timeout_ms: int | None = None,
        max_output_bytes: int | None = None, auto_attach_images: bool = False,
    ) -> Any:
        return self._client.session_exec_stream(
            self.sandbox_id, self.session_id, code, timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes, auto_attach_images=auto_attach_images,
        )

    def interrupt(self) -> Any: return self._client.session_interrupt(self.sandbox_id, self.session_id)
    def close(self) -> Any: return self._client.session_close(self.sandbox_id, self.session_id)


class SandboxSession(_SessionBase):
    def __enter__(self) -> SandboxSession: return self

    def __exit__(self, *_exc: object) -> None:
        try: self.close()
        except Exception as exc: logger.debug("Failed to close session %s on context exit: %s", self.session_id, exc)


class AsyncSandboxSession(_SessionBase):
    async def __aenter__(self) -> AsyncSandboxSession: return self

    async def __aexit__(self, *_exc: object) -> None:
        try: await self.close()
        except Exception as exc: logger.debug("Failed to close async session %s on exit: %s", self.session_id, exc)


class _SessionsBase(_Handle):
    def list(self) -> Any: return self._client.session_list(self._id)

    def exec(self, session_id: str, code: str, *, timeout_ms: int | None = None, auto_attach_images: bool = False) -> Any:
        return self._client.session_exec(self._id, session_id, code, timeout_ms=timeout_ms, auto_attach_images=auto_attach_images)

    def interrupt(self, session_id: str) -> Any: return self._client.session_interrupt(self._id, session_id)
    def close(self, session_id: str) -> Any: return self._client.session_close(self._id, session_id)


class SandboxSessions(_SessionsBase):
    def create(self, *, kind: str = "shell", workdir: str = "/workspace", env: dict[str, str] | None = None, keychain_keys: list[str] | None = None, idle_timeout_secs: int | None = None) -> SandboxSession:
        return SandboxSession(self._client, self._id, self._client.session_create(self._id, kind=kind, workdir=workdir, env=env, keychain_keys=keychain_keys, idle_timeout_secs=idle_timeout_secs))


class AsyncSandboxSessions(_SessionsBase):
    async def create(self, *, kind: str = "shell", workdir: str = "/workspace", env: dict[str, str] | None = None, keychain_keys: list[str] | None = None, idle_timeout_secs: int | None = None) -> AsyncSandboxSession:
        info = await self._client.session_create(self._id, kind=kind, workdir=workdir, env=env, keychain_keys=keychain_keys, idle_timeout_secs=idle_timeout_secs)
        return AsyncSandboxSession(self._client, self._id, info)


class _ServicesBase(_Handle):
    def start(self, name: str, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None, keychain_keys: list[str] | None = None, ready_regex: str | None = None, wait_ready_ms: int | None = None) -> Any:
        return self._client.service_start(self._id, name, command, workdir=workdir, env=env, keychain_keys=keychain_keys, ready_regex=ready_regex, wait_ready_ms=wait_ready_ms)

    def list(self) -> Any: return self._client.service_list(self._id)
    def logs(self, name: str, *, tail: int | None = None, since_seq: int | None = None) -> Any: return self._client.service_logs(self._id, name, tail=tail, since_seq=since_seq)
    def stop(self, name: str) -> Any: return self._client.service_stop(self._id, name)


class SandboxServices(_ServicesBase): pass
class AsyncSandboxServices(_ServicesBase): pass


class _SnapshotsBase(_Handle):
    def list(self) -> Any: return self._client.snapshot_list(self._id)
    def create(self, name: str) -> Any: return self._client.snapshot_create(self._id, name)
    def restore(self, name: str) -> Any: return self._client.snapshot_restore(self._id, name)
    def delete(self, name: str) -> Any: return self._client.snapshot_delete(self._id, name)


class SandboxSnapshots(_SnapshotsBase): pass
class AsyncSandboxSnapshots(_SnapshotsBase): pass


class _KeychainBase(_Handle):
    def list(self) -> Any: return self._client.keychain_list(self._id)
    def get(self, key: str, *, raw_ref: bool = False) -> Any: return self._client.keychain_get(self._id, key, raw_ref=raw_ref)
    def set(self, key: str, value: str | None = None, *, vault_ref: str | None = None) -> Any:
        return self._client.keychain_set(self._id, key, value, vault_ref=vault_ref)
    def delete(self, key: str) -> Any: return self._client.keychain_delete(self._id, key)


class SandboxKeychain(_KeychainBase): pass
class AsyncSandboxKeychain(_KeychainBase): pass


class _SandboxBase:
    _handles: ClassVar[tuple[type[Any], ...]]

    def __init__(self, client: Any, info: SandboxInfo, *, auto_hibernate: bool = False, auto_destroy: bool = False) -> None:
        self._client, self.info, self.id = client, info, info.id
        self._auto_hibernate, self._auto_destroy = auto_hibernate, auto_destroy
        self.fs, self.db, self.sessions, self.services, self.snapshots, self.keychain = (cls(client, self.id) for cls in self._handles)

    def exec(self, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None, stdin: str | None = None, timeout_ms: int | None = None, keychain_keys: list[str] | None = None) -> Any:
        return self._client.exec(self.id, command, workdir=workdir, env=env, stdin=stdin, timeout_ms=timeout_ms, keychain_keys=keychain_keys)

    def exec_stream(self, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None, stdin: str | None = None, timeout_ms: int | None = None, keychain_keys: list[str] | None = None) -> Any:
        return self._client.exec_stream(self.id, command, workdir=workdir, env=env, stdin=stdin, timeout_ms=timeout_ms, keychain_keys=keychain_keys)

    def list_execs(self) -> Any: return self._client.list_execs(self.id)
    def kill_exec(self, exec_id: str) -> Any: return self._client.kill_exec(self.id, exec_id)

    def fork(
        self, *, name: str | None = None, from_snapshot: str | None = None, profile: str | None = None,
        sandbox_type: str | None = None, start: bool = True, copy_keychain: bool = False,
        env: dict[str, str] | None = None, idle_ttl_secs: int | None = None,
    ) -> Any:
        return self._client.fork_sandbox(
            self.id, name=name, from_snapshot=from_snapshot, profile=profile, sandbox_type=sandbox_type,
            start=start, copy_keychain=copy_keychain, env=env, idle_ttl_secs=idle_ttl_secs,
        )

    def checkpoint(self) -> Any: return self._client.checkpoint_sandbox(self.id)
    def hibernate(self) -> Any: return self._client.shutdown_sandbox(self.id, mode="hibernate")
    def stop(self) -> Any: return self._client.shutdown_sandbox(self.id, mode="stop")
    def destroy(self, *, keep_remote: bool = False) -> Any: return self._client.delete_sandbox(self.id, keep_remote=keep_remote)


class Sandbox(_SandboxBase):
    """High-level synchronous handle for a single rsandbox instance."""
    _handles = (SandboxFs, SandboxDb, SandboxSessions, SandboxServices, SandboxSnapshots, SandboxKeychain)

    def refresh(self) -> SandboxInfo:
        self.info = self._client.get_sandbox(self.id)
        return self.info

    def __enter__(self) -> Sandbox: return self

    def __exit__(self, *_exc: object) -> None:
        action = ("destroy", self.destroy) if self._auto_destroy else ("hibernate", self.hibernate) if self._auto_hibernate else None
        if action:
            try: action[1]()
            except Exception as exc: logger.debug("Auto-%s failed for sandbox %s: %s", action[0], self.id, exc)


class AsyncSandbox(_SandboxBase):
    """High-level asynchronous handle for a single rsandbox instance."""
    _handles = (AsyncSandboxFs, AsyncSandboxDb, AsyncSandboxSessions, AsyncSandboxServices, AsyncSandboxSnapshots, AsyncSandboxKeychain)

    async def refresh(self) -> SandboxInfo:
        self.info = await self._client.get_sandbox(self.id)
        return self.info

    async def __aenter__(self) -> AsyncSandbox: return self

    async def __aexit__(self, *_exc: object) -> None:
        action = ("destroy", self.destroy) if self._auto_destroy else ("hibernate", self.hibernate) if self._auto_hibernate else None
        if action:
            try: await action[1]()
            except Exception as exc: logger.debug("Auto-%s failed for async sandbox %s: %s", action[0], self.id, exc)
