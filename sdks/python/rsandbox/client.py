from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator, Iterator
from typing import Any
from urllib.parse import quote

import httpx

from .errors import RSandboxError, TimeoutError as RSandboxTimeoutError, error_from_response
from .lease import LeaseTicketCache
from .models import (
    ExecResult,
    FsGlobResult,
    FsGrepResult,
    FsPatchResult,
    FsReadResult,
    LeaseTicket,
    SandboxInfo,
    ServiceInfo,
    ServiceLogsResult,
    SessionExecResult,
    SessionInfo,
)


def _decode_response(resp: httpx.Response) -> Any:
    text = resp.text
    payload: Any = None
    if text:
        try:
            payload = resp.json()
        except Exception:
            payload = None
    if resp.status_code >= 400:
        raise error_from_response(resp.status_code, text, payload)
    return payload


def _extract_error_code_and_message(resp: httpx.Response) -> tuple[str | None, str]:
    try:
        data = resp.json()
    except Exception:
        return None, resp.text or ""
    if isinstance(data, dict):
        err = data.get("error")
        if isinstance(err, dict):
            code = err.get("code") if isinstance(err.get("code"), str) else None
            msg = err.get("message") if isinstance(err.get("message"), str) else ""
            return code, msg
        msg = data.get("message") if isinstance(data.get("message"), str) else ""
        code = data.get("code") if isinstance(data.get("code"), str) else None
        return code, msg
    return None, ""


def _should_fallback_direct(resp: httpx.Response, *, idempotent: bool) -> bool:
    """Determines whether a direct worker HTTP error should invalidate the cached lease ticket
    and fall back to the controller.

    Pre-execution route/auth/slot rejections (401, ticket-scope 403, slot-not-loaded 404,
    LEASE_FENCED / shutting-down 409, worker-fenced 503) are always safe to fall back even for
    non-idempotent calls because the worker rejected the request before executing side effects.
    Business conflicts (e.g., 409 CONFLICT from fs_patch or duplicate service name) and 502
    OUTCOME_UNKNOWN on non-idempotent mutations NEVER fall back.
    """
    status = resp.status_code
    if status in (401, 503):
        return True
    code, msg = _extract_error_code_and_message(resp)
    msg_l = msg.lower()
    if status == 403:
        return "lease ticket is scoped" in msg_l or "ticket is scoped" in msg_l
    if status == 404:
        return (
            "not loaded" in msg_l
            or "not found on worker" in msg_l
            or "slot not found" in msg_l
        )
    if status == 409:
        return (
            code in ("LEASE_FENCED", "WORKER_UNAVAILABLE")
            or "shutting down" in msg_l
            or "closing" in msg_l
        )
    if status == 502:
        return idempotent and code != "OUTCOME_UNKNOWN"
    return False


def _unwrap_list_field(payload: Any, key: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        items = payload.get(key)
        if isinstance(items, list):
            return items
    raise RSandboxError(f"Unexpected response shape while decoding '{key}' list")


def _parse_ndjson_line(line: str) -> dict[str, Any]:
    try:
        parsed = json.loads(line)
    except json.JSONDecodeError as exc:
        raise RSandboxError(f"Malformed NDJSON stream frame: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RSandboxError("Malformed NDJSON stream frame: expected JSON object")
    return parsed


def _wrap_httpx_error(exc: httpx.HTTPError, context: str) -> RSandboxError:
    if isinstance(exc, httpx.TimeoutException):
        return RSandboxTimeoutError(f"{context} timed out: {exc}")
    return RSandboxError(f"{context} transport error: {exc}")


def _effective_timeout(base_timeout: float, timeout_ms: int | None) -> float | None:
    if timeout_ms is None:
        return None
    needed = (timeout_ms / 1000.0) + 15.0
    if needed > base_timeout:
        return needed
    return None


def _build_auth_headers(
    api_token: str | None, extra: dict[str, str] | None = None
) -> dict[str, str]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    if extra:
        headers.update(extra)
    return headers


# ---------------- Shared Payload Builders ----------------


def _build_create_sandbox_payload(
    *,
    profile: str | None,
    sandbox_type: str | None,
    name: str | None,
    env: dict[str, str] | None,
    mounts: list[dict[str, Any]] | None,
    idle_ttl_secs: int | None,
    auto_start: bool,
    require_linux_exec: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "auto_start": auto_start,
        "require_linux_exec": require_linux_exec,
    }
    if profile is not None:
        payload["profile"] = profile
    if sandbox_type is not None:
        payload["sandbox_type"] = sandbox_type
    if name is not None:
        payload["name"] = name
    if env:
        payload["env"] = env
    if mounts:
        payload["mounts"] = mounts
    if idle_ttl_secs is not None:
        payload["idle_ttl_secs"] = idle_ttl_secs
    return payload


def _build_fork_sandbox_payload(
    *,
    name: str | None,
    from_snapshot: str | None,
    profile: str | None,
    sandbox_type: str | None,
    start: bool,
    copy_keychain: bool,
    env: dict[str, str] | None,
    idle_ttl_secs: int | None,
    require_linux_exec: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "start": start,
        "copy_keychain": copy_keychain,
        "require_linux_exec": require_linux_exec,
    }
    if name is not None:
        payload["name"] = name
    if from_snapshot is not None:
        payload["from_snapshot"] = from_snapshot
    if profile is not None:
        payload["profile"] = profile
    if sandbox_type is not None:
        payload["sandbox_type"] = sandbox_type
    if env:
        payload["env"] = env
    if idle_ttl_secs is not None:
        payload["idle_ttl_secs"] = idle_ttl_secs
    return payload


def _build_exec_payload(
    command: list[str],
    *,
    workdir: str,
    env: dict[str, str] | None,
    stdin: str | None,
    timeout_ms: int | None,
    max_output_bytes: int | None,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "command": command,
        "workdir": workdir,
        "env": env or {},
        "auto_wake": auto_wake,
    }
    if stdin is not None:
        payload["stdin"] = stdin
    if timeout_ms is not None:
        payload["timeout_ms"] = timeout_ms
    if max_output_bytes is not None:
        payload["max_output_bytes"] = max_output_bytes
    return payload


def _build_fs_patch_payload(
    path: str,
    *,
    edits: list[dict[str, Any]] | None,
    diff: str | None,
    dry_run: bool,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"path": path, "dry_run": dry_run, "auto_wake": auto_wake}
    if diff is not None:
        payload["mode"] = "unified_diff"
        payload["diff"] = diff
    elif edits is not None:
        payload["mode"] = "search_replace"
        payload["edits"] = edits
    else:
        raise ValueError("fs_patch requires either 'edits' or 'diff'")
    return payload


def _build_fs_glob_payload(
    pattern: str,
    *,
    base_path: str | None,
    include_dirs: bool,
    max_results: int,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "pattern": pattern,
        "include_dirs": include_dirs,
        "max_results": max_results,
        "auto_wake": auto_wake,
    }
    if base_path is not None:
        payload["base_path"] = base_path
    return payload


def _build_fs_grep_payload(
    pattern: str,
    *,
    fixed_strings: bool,
    case_insensitive: bool,
    base_path: str | None,
    glob: str | None,
    context_before: int,
    context_after: int,
    max_matches: int,
    max_file_bytes: int,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "pattern": pattern,
        "fixed_strings": fixed_strings,
        "case_insensitive": case_insensitive,
        "context_before": context_before,
        "context_after": context_after,
        "max_matches": max_matches,
        "max_file_bytes": max_file_bytes,
        "auto_wake": auto_wake,
    }
    if base_path is not None:
        payload["base_path"] = base_path
    if glob is not None:
        payload["glob"] = glob
    return payload


def _build_db_query_payload(
    sql: str,
    *,
    params: Any,
    db_path: str,
    max_rows: int,
    timeout_ms: int | None,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "db_path": db_path,
        "sql": sql,
        "params": params,
        "max_rows": max_rows,
        "auto_wake": auto_wake,
    }
    if timeout_ms is not None:
        payload["timeout_ms"] = timeout_ms
    return payload


def _build_db_exec_payload(
    sql: str | None,
    *,
    params: Any,
    statements: list[dict[str, Any]] | None,
    db_path: str,
    timeout_ms: int | None,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "db_path": db_path,
        "params": params,
        "statements": statements or [],
        "auto_wake": auto_wake,
    }
    if sql is not None:
        payload["sql"] = sql
    if timeout_ms is not None:
        payload["timeout_ms"] = timeout_ms
    return payload


def _build_session_create_payload(
    *,
    kind: str,
    workdir: str,
    env: dict[str, str] | None,
    idle_timeout_secs: int | None,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "kind": kind,
        "workdir": workdir,
        "env": env or {},
        "auto_wake": auto_wake,
    }
    if idle_timeout_secs is not None:
        payload["idle_timeout_secs"] = idle_timeout_secs
    return payload


def _build_session_exec_payload(
    code: str,
    *,
    timeout_ms: int | None,
    max_output_bytes: int | None,
    auto_attach_images: bool,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "code": code,
        "auto_attach_images": auto_attach_images,
        "auto_wake": auto_wake,
    }
    if timeout_ms is not None:
        payload["timeout_ms"] = timeout_ms
    if max_output_bytes is not None:
        payload["max_output_bytes"] = max_output_bytes
    return payload


def _build_service_start_payload(
    name: str,
    command: list[str],
    *,
    workdir: str,
    env: dict[str, str] | None,
    ready_regex: str | None,
    wait_ready_ms: int | None,
    auto_wake: bool,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": name,
        "command": command,
        "workdir": workdir,
        "env": env or {},
        "auto_wake": auto_wake,
    }
    if ready_regex is not None:
        payload["ready_regex"] = ready_regex
    if wait_ready_ms is not None:
        payload["wait_ready_ms"] = wait_ready_ms
    return payload


class RSandboxClient:
    """Synchronous official Python client for rsandbox Orchestrator & Worker 1-Hop Data Plane."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        *,
        api_token: str | None = None,
        timeout: float = 60.0,
        direct_worker: bool = True,
        ticket_ttl_secs: int = 60,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout = timeout
        self.direct_worker = direct_worker
        self.ticket_ttl_secs = max(15, min(600, ticket_ttl_secs))
        self._owns_client = http_client is None
        self._http = http_client or httpx.Client(timeout=timeout)
        self._leases = LeaseTicketCache()

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> RSandboxClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # ---------------- Low-level HTTP + 1-Hop LeaseTicket ----------------

    def _ctrl_request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        req_kwargs: dict[str, Any] = {
            "json": json_body,
            "params": params,
            "headers": _build_auth_headers(self.api_token, headers),
        }
        if timeout is not None:
            req_kwargs["timeout"] = timeout
        try:
            resp = self._http.request(method, url, **req_kwargs)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller {method} {path}") from exc
        return _decode_response(resp)

    def _get_or_mint_ticket(self, sandbox_id: str) -> LeaseTicket | None:
        def _mint() -> LeaseTicket | None:
            try:
                return self.mint_lease_ticket(sandbox_id, ttl_secs=self.ticket_ttl_secs)
            except (RSandboxError, httpx.HTTPError):
                return None

        return self._leases.get_or_mint_sync(sandbox_id, _mint)

    def _data_request(
        self,
        sandbox_id: str,
        method: str,
        subpath: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        idempotent: bool = True,
        timeout: float | None = None,
    ) -> Any:
        clean_sub = subpath.lstrip("/")
        if self.direct_worker:
            ticket = self._get_or_mint_ticket(sandbox_id)
            if ticket is not None:
                direct_url = (
                    f"{ticket.worker_direct_url}/worker/v1/sandboxes/"
                    f"{quote(ticket.sandbox_id, safe='')}/{clean_sub}"
                )
                req_kwargs: dict[str, Any] = {
                    "json": json_body,
                    "params": params,
                    "headers": {
                        "Accept": "application/json",
                        "X-Lease-Ticket": ticket.ticket,
                    },
                }
                if timeout is not None:
                    req_kwargs["timeout"] = timeout
                try:
                    resp = self._http.request(method, direct_url, **req_kwargs)
                    if resp.status_code < 400:
                        return _decode_response(resp)
                    if _should_fallback_direct(resp, idempotent=idempotent):
                        self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    else:
                        return _decode_response(resp)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    if not idempotent or isinstance(exc, httpx.TimeoutException):
                        raise _wrap_httpx_error(exc, f"Direct worker {method} {clean_sub}") from exc
        return self._ctrl_request(
            method,
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/{clean_sub}",
            json_body=json_body,
            params=params,
            timeout=timeout,
        )

    def _iter_ndjson_sync(self, resp: httpx.Response, label: str) -> Iterator[dict[str, Any]]:
        try:
            for line in resp.iter_lines():
                stripped = line.strip()
                if stripped:
                    yield _parse_ndjson_line(stripped)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, label) from exc

    def _data_stream(
        self,
        sandbox_id: str,
        subpath: str,
        *,
        json_body: Any,
        timeout: float | None = None,
    ) -> Iterator[dict[str, Any]]:
        clean_sub = subpath.lstrip("/")
        if self.direct_worker:
            ticket = self._get_or_mint_ticket(sandbox_id)
            if ticket is not None:
                direct_url = (
                    f"{ticket.worker_direct_url}/worker/v1/sandboxes/"
                    f"{quote(ticket.sandbox_id, safe='')}/{clean_sub}"
                )
                stream_kwargs: dict[str, Any] = {
                    "json": json_body,
                    "headers": {
                        "Accept": "application/x-ndjson",
                        "X-Lease-Ticket": ticket.ticket,
                    },
                }
                if timeout is not None:
                    stream_kwargs["timeout"] = timeout
                ctx = self._http.stream("POST", direct_url, **stream_kwargs)
                resp: httpx.Response | None = None
                try:
                    resp = ctx.__enter__()
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                    resp = None
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    raise _wrap_httpx_error(exc, f"Direct worker stream {clean_sub}") from exc

                if resp is not None:
                    fallback = False
                    try:
                        if resp.status_code >= 400:
                            resp.read()
                            if _should_fallback_direct(resp, idempotent=False):
                                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                                fallback = True
                            else:
                                _decode_response(resp)
                        else:
                            yield from self._iter_ndjson_sync(resp, f"Direct stream {clean_sub}")
                            return
                    finally:
                        ctx.__exit__(None, None, None)
                    if not fallback:
                        return

        url = f"{self.base_url}/v1/sandboxes/{quote(sandbox_id, safe='')}/{clean_sub}"
        ctrl_kwargs: dict[str, Any] = {
            "json": json_body,
            "headers": _build_auth_headers(self.api_token, {"Accept": "application/x-ndjson"}),
        }
        if timeout is not None:
            ctrl_kwargs["timeout"] = timeout
        try:
            with self._http.stream("POST", url, **ctrl_kwargs) as resp:
                if resp.status_code >= 400:
                    resp.read()
                    _decode_response(resp)
                yield from self._iter_ndjson_sync(resp, f"Controller stream {clean_sub}")
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller stream {clean_sub}") from exc

    # ---------------- Cluster / Control Plane ----------------

    def healthz(self) -> dict[str, Any]:
        return self._ctrl_request("GET", "/v1/healthz")

    def readyz(self) -> dict[str, Any]:
        return self._ctrl_request("GET", "/v1/readyz")

    def metrics(self) -> dict[str, Any]:
        return self._ctrl_request("GET", "/v1/metrics")

    def list_profiles(self) -> list[dict[str, Any]]:
        return self._ctrl_request("GET", "/v1/profiles")

    def upsert_profile(self, profile: dict[str, Any]) -> dict[str, Any]:
        return self._ctrl_request("POST", "/v1/profiles", json_body=profile)

    def list_types(self) -> list[dict[str, Any]]:
        return self._ctrl_request("GET", "/v1/types")

    def list_type_presets(self, profile: str | None = None) -> list[dict[str, Any]]:
        params = {"profile": profile} if profile else None
        return self._ctrl_request("GET", "/v1/types/presets", params=params)

    def upsert_type(self, sandbox_type: dict[str, Any]) -> dict[str, Any]:
        return self._ctrl_request("POST", "/v1/types", json_body=sandbox_type)

    def list_sandboxes(self) -> list[SandboxInfo]:
        rows = self._ctrl_request("GET", "/v1/sandboxes")
        return [SandboxInfo.from_dict(r) for r in rows]

    def get_sandbox(self, sandbox_id: str) -> SandboxInfo:
        data = self._ctrl_request("GET", f"/v1/sandboxes/{quote(sandbox_id, safe='')}")
        return SandboxInfo.from_dict(data)

    def create_sandbox(
        self,
        *,
        profile: str | None = None,
        sandbox_type: str | None = None,
        name: str | None = None,
        env: dict[str, str] | None = None,
        mounts: list[dict[str, Any]] | None = None,
        idle_ttl_secs: int | None = None,
        auto_start: bool = True,
        require_linux_exec: bool = False,
        idempotency_key: str | None = None,
        auto_hibernate: bool = False,
        auto_destroy: bool = False,
    ):
        from .sandbox import Sandbox

        payload = _build_create_sandbox_payload(
            profile=profile,
            sandbox_type=sandbox_type,
            name=name,
            env=env,
            mounts=mounts,
            idle_ttl_secs=idle_ttl_secs,
            auto_start=auto_start,
            require_linux_exec=require_linux_exec,
        )
        extra_headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._ctrl_request("POST", "/v1/sandboxes", json_body=payload, headers=extra_headers)
        info = SandboxInfo.from_dict(data)
        return Sandbox(self, info, auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    def sandbox(self, sandbox_id: str, *, auto_hibernate: bool = False, auto_destroy: bool = False):
        from .sandbox import Sandbox

        info = self.get_sandbox(sandbox_id)
        return Sandbox(self, info, auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    def start_sandbox(
        self,
        sandbox_id: str,
        *,
        target_node: str | None = None,
        require_linux_exec: bool = False,
    ) -> SandboxInfo:
        payload: dict[str, Any] = {"require_linux_exec": require_linux_exec}
        if target_node is not None:
            payload["target_node"] = target_node
        data = self._ctrl_request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/start", json_body=payload
        )
        return SandboxInfo.from_dict(data)

    def shutdown_sandbox(
        self,
        sandbox_id: str,
        *,
        mode: str = "hibernate",
        grace_ms: int = 5000,
        keep_remote: bool = False,
    ) -> dict[str, Any]:
        self._leases.invalidate(sandbox_id)
        return self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/shutdown",
            json_body={"mode": mode, "grace_ms": grace_ms, "keep_remote": keep_remote},
        )

    def delete_sandbox(self, sandbox_id: str, *, keep_remote: bool = False) -> dict[str, Any]:
        self._leases.invalidate(sandbox_id)
        return self._ctrl_request(
            "DELETE",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}",
            params={"keep_remote": str(keep_remote).lower()} if keep_remote else None,
        )

    def fork_sandbox(
        self,
        sandbox_id: str,
        *,
        name: str | None = None,
        from_snapshot: str | None = None,
        profile: str | None = None,
        sandbox_type: str | None = None,
        start: bool = True,
        copy_keychain: bool = False,
        env: dict[str, str] | None = None,
        idle_ttl_secs: int | None = None,
        require_linux_exec: bool = False,
        idempotency_key: str | None = None,
    ):
        from .sandbox import Sandbox

        payload = _build_fork_sandbox_payload(
            name=name,
            from_snapshot=from_snapshot,
            profile=profile,
            sandbox_type=sandbox_type,
            start=start,
            copy_keychain=copy_keychain,
            env=env,
            idle_ttl_secs=idle_ttl_secs,
            require_linux_exec=require_linux_exec,
        )
        extra_headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/fork",
            json_body=payload,
            headers=extra_headers,
        )
        return Sandbox(self, SandboxInfo.from_dict(data))

    def checkpoint_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        return self._ctrl_request("POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/checkpoint")

    def mint_lease_ticket(self, sandbox_id: str, *, ttl_secs: int = 60) -> LeaseTicket:
        data = self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/lease-ticket",
            json_body={"ttl_secs": ttl_secs},
        )
        return LeaseTicket.from_dict(data)

    # ---------------- Data Plane: Exec ----------------

    def exec(
        self,
        sandbox_id: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_wake: bool = True,
    ) -> ExecResult:
        payload = _build_exec_payload(
            command,
            workdir=workdir,
            env=env,
            stdin=stdin,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_wake=auto_wake,
        )
        data = self._data_request(
            sandbox_id,
            "POST",
            "exec",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )
        return ExecResult.from_dict(data)

    def exec_stream(
        self,
        sandbox_id: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_wake: bool = True,
    ) -> Iterator[dict[str, Any]]:
        payload = _build_exec_payload(
            command,
            workdir=workdir,
            env=env,
            stdin=stdin,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_wake=auto_wake,
        )
        return self._data_stream(
            sandbox_id,
            "exec/stream",
            json_body=payload,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )

    def list_execs(self, sandbox_id: str) -> list[dict[str, Any]]:
        return self._data_request(sandbox_id, "GET", "execs", idempotent=True)

    def kill_exec(self, sandbox_id: str, exec_id: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id, "POST", f"execs/{quote(exec_id, safe='')}/kill", idempotent=True
        )

    # ---------------- Data Plane: Workspace FS ----------------

    def fs_read(
        self, sandbox_id: str, path: str, *, max_bytes: int = 4 * 1024 * 1024, auto_wake: bool = True
    ) -> FsReadResult:
        data = self._data_request(
            sandbox_id,
            "POST",
            "fs/read",
            json_body={"path": path, "max_bytes": max_bytes, "auto_wake": auto_wake},
            idempotent=True,
        )
        return FsReadResult.from_dict(data)

    def fs_write(
        self,
        sandbox_id: str,
        path: str,
        content: str,
        *,
        encoding: str = "utf-8",
        append: bool = False,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        return self._data_request(
            sandbox_id,
            "POST",
            "fs/write",
            json_body={
                "path": path,
                "content": content,
                "encoding": encoding,
                "append": append,
                "auto_wake": auto_wake,
            },
            idempotent=not append,
        )

    def fs_write_bytes(
        self,
        sandbox_id: str,
        path: str,
        data: bytes,
        *,
        append: bool = False,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        encoded = base64.b64encode(data).decode("ascii")
        return self.fs_write(
            sandbox_id, path, encoded, encoding="base64", append=append, auto_wake=auto_wake
        )

    def fs_patch(
        self,
        sandbox_id: str,
        path: str,
        *,
        edits: list[dict[str, Any]] | None = None,
        diff: str | None = None,
        dry_run: bool = False,
        auto_wake: bool = True,
    ) -> FsPatchResult:
        payload = _build_fs_patch_payload(
            path, edits=edits, diff=diff, dry_run=dry_run, auto_wake=auto_wake
        )
        data = self._data_request(
            sandbox_id, "POST", "fs/patch", json_body=payload, idempotent=dry_run
        )
        return FsPatchResult.from_dict(data)

    def fs_glob(
        self,
        sandbox_id: str,
        pattern: str,
        *,
        base_path: str | None = None,
        include_dirs: bool = False,
        max_results: int = 500,
        auto_wake: bool = True,
    ) -> FsGlobResult:
        payload = _build_fs_glob_payload(
            pattern,
            base_path=base_path,
            include_dirs=include_dirs,
            max_results=max_results,
            auto_wake=auto_wake,
        )
        data = self._data_request(sandbox_id, "POST", "fs/glob", json_body=payload, idempotent=True)
        return FsGlobResult.from_dict(data)

    def fs_grep(
        self,
        sandbox_id: str,
        pattern: str,
        *,
        fixed_strings: bool = False,
        case_insensitive: bool = False,
        base_path: str | None = None,
        glob: str | None = None,
        context_before: int = 0,
        context_after: int = 0,
        max_matches: int = 100,
        max_file_bytes: int = 2 * 1024 * 1024,
        auto_wake: bool = True,
    ) -> FsGrepResult:
        payload = _build_fs_grep_payload(
            pattern,
            fixed_strings=fixed_strings,
            case_insensitive=case_insensitive,
            base_path=base_path,
            glob=glob,
            context_before=context_before,
            context_after=context_after,
            max_matches=max_matches,
            max_file_bytes=max_file_bytes,
            auto_wake=auto_wake,
        )
        data = self._data_request(sandbox_id, "POST", "fs/grep", json_body=payload, idempotent=True)
        return FsGrepResult.from_dict(data)

    def fs_list(
        self, sandbox_id: str, path: str = "/workspace", *, auto_wake: bool = True
    ) -> list[dict[str, Any]]:
        return self._data_request(
            sandbox_id,
            "POST",
            "fs/list",
            json_body={"path": path, "auto_wake": auto_wake},
            idempotent=True,
        )

    def fs_mkdir(self, sandbox_id: str, path: str, *, auto_wake: bool = True) -> dict[str, Any]:
        return self._data_request(
            sandbox_id,
            "POST",
            "fs/mkdir",
            json_body={"path": path, "auto_wake": auto_wake},
            idempotent=True,
        )

    def fs_delete(
        self, sandbox_id: str, path: str, *, recursive: bool = False, auto_wake: bool = True
    ) -> dict[str, Any]:
        return self._data_request(
            sandbox_id,
            "POST",
            "fs/delete",
            json_body={"path": path, "recursive": recursive, "auto_wake": auto_wake},
            idempotent=False,
        )

    # ---------------- Data Plane: Built-in SQLite ----------------

    def db_query(
        self,
        sandbox_id: str,
        sql: str,
        *,
        params: Any = None,
        db_path: str = "/workspace/data.db",
        max_rows: int = 500,
        timeout_ms: int | None = None,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        payload = _build_db_query_payload(
            sql,
            params=params,
            db_path=db_path,
            max_rows=max_rows,
            timeout_ms=timeout_ms,
            auto_wake=auto_wake,
        )
        return self._data_request(
            sandbox_id,
            "POST",
            "db/query",
            json_body=payload,
            idempotent=True,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )

    def db_exec(
        self,
        sandbox_id: str,
        sql: str | None = None,
        *,
        params: Any = None,
        statements: list[dict[str, Any]] | None = None,
        db_path: str = "/workspace/data.db",
        timeout_ms: int | None = None,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        payload = _build_db_exec_payload(
            sql,
            params=params,
            statements=statements,
            db_path=db_path,
            timeout_ms=timeout_ms,
            auto_wake=auto_wake,
        )
        return self._data_request(
            sandbox_id,
            "POST",
            "db/exec",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )

    def db_schema(
        self, sandbox_id: str, *, db_path: str = "/workspace/data.db", auto_wake: bool = True
    ) -> dict[str, Any]:
        return self._data_request(
            sandbox_id,
            "POST",
            "db/schema",
            json_body={"db_path": db_path, "auto_wake": auto_wake},
            idempotent=True,
        )

    # ---------------- Data Plane: Persistent Sessions ----------------

    def session_create(
        self,
        sandbox_id: str,
        *,
        kind: str = "shell",
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        idle_timeout_secs: int | None = None,
        auto_wake: bool = True,
    ) -> SessionInfo:
        payload = _build_session_create_payload(
            kind=kind,
            workdir=workdir,
            env=env,
            idle_timeout_secs=idle_timeout_secs,
            auto_wake=auto_wake,
        )
        data = self._data_request(
            sandbox_id, "POST", "sessions", json_body=payload, idempotent=False
        )
        return SessionInfo.from_dict(data)

    def session_list(self, sandbox_id: str) -> list[SessionInfo]:
        raw = self._data_request(sandbox_id, "GET", "sessions", idempotent=True)
        rows = _unwrap_list_field(raw, "sessions")
        return [SessionInfo.from_dict(r) for r in rows]

    def session_exec(
        self,
        sandbox_id: str,
        session_id: str,
        code: str,
        *,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_attach_images: bool = False,
        auto_wake: bool = True,
    ) -> SessionExecResult:
        payload = _build_session_exec_payload(
            code,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_attach_images=auto_attach_images,
            auto_wake=auto_wake,
        )
        data = self._data_request(
            sandbox_id,
            "POST",
            f"sessions/{quote(session_id, safe='')}/exec",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )
        return SessionExecResult.from_dict(data)

    def session_exec_stream(
        self,
        sandbox_id: str,
        session_id: str,
        code: str,
        *,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_attach_images: bool = False,
        auto_wake: bool = True,
    ) -> Iterator[dict[str, Any]]:
        payload = _build_session_exec_payload(
            code,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_attach_images=auto_attach_images,
            auto_wake=auto_wake,
        )
        return self._data_stream(
            sandbox_id,
            f"sessions/{quote(session_id, safe='')}/exec/stream",
            json_body=payload,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )

    def session_interrupt(self, sandbox_id: str, session_id: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id,
            "POST",
            f"sessions/{quote(session_id, safe='')}/interrupt",
            idempotent=True,
        )

    def session_close(self, sandbox_id: str, session_id: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id, "DELETE", f"sessions/{quote(session_id, safe='')}", idempotent=True
        )

    # ---------------- Data Plane: Managed Background Services ----------------

    def service_start(
        self,
        sandbox_id: str,
        name: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        ready_regex: str | None = None,
        wait_ready_ms: int | None = None,
        auto_wake: bool = True,
    ) -> ServiceInfo:
        payload = _build_service_start_payload(
            name,
            command,
            workdir=workdir,
            env=env,
            ready_regex=ready_regex,
            wait_ready_ms=wait_ready_ms,
            auto_wake=auto_wake,
        )
        data = self._data_request(
            sandbox_id,
            "POST",
            "services",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, wait_ready_ms),
        )
        return ServiceInfo.from_dict(data)

    def service_list(self, sandbox_id: str) -> list[ServiceInfo]:
        raw = self._data_request(sandbox_id, "GET", "services", idempotent=True)
        rows = _unwrap_list_field(raw, "services")
        return [ServiceInfo.from_dict(r) for r in rows]

    def service_logs(
        self,
        sandbox_id: str,
        name: str,
        *,
        tail: int | None = None,
        since_seq: int | None = None,
        auto_wake: bool = True,
    ) -> ServiceLogsResult:
        params: dict[str, Any] = {"auto_wake": str(auto_wake).lower()}
        if tail is not None:
            params["tail"] = tail
        if since_seq is not None:
            params["since_seq"] = since_seq
        data = self._data_request(
            sandbox_id,
            "GET",
            f"services/{quote(name, safe='')}/logs",
            params=params,
            idempotent=True,
        )
        return ServiceLogsResult.from_dict(data)

    def service_stop(self, sandbox_id: str, name: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id, "DELETE", f"services/{quote(name, safe='')}", idempotent=True
        )

    # ---------------- Snapshots & Keychain ----------------

    def snapshot_list(self, sandbox_id: str) -> dict[str, Any]:
        return self._ctrl_request("GET", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots")

    def snapshot_create(
        self, sandbox_id: str, name: str, *, auto_wake: bool = True
    ) -> dict[str, Any]:
        return self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots",
            json_body={"name": name, "auto_wake": auto_wake},
        )

    def snapshot_restore(
        self, sandbox_id: str, name: str, *, auto_wake: bool = True
    ) -> dict[str, Any]:
        return self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots/{quote(name, safe='')}/restore",
            params={"auto_wake": str(auto_wake).lower()},
        )

    def snapshot_delete(self, sandbox_id: str, name: str) -> dict[str, Any]:
        return self._ctrl_request(
            "DELETE",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots/{quote(name, safe='')}",
        )

    def keychain_list(self, sandbox_id: str) -> dict[str, Any]:
        return self._data_request(sandbox_id, "GET", "keychain", idempotent=True)

    def keychain_get(self, sandbox_id: str, key: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id, "GET", f"keychain/{quote(key, safe='/')}", idempotent=True
        )

    def keychain_set(self, sandbox_id: str, key: str, value: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id,
            "PUT",
            f"keychain/{quote(key, safe='/')}",
            json_body={"value": value},
            idempotent=True,
        )

    def keychain_delete(self, sandbox_id: str, key: str) -> dict[str, Any]:
        return self._data_request(
            sandbox_id, "DELETE", f"keychain/{quote(key, safe='/')}", idempotent=True
        )


class AsyncRSandboxClient:
    """Asynchronous official Python client for rsandbox Orchestrator & Worker 1-Hop Data Plane."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8080",
        *,
        api_token: str | None = None,
        timeout: float = 60.0,
        direct_worker: bool = True,
        ticket_ttl_secs: int = 60,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout = timeout
        self.direct_worker = direct_worker
        self.ticket_ttl_secs = max(15, min(600, ticket_ttl_secs))
        self._owns_client = http_client is None
        self._http = http_client or httpx.AsyncClient(timeout=timeout)
        self._leases = LeaseTicketCache()

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncRSandboxClient:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def _ctrl_request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        timeout: float | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        req_kwargs: dict[str, Any] = {
            "json": json_body,
            "params": params,
            "headers": _build_auth_headers(self.api_token, headers),
        }
        if timeout is not None:
            req_kwargs["timeout"] = timeout
        try:
            resp = await self._http.request(method, url, **req_kwargs)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller {method} {path}") from exc
        return _decode_response(resp)

    async def _get_or_mint_ticket(self, sandbox_id: str) -> LeaseTicket | None:
        async def _mint() -> LeaseTicket | None:
            try:
                return await self.mint_lease_ticket(sandbox_id, ttl_secs=self.ticket_ttl_secs)
            except (RSandboxError, httpx.HTTPError):
                return None

        return await self._leases.get_or_mint_async(sandbox_id, _mint)

    async def _data_request(
        self,
        sandbox_id: str,
        method: str,
        subpath: str,
        *,
        json_body: Any = None,
        params: dict[str, Any] | None = None,
        idempotent: bool = True,
        timeout: float | None = None,
    ) -> Any:
        clean_sub = subpath.lstrip("/")
        if self.direct_worker:
            ticket = await self._get_or_mint_ticket(sandbox_id)
            if ticket is not None:
                direct_url = (
                    f"{ticket.worker_direct_url}/worker/v1/sandboxes/"
                    f"{quote(ticket.sandbox_id, safe='')}/{clean_sub}"
                )
                req_kwargs: dict[str, Any] = {
                    "json": json_body,
                    "params": params,
                    "headers": {
                        "Accept": "application/json",
                        "X-Lease-Ticket": ticket.ticket,
                    },
                }
                if timeout is not None:
                    req_kwargs["timeout"] = timeout
                try:
                    resp = await self._http.request(method, direct_url, **req_kwargs)
                    if resp.status_code < 400:
                        return _decode_response(resp)
                    if _should_fallback_direct(resp, idempotent=idempotent):
                        self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    else:
                        return _decode_response(resp)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    if not idempotent or isinstance(exc, httpx.TimeoutException):
                        raise _wrap_httpx_error(exc, f"Direct worker {method} {clean_sub}") from exc
        return await self._ctrl_request(
            method,
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/{clean_sub}",
            json_body=json_body,
            params=params,
            timeout=timeout,
        )

    async def _iter_ndjson_async(
        self, resp: httpx.Response, label: str
    ) -> AsyncIterator[dict[str, Any]]:
        try:
            async for line in resp.aiter_lines():
                stripped = line.strip()
                if stripped:
                    yield _parse_ndjson_line(stripped)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, label) from exc

    async def _data_stream(
        self,
        sandbox_id: str,
        subpath: str,
        *,
        json_body: Any,
        timeout: float | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        clean_sub = subpath.lstrip("/")
        if self.direct_worker:
            ticket = await self._get_or_mint_ticket(sandbox_id)
            if ticket is not None:
                direct_url = (
                    f"{ticket.worker_direct_url}/worker/v1/sandboxes/"
                    f"{quote(ticket.sandbox_id, safe='')}/{clean_sub}"
                )
                stream_kwargs: dict[str, Any] = {
                    "json": json_body,
                    "headers": {
                        "Accept": "application/x-ndjson",
                        "X-Lease-Ticket": ticket.ticket,
                    },
                }
                if timeout is not None:
                    stream_kwargs["timeout"] = timeout
                ctx = self._http.stream("POST", direct_url, **stream_kwargs)
                resp: httpx.Response | None = None
                try:
                    resp = await ctx.__aenter__()
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                    resp = None
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    raise _wrap_httpx_error(exc, f"Direct worker stream {clean_sub}") from exc

                if resp is not None:
                    fallback = False
                    try:
                        if resp.status_code >= 400:
                            await resp.aread()
                            if _should_fallback_direct(resp, idempotent=False):
                                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                                fallback = True
                            else:
                                _decode_response(resp)
                        else:
                            async for ev in self._iter_ndjson_async(
                                resp, f"Direct stream {clean_sub}"
                            ):
                                yield ev
                            return
                    finally:
                        await ctx.__aexit__(None, None, None)
                    if not fallback:
                        return

        url = f"{self.base_url}/v1/sandboxes/{quote(sandbox_id, safe='')}/{clean_sub}"
        ctrl_kwargs: dict[str, Any] = {
            "json": json_body,
            "headers": _build_auth_headers(self.api_token, {"Accept": "application/x-ndjson"}),
        }
        if timeout is not None:
            ctrl_kwargs["timeout"] = timeout
        try:
            async with self._http.stream("POST", url, **ctrl_kwargs) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    _decode_response(resp)
                async for ev in self._iter_ndjson_async(resp, f"Controller stream {clean_sub}"):
                    yield ev
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller stream {clean_sub}") from exc

    # ---------------- Cluster / Control Plane ----------------

    async def healthz(self) -> dict[str, Any]:
        return await self._ctrl_request("GET", "/v1/healthz")

    async def readyz(self) -> dict[str, Any]:
        return await self._ctrl_request("GET", "/v1/readyz")

    async def metrics(self) -> dict[str, Any]:
        return await self._ctrl_request("GET", "/v1/metrics")

    async def list_profiles(self) -> list[dict[str, Any]]:
        return await self._ctrl_request("GET", "/v1/profiles")

    async def upsert_profile(self, profile: dict[str, Any]) -> dict[str, Any]:
        return await self._ctrl_request("POST", "/v1/profiles", json_body=profile)

    async def list_types(self) -> list[dict[str, Any]]:
        return await self._ctrl_request("GET", "/v1/types")

    async def list_type_presets(self, profile: str | None = None) -> list[dict[str, Any]]:
        params = {"profile": profile} if profile else None
        return await self._ctrl_request("GET", "/v1/types/presets", params=params)

    async def upsert_type(self, sandbox_type: dict[str, Any]) -> dict[str, Any]:
        return await self._ctrl_request("POST", "/v1/types", json_body=sandbox_type)

    async def list_sandboxes(self) -> list[SandboxInfo]:
        rows = await self._ctrl_request("GET", "/v1/sandboxes")
        return [SandboxInfo.from_dict(r) for r in rows]

    async def get_sandbox(self, sandbox_id: str) -> SandboxInfo:
        data = await self._ctrl_request("GET", f"/v1/sandboxes/{quote(sandbox_id, safe='')}")
        return SandboxInfo.from_dict(data)

    async def create_sandbox(
        self,
        *,
        profile: str | None = None,
        sandbox_type: str | None = None,
        name: str | None = None,
        env: dict[str, str] | None = None,
        mounts: list[dict[str, Any]] | None = None,
        idle_ttl_secs: int | None = None,
        auto_start: bool = True,
        require_linux_exec: bool = False,
        idempotency_key: str | None = None,
        auto_hibernate: bool = False,
        auto_destroy: bool = False,
    ):
        from .sandbox import AsyncSandbox

        payload = _build_create_sandbox_payload(
            profile=profile,
            sandbox_type=sandbox_type,
            name=name,
            env=env,
            mounts=mounts,
            idle_ttl_secs=idle_ttl_secs,
            auto_start=auto_start,
            require_linux_exec=require_linux_exec,
        )
        extra_headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = await self._ctrl_request(
            "POST", "/v1/sandboxes", json_body=payload, headers=extra_headers
        )
        return AsyncSandbox(
            self,
            SandboxInfo.from_dict(data),
            auto_hibernate=auto_hibernate,
            auto_destroy=auto_destroy,
        )

    async def sandbox(
        self, sandbox_id: str, *, auto_hibernate: bool = False, auto_destroy: bool = False
    ):
        from .sandbox import AsyncSandbox

        info = await self.get_sandbox(sandbox_id)
        return AsyncSandbox(self, info, auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    async def start_sandbox(
        self,
        sandbox_id: str,
        *,
        target_node: str | None = None,
        require_linux_exec: bool = False,
    ) -> SandboxInfo:
        payload: dict[str, Any] = {"require_linux_exec": require_linux_exec}
        if target_node is not None:
            payload["target_node"] = target_node
        data = await self._ctrl_request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/start", json_body=payload
        )
        return SandboxInfo.from_dict(data)

    async def shutdown_sandbox(
        self,
        sandbox_id: str,
        *,
        mode: str = "hibernate",
        grace_ms: int = 5000,
        keep_remote: bool = False,
    ) -> dict[str, Any]:
        self._leases.invalidate(sandbox_id)
        return await self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/shutdown",
            json_body={"mode": mode, "grace_ms": grace_ms, "keep_remote": keep_remote},
        )

    async def delete_sandbox(self, sandbox_id: str, *, keep_remote: bool = False) -> dict[str, Any]:
        self._leases.invalidate(sandbox_id)
        return await self._ctrl_request(
            "DELETE",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}",
            params={"keep_remote": str(keep_remote).lower()} if keep_remote else None,
        )

    async def fork_sandbox(
        self,
        sandbox_id: str,
        *,
        name: str | None = None,
        from_snapshot: str | None = None,
        profile: str | None = None,
        sandbox_type: str | None = None,
        start: bool = True,
        copy_keychain: bool = False,
        env: dict[str, str] | None = None,
        idle_ttl_secs: int | None = None,
        require_linux_exec: bool = False,
        idempotency_key: str | None = None,
    ):
        from .sandbox import AsyncSandbox

        payload = _build_fork_sandbox_payload(
            name=name,
            from_snapshot=from_snapshot,
            profile=profile,
            sandbox_type=sandbox_type,
            start=start,
            copy_keychain=copy_keychain,
            env=env,
            idle_ttl_secs=idle_ttl_secs,
            require_linux_exec=require_linux_exec,
        )
        extra_headers = {"Idempotency-Key": idempotency_key} if idempotency_key else None
        data = await self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/fork",
            json_body=payload,
            headers=extra_headers,
        )
        return AsyncSandbox(self, SandboxInfo.from_dict(data))

    async def checkpoint_sandbox(self, sandbox_id: str) -> dict[str, Any]:
        return await self._ctrl_request(
            "POST", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/checkpoint"
        )

    async def mint_lease_ticket(self, sandbox_id: str, *, ttl_secs: int = 60) -> LeaseTicket:
        data = await self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/lease-ticket",
            json_body={"ttl_secs": ttl_secs},
        )
        return LeaseTicket.from_dict(data)

    # ---------------- Data Plane: Exec ----------------

    async def exec(
        self,
        sandbox_id: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_wake: bool = True,
    ) -> ExecResult:
        payload = _build_exec_payload(
            command,
            workdir=workdir,
            env=env,
            stdin=stdin,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_wake=auto_wake,
        )
        data = await self._data_request(
            sandbox_id,
            "POST",
            "exec",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )
        return ExecResult.from_dict(data)

    async def exec_stream(
        self,
        sandbox_id: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        stdin: str | None = None,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_wake: bool = True,
    ) -> AsyncIterator[dict[str, Any]]:
        payload = _build_exec_payload(
            command,
            workdir=workdir,
            env=env,
            stdin=stdin,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_wake=auto_wake,
        )
        async for ev in self._data_stream(
            sandbox_id,
            "exec/stream",
            json_body=payload,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        ):
            yield ev

    async def list_execs(self, sandbox_id: str) -> list[dict[str, Any]]:
        return await self._data_request(sandbox_id, "GET", "execs", idempotent=True)

    async def kill_exec(self, sandbox_id: str, exec_id: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id, "POST", f"execs/{quote(exec_id, safe='')}/kill", idempotent=True
        )

    # ---------------- Data Plane: Workspace FS ----------------

    async def fs_read(
        self, sandbox_id: str, path: str, *, max_bytes: int = 4 * 1024 * 1024, auto_wake: bool = True
    ) -> FsReadResult:
        data = await self._data_request(
            sandbox_id,
            "POST",
            "fs/read",
            json_body={"path": path, "max_bytes": max_bytes, "auto_wake": auto_wake},
            idempotent=True,
        )
        return FsReadResult.from_dict(data)

    async def fs_write(
        self,
        sandbox_id: str,
        path: str,
        content: str,
        *,
        encoding: str = "utf-8",
        append: bool = False,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id,
            "POST",
            "fs/write",
            json_body={
                "path": path,
                "content": content,
                "encoding": encoding,
                "append": append,
                "auto_wake": auto_wake,
            },
            idempotent=not append,
        )

    async def fs_write_bytes(
        self,
        sandbox_id: str,
        path: str,
        data: bytes,
        *,
        append: bool = False,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        encoded = base64.b64encode(data).decode("ascii")
        return await self.fs_write(
            sandbox_id, path, encoded, encoding="base64", append=append, auto_wake=auto_wake
        )

    async def fs_patch(
        self,
        sandbox_id: str,
        path: str,
        *,
        edits: list[dict[str, Any]] | None = None,
        diff: str | None = None,
        dry_run: bool = False,
        auto_wake: bool = True,
    ) -> FsPatchResult:
        payload = _build_fs_patch_payload(
            path, edits=edits, diff=diff, dry_run=dry_run, auto_wake=auto_wake
        )
        data = await self._data_request(
            sandbox_id, "POST", "fs/patch", json_body=payload, idempotent=dry_run
        )
        return FsPatchResult.from_dict(data)

    async def fs_glob(
        self,
        sandbox_id: str,
        pattern: str,
        *,
        base_path: str | None = None,
        include_dirs: bool = False,
        max_results: int = 500,
        auto_wake: bool = True,
    ) -> FsGlobResult:
        payload = _build_fs_glob_payload(
            pattern,
            base_path=base_path,
            include_dirs=include_dirs,
            max_results=max_results,
            auto_wake=auto_wake,
        )
        data = await self._data_request(
            sandbox_id, "POST", "fs/glob", json_body=payload, idempotent=True
        )
        return FsGlobResult.from_dict(data)

    async def fs_grep(
        self,
        sandbox_id: str,
        pattern: str,
        *,
        fixed_strings: bool = False,
        case_insensitive: bool = False,
        base_path: str | None = None,
        glob: str | None = None,
        context_before: int = 0,
        context_after: int = 0,
        max_matches: int = 100,
        max_file_bytes: int = 2 * 1024 * 1024,
        auto_wake: bool = True,
    ) -> FsGrepResult:
        payload = _build_fs_grep_payload(
            pattern,
            fixed_strings=fixed_strings,
            case_insensitive=case_insensitive,
            base_path=base_path,
            glob=glob,
            context_before=context_before,
            context_after=context_after,
            max_matches=max_matches,
            max_file_bytes=max_file_bytes,
            auto_wake=auto_wake,
        )
        data = await self._data_request(
            sandbox_id, "POST", "fs/grep", json_body=payload, idempotent=True
        )
        return FsGrepResult.from_dict(data)

    async def fs_list(
        self, sandbox_id: str, path: str = "/workspace", *, auto_wake: bool = True
    ) -> list[dict[str, Any]]:
        return await self._data_request(
            sandbox_id,
            "POST",
            "fs/list",
            json_body={"path": path, "auto_wake": auto_wake},
            idempotent=True,
        )

    async def fs_mkdir(
        self, sandbox_id: str, path: str, *, auto_wake: bool = True
    ) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id,
            "POST",
            "fs/mkdir",
            json_body={"path": path, "auto_wake": auto_wake},
            idempotent=True,
        )

    async def fs_delete(
        self, sandbox_id: str, path: str, *, recursive: bool = False, auto_wake: bool = True
    ) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id,
            "POST",
            "fs/delete",
            json_body={"path": path, "recursive": recursive, "auto_wake": auto_wake},
            idempotent=False,
        )

    # ---------------- Data Plane: Built-in SQLite ----------------

    async def db_query(
        self,
        sandbox_id: str,
        sql: str,
        *,
        params: Any = None,
        db_path: str = "/workspace/data.db",
        max_rows: int = 500,
        timeout_ms: int | None = None,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        payload = _build_db_query_payload(
            sql,
            params=params,
            db_path=db_path,
            max_rows=max_rows,
            timeout_ms=timeout_ms,
            auto_wake=auto_wake,
        )
        return await self._data_request(
            sandbox_id,
            "POST",
            "db/query",
            json_body=payload,
            idempotent=True,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )

    async def db_exec(
        self,
        sandbox_id: str,
        sql: str | None = None,
        *,
        params: Any = None,
        statements: list[dict[str, Any]] | None = None,
        db_path: str = "/workspace/data.db",
        timeout_ms: int | None = None,
        auto_wake: bool = True,
    ) -> dict[str, Any]:
        payload = _build_db_exec_payload(
            sql,
            params=params,
            statements=statements,
            db_path=db_path,
            timeout_ms=timeout_ms,
            auto_wake=auto_wake,
        )
        return await self._data_request(
            sandbox_id,
            "POST",
            "db/exec",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )

    async def db_schema(
        self, sandbox_id: str, *, db_path: str = "/workspace/data.db", auto_wake: bool = True
    ) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id,
            "POST",
            "db/schema",
            json_body={"db_path": db_path, "auto_wake": auto_wake},
            idempotent=True,
        )

    # ---------------- Data Plane: Persistent Sessions ----------------

    async def session_create(
        self,
        sandbox_id: str,
        *,
        kind: str = "shell",
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        idle_timeout_secs: int | None = None,
        auto_wake: bool = True,
    ) -> SessionInfo:
        payload = _build_session_create_payload(
            kind=kind,
            workdir=workdir,
            env=env,
            idle_timeout_secs=idle_timeout_secs,
            auto_wake=auto_wake,
        )
        data = await self._data_request(
            sandbox_id, "POST", "sessions", json_body=payload, idempotent=False
        )
        return SessionInfo.from_dict(data)

    async def session_list(self, sandbox_id: str) -> list[SessionInfo]:
        raw = await self._data_request(sandbox_id, "GET", "sessions", idempotent=True)
        rows = _unwrap_list_field(raw, "sessions")
        return [SessionInfo.from_dict(r) for r in rows]

    async def session_exec(
        self,
        sandbox_id: str,
        session_id: str,
        code: str,
        *,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_attach_images: bool = False,
        auto_wake: bool = True,
    ) -> SessionExecResult:
        payload = _build_session_exec_payload(
            code,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_attach_images=auto_attach_images,
            auto_wake=auto_wake,
        )
        data = await self._data_request(
            sandbox_id,
            "POST",
            f"sessions/{quote(session_id, safe='')}/exec",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        )
        return SessionExecResult.from_dict(data)

    async def session_exec_stream(
        self,
        sandbox_id: str,
        session_id: str,
        code: str,
        *,
        timeout_ms: int | None = None,
        max_output_bytes: int | None = None,
        auto_attach_images: bool = False,
        auto_wake: bool = True,
    ) -> AsyncIterator[dict[str, Any]]:
        payload = _build_session_exec_payload(
            code,
            timeout_ms=timeout_ms,
            max_output_bytes=max_output_bytes,
            auto_attach_images=auto_attach_images,
            auto_wake=auto_wake,
        )
        async for ev in self._data_stream(
            sandbox_id,
            f"sessions/{quote(session_id, safe='')}/exec/stream",
            json_body=payload,
            timeout=_effective_timeout(self.timeout, timeout_ms),
        ):
            yield ev

    async def session_interrupt(self, sandbox_id: str, session_id: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id,
            "POST",
            f"sessions/{quote(session_id, safe='')}/interrupt",
            idempotent=True,
        )

    async def session_close(self, sandbox_id: str, session_id: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id, "DELETE", f"sessions/{quote(session_id, safe='')}", idempotent=True
        )

    # ---------------- Data Plane: Managed Background Services ----------------

    async def service_start(
        self,
        sandbox_id: str,
        name: str,
        command: list[str],
        *,
        workdir: str = "/workspace",
        env: dict[str, str] | None = None,
        ready_regex: str | None = None,
        wait_ready_ms: int | None = None,
        auto_wake: bool = True,
    ) -> ServiceInfo:
        payload = _build_service_start_payload(
            name,
            command,
            workdir=workdir,
            env=env,
            ready_regex=ready_regex,
            wait_ready_ms=wait_ready_ms,
            auto_wake=auto_wake,
        )
        data = await self._data_request(
            sandbox_id,
            "POST",
            "services",
            json_body=payload,
            idempotent=False,
            timeout=_effective_timeout(self.timeout, wait_ready_ms),
        )
        return ServiceInfo.from_dict(data)

    async def service_list(self, sandbox_id: str) -> list[ServiceInfo]:
        raw = await self._data_request(sandbox_id, "GET", "services", idempotent=True)
        rows = _unwrap_list_field(raw, "services")
        return [ServiceInfo.from_dict(r) for r in rows]

    async def service_logs(
        self,
        sandbox_id: str,
        name: str,
        *,
        tail: int | None = None,
        since_seq: int | None = None,
        auto_wake: bool = True,
    ) -> ServiceLogsResult:
        params: dict[str, Any] = {"auto_wake": str(auto_wake).lower()}
        if tail is not None:
            params["tail"] = tail
        if since_seq is not None:
            params["since_seq"] = since_seq
        data = await self._data_request(
            sandbox_id,
            "GET",
            f"services/{quote(name, safe='')}/logs",
            params=params,
            idempotent=True,
        )
        return ServiceLogsResult.from_dict(data)

    async def service_stop(self, sandbox_id: str, name: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id, "DELETE", f"services/{quote(name, safe='')}", idempotent=True
        )

    # ---------------- Snapshots & Keychain ----------------

    async def snapshot_list(self, sandbox_id: str) -> dict[str, Any]:
        return await self._ctrl_request(
            "GET", f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots"
        )

    async def snapshot_create(
        self, sandbox_id: str, name: str, *, auto_wake: bool = True
    ) -> dict[str, Any]:
        return await self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots",
            json_body={"name": name, "auto_wake": auto_wake},
        )

    async def snapshot_restore(
        self, sandbox_id: str, name: str, *, auto_wake: bool = True
    ) -> dict[str, Any]:
        return await self._ctrl_request(
            "POST",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots/{quote(name, safe='')}/restore",
            params={"auto_wake": str(auto_wake).lower()},
        )

    async def snapshot_delete(self, sandbox_id: str, name: str) -> dict[str, Any]:
        return await self._ctrl_request(
            "DELETE",
            f"/v1/sandboxes/{quote(sandbox_id, safe='')}/snapshots/{quote(name, safe='')}",
        )

    async def keychain_list(self, sandbox_id: str) -> dict[str, Any]:
        return await self._data_request(sandbox_id, "GET", "keychain", idempotent=True)

    async def keychain_get(self, sandbox_id: str, key: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id, "GET", f"keychain/{quote(key, safe='/')}", idempotent=True
        )

    async def keychain_set(self, sandbox_id: str, key: str, value: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id,
            "PUT",
            f"keychain/{quote(key, safe='/')}",
            json_body={"value": value},
            idempotent=True,
        )

    async def keychain_delete(self, sandbox_id: str, key: str) -> dict[str, Any]:
        return await self._data_request(
            sandbox_id, "DELETE", f"keychain/{quote(key, safe='/')}", idempotent=True
        )
