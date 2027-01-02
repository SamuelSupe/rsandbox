from __future__ import annotations

import base64
import contextlib
import json
import re
from collections.abc import AsyncIterator, Iterator
from typing import Any
from urllib.parse import quote

import httpx

from .errors import RSandboxError, TimeoutError as RSandboxTimeoutError, error_from_response
from .lease import LeaseTicketCache
from .models import (
    ExecResult, FsGlobResult, FsGrepResult, FsPatchResult, FsReadResult,
    LeaseTicket, SandboxInfo, ServiceInfo, ServiceLogsResult, SessionExecResult, SessionInfo,
)

_MINT_FAIL_BACKOFF_SECS = 3.0
_FORBIDDEN_SEG_CHARS = frozenset("/\\?#%")
_KEYCHAIN_SEG_RE = re.compile(r"^[A-Za-z0-9._:-]+$")

_compact = lambda d: {k: v for k, v in d.items() if v is not None}


def _validate_path_segment(value: str, label: str = "path segment") -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: must be a non-empty string")
    if value in (".", ".."):
        raise ValueError(f"Invalid {label} {value!r}: dot path segments are not allowed")
    for ch in value:
        code = ord(ch)
        if ch in _FORBIDDEN_SEG_CHARS or code < 0x20 or code == 0x7F:
            raise ValueError(f"Invalid {label} {value!r}: contains forbidden path or control character")
    return value


def _seg(value: str, label: str) -> str:
    return quote(_validate_path_segment(value, label), safe="")


def _sbx_path(sid: str, sub: str = "") -> str:
    qsid = _seg(sid, "sandbox_id")
    return f"/v1/sandboxes/{qsid}/{sub}" if sub else f"/v1/sandboxes/{qsid}"


def _validate_keychain_key(key: str) -> str:
    if not isinstance(key, str):
        raise ValueError("Invalid keychain key: must be a string")
    if key != key.strip():
        raise ValueError(f"Invalid keychain key {key!r}: leading or trailing whitespace is not allowed")
    if len(key) > 256:
        raise ValueError("Invalid keychain key: exceeds maximum length")
    norm = key.lstrip("/")
    if not norm or len(norm) > 128:
        raise ValueError("Invalid keychain key: must be 1..=128 characters")
    if ".." in norm or norm.endswith("/"):
        raise ValueError(f"Invalid keychain key {key!r}: cannot contain '..' or trailing '/'")
    segs = norm.split("/")
    for seg in segs:
        if not seg or seg in (".", ".."):
            raise ValueError(f"Invalid keychain key {key!r}: empty or dot segments are not allowed")
        if not _KEYCHAIN_SEG_RE.fullmatch(seg):
            raise ValueError(f"Invalid keychain key {key!r}: only ASCII alphanumeric and . _ - / : are allowed")
    return norm


def _validate_keychain_keys(keys: list[str] | None) -> list[str] | None:
    if keys is None:
        return None
    return [_validate_keychain_key(k) for k in keys]


def _keychain_path(key: str) -> str:
    norm = _validate_keychain_key(key)
    segs = [quote(s, safe="") for s in norm.split("/")]
    return f"keychain/{'/'.join(segs)}"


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
    if not isinstance(data, dict):
        return None, ""
    src = data["error"] if isinstance(data.get("error"), dict) else data
    code = src.get("code") if isinstance(src.get("code"), str) else None
    msg = src.get("message") if isinstance(src.get("message"), str) else ""
    return code, msg


def _should_fallback_direct(resp: httpx.Response, *, idempotent: bool) -> bool:
    fb_hdr = resp.headers.get("X-Rsandbox-Fallback-Safe")
    if fb_hdr is not None and fb_hdr.strip():
        return fb_hdr.strip().lower() == "pre-exec"
    status = resp.status_code
    if status == 401:
        return True
    if status == 503:
        return idempotent
    code, msg = _extract_error_code_and_message(resp)
    msg_l = msg.lower()
    if status == 403:
        if "lease ticket is scoped to node" in msg_l or "ticket is scoped to node" in msg_l:
            return True
        if code in ("CONTROLLER_REQUIRED", "VAULT_CONTROLLER_REQUIRED") or "requires the controller api" in msg_l:
            return True
        return False
    if status == 404:
        return any(s in msg_l for s in ("not loaded", "not found on worker", "slot not found"))
    if status == 409:
        if idempotent:
            return code in ("LEASE_FENCED", "WORKER_UNAVAILABLE") or "shutting down" in msg_l or "closing" in msg_l
        if code != "LEASE_FENCED":
            return False
        if any(s in msg_l for s in ("self-fenced", "while spawning", "during checkpoint", "shutting down", "closing")):
            return False
        return any(s in msg_l for s in ("lease epoch mismatch", "rsandbox_id mismatch", "slot was replaced while awaiting op_lock"))
    if status == 502:
        return idempotent and code != "OUTCOME_UNKNOWN"
    return False


def _unwrap_list_field(payload: Any, key: str) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get(key), list):
        return payload[key]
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
    return needed if needed > base_timeout else None


def _auth_headers(api_token: str | None, extra: dict[str, str] | None = None) -> dict[str, str]:
    headers: dict[str, str] = {"Accept": "application/json"}
    if api_token:
        headers["Authorization"] = f"Bearer {api_token}"
    if extra:
        headers.update(extra)
    return headers


def _patch_payload(path: str, edits: list[dict[str, Any]] | None, diff: str | None, dry_run: bool, auto_wake: bool) -> dict[str, Any]:
    if diff is not None:
        mode = {"mode": "unified_diff", "diff": diff}
    elif edits is not None:
        mode = {"mode": "search_replace", "edits": edits}
    else:
        raise ValueError("fs_patch requires either 'edits' or 'diff'")
    return {"path": path, "dry_run": dry_run, "auto_wake": auto_wake, **mode}


def _exec_payload(
    command: list[str], workdir: str, env: dict[str, str] | None, stdin: str | None,
    timeout_ms: int | None, max_output_bytes: int | None, auto_wake: bool,
    keychain_keys: list[str] | None = None,
) -> dict[str, Any]:
    return _compact({
        "command": command, "workdir": workdir, "env": env or {}, "auto_wake": auto_wake,
        "stdin": stdin, "timeout_ms": timeout_ms, "max_output_bytes": max_output_bytes,
        "keychain_keys": _validate_keychain_keys(keychain_keys),
    })


def _session_exec_payload(
    code: str, timeout_ms: int | None, max_output_bytes: int | None, auto_attach_images: bool, auto_wake: bool
) -> dict[str, Any]:
    return _compact({
        "code": code, "auto_attach_images": auto_attach_images, "auto_wake": auto_wake,
        "timeout_ms": timeout_ms, "max_output_bytes": max_output_bytes,
    })


class _BaseClient:
    def __init__(
        self, base_url: str, api_token: str | None, timeout: float, direct_worker: bool,
        ticket_ttl_secs: int, http_client: Any, default_http_cls: type[Any],
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_token = api_token
        self.timeout = timeout
        self.direct_worker = direct_worker
        self.ticket_ttl_secs = max(15, min(600, ticket_ttl_secs))
        self._owns_client = http_client is None
        self._http = http_client or default_http_cls(timeout=timeout)
        self._leases = LeaseTicketCache()

    def _req_kwargs(
        self, headers: dict[str, str], json_body: Any = None, params: dict[str, Any] | None = None, timeout: float | None = None
    ) -> dict[str, Any]:
        kw: dict[str, Any] = {"json": json_body, "headers": headers}
        if params is not None:
            kw["params"] = params
        if timeout is not None:
            kw["timeout"] = timeout
        return kw

    def _direct_url(self, ticket: LeaseTicket, clean_sub: str) -> str:
        return f"{ticket.worker_direct_url}/worker/v1/sandboxes/{_seg(ticket.sandbox_id, 'sandbox_id')}/{clean_sub}"

    def _direct_headers(self, ticket: LeaseTicket, accept: str = "application/json") -> dict[str, str]:
        return {"Accept": accept, "X-Lease-Ticket": ticket.ticket}


class RSandboxClient(_BaseClient):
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
        super().__init__(base_url, api_token, timeout, direct_worker, ticket_ttl_secs, http_client, httpx.Client)

    def close(self) -> None:
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> RSandboxClient: return self
    def __exit__(self, *_exc: object) -> None: self.close()

    # ---------------- Low-level HTTP + 1-Hop LeaseTicket ----------------

    def _ctrl_request(
        self, method: str, path: str, *, json_body: Any = None, params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None, timeout: float | None = None,
    ) -> Any:
        kw = self._req_kwargs(_auth_headers(self.api_token, headers), json_body, params, timeout)
        try:
            resp = self._http.request(method, f"{self.base_url}{path}", **kw)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller {method} {path}") from exc
        return _decode_response(resp)

    def _get_or_mint_ticket(self, sandbox_id: str) -> LeaseTicket | None:
        _validate_path_segment(sandbox_id, "sandbox_id")
        def _mint() -> LeaseTicket | None:
            try:
                return self.mint_lease_ticket(sandbox_id, ttl_secs=self.ticket_ttl_secs)
            except RSandboxError as exc:
                if exc.status_code in (400, 409):
                    self._leases.mark_unreachable(sandbox_id, backoff_secs=_MINT_FAIL_BACKOFF_SECS)
                return None
            except httpx.HTTPError:
                return None
        return self._leases.get_or_mint_sync(sandbox_id, _mint)

    def _data_request(
        self, sandbox_id: str, method: str, subpath: str, *, json_body: Any = None,
        params: dict[str, Any] | None = None, idempotent: bool = True, timeout: float | None = None,
        vault_sensitive: bool = False,
    ) -> Any:
        _validate_path_segment(sandbox_id, "sandbox_id")
        clean_sub = subpath.lstrip("/")
        if self.direct_worker and (ticket := self._get_or_mint_ticket(sandbox_id)) is not None:
            if not (vault_sensitive and ticket.has_vault_keychain):
                kw = self._req_kwargs(self._direct_headers(ticket), json_body, params, timeout)
                try:
                    resp = self._http.request(method, self._direct_url(ticket, clean_sub), **kw)
                    if resp.status_code < 400 or not _should_fallback_direct(resp, idempotent=idempotent):
                        return _decode_response(resp)
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    if not idempotent or isinstance(exc, httpx.TimeoutException):
                        raise _wrap_httpx_error(exc, f"Direct worker {method} {clean_sub}") from exc
        return self._ctrl_request(method, _sbx_path(sandbox_id, clean_sub), json_body=json_body, params=params, timeout=timeout)

    def _iter_ndjson_sync(self, resp: httpx.Response, label: str) -> Iterator[dict[str, Any]]:
        try:
            for line in resp.iter_lines():
                if stripped := line.strip():
                    yield _parse_ndjson_line(stripped)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, label) from exc

    def _data_stream(
        self, sandbox_id: str, subpath: str, *, json_body: Any, timeout: float | None = None,
        vault_sensitive: bool = False,
    ) -> Iterator[dict[str, Any]]:
        _validate_path_segment(sandbox_id, "sandbox_id")
        clean_sub = subpath.lstrip("/")
        if self.direct_worker and (ticket := self._get_or_mint_ticket(sandbox_id)) is not None:
            if not (vault_sensitive and ticket.has_vault_keychain):
                kw = self._req_kwargs(self._direct_headers(ticket, "application/x-ndjson"), json_body, timeout=timeout)
                ctx = self._http.stream("POST", self._direct_url(ticket, clean_sub), **kw)
                resp: httpx.Response | None = None
                try:
                    resp = ctx.__enter__()
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    raise _wrap_httpx_error(exc, f"Direct worker stream {clean_sub}") from exc
                if resp is not None:
                    fallback = False
                    try:
                        if resp.status_code >= 400:
                            try:
                                resp.read()
                            except httpx.HTTPError as exc:
                                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                                raise _wrap_httpx_error(exc, f"Direct worker stream {clean_sub}") from exc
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
        kw = self._req_kwargs(_auth_headers(self.api_token, {"Accept": "application/x-ndjson"}), json_body, timeout=timeout)
        try:
            with self._http.stream("POST", f"{self.base_url}{_sbx_path(sandbox_id, clean_sub)}", **kw) as resp:
                if resp.status_code >= 400:
                    resp.read()
                    _decode_response(resp)
                yield from self._iter_ndjson_sync(resp, f"Controller stream {clean_sub}")
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller stream {clean_sub}") from exc

    # ---------------- Cluster / Control Plane ----------------

    def healthz(self) -> dict[str, Any]: return self._ctrl_request("GET", "/v1/healthz")
    def readyz(self) -> dict[str, Any]: return self._ctrl_request("GET", "/v1/readyz")
    def metrics(self) -> dict[str, Any]: return self._ctrl_request("GET", "/v1/metrics")
    def list_profiles(self) -> list[dict[str, Any]]: return self._ctrl_request("GET", "/v1/profiles")
    def upsert_profile(self, profile: dict[str, Any]) -> dict[str, Any]: return self._ctrl_request("POST", "/v1/profiles", json_body=profile)
    def list_types(self) -> list[dict[str, Any]]: return self._ctrl_request("GET", "/v1/types")
    def list_type_presets(self, profile: str | None = None) -> list[dict[str, Any]]: return self._ctrl_request("GET", "/v1/types/presets", params={"profile": profile} if profile else None)
    def upsert_type(self, sandbox_type: dict[str, Any]) -> dict[str, Any]: return self._ctrl_request("POST", "/v1/types", json_body=sandbox_type)
    def list_sandboxes(self) -> list[SandboxInfo]: return [SandboxInfo.from_dict(r) for r in self._ctrl_request("GET", "/v1/sandboxes")]
    def get_sandbox(self, sandbox_id: str) -> SandboxInfo: return SandboxInfo.from_dict(self._ctrl_request("GET", _sbx_path(sandbox_id)))

    def create_sandbox(
        self, *, profile: str | None = None, sandbox_type: str | None = None, name: str | None = None,
        env: dict[str, str] | None = None, mounts: list[dict[str, Any]] | None = None, idle_ttl_secs: int | None = None,
        auto_start: bool = True, require_linux_exec: bool = False, idempotency_key: str | None = None,
        auto_hibernate: bool = False, auto_destroy: bool = False,
    ):
        from .sandbox import Sandbox
        payload = _compact({"auto_start": auto_start, "require_linux_exec": require_linux_exec, "profile": profile, "sandbox_type": sandbox_type, "name": name, "env": env or None, "mounts": mounts or None, "idle_ttl_secs": idle_ttl_secs})
        data = self._ctrl_request("POST", "/v1/sandboxes", json_body=payload, headers={"Idempotency-Key": idempotency_key} if idempotency_key else None)
        return Sandbox(self, SandboxInfo.from_dict(data), auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    def sandbox(self, sandbox_id: str, *, auto_hibernate: bool = False, auto_destroy: bool = False):
        from .sandbox import Sandbox
        return Sandbox(self, self.get_sandbox(sandbox_id), auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    def start_sandbox(self, sandbox_id: str, *, target_node: str | None = None, require_linux_exec: bool = False) -> SandboxInfo:
        _validate_path_segment(sandbox_id, "sandbox_id")
        self._leases.invalidate(sandbox_id)
        return SandboxInfo.from_dict(self._ctrl_request("POST", _sbx_path(sandbox_id, "start"), json_body=_compact({"require_linux_exec": require_linux_exec, "target_node": target_node})))

    def shutdown_sandbox(self, sandbox_id: str, *, mode: str = "hibernate", grace_ms: int = 5000, keep_remote: bool = False) -> dict[str, Any]:
        _validate_path_segment(sandbox_id, "sandbox_id")
        self._leases.invalidate(sandbox_id)
        return self._ctrl_request("POST", _sbx_path(sandbox_id, "shutdown"), json_body={"mode": mode, "grace_ms": grace_ms, "keep_remote": keep_remote})

    def delete_sandbox(self, sandbox_id: str, *, keep_remote: bool = False) -> dict[str, Any]:
        _validate_path_segment(sandbox_id, "sandbox_id")
        self._leases.invalidate(sandbox_id)
        return self._ctrl_request("DELETE", _sbx_path(sandbox_id), params={"keep_remote": "true"} if keep_remote else None)

    def fork_sandbox(
        self, sandbox_id: str, *, name: str | None = None, from_snapshot: str | None = None, profile: str | None = None,
        sandbox_type: str | None = None, start: bool = True, copy_keychain: bool = False, env: dict[str, str] | None = None,
        idle_ttl_secs: int | None = None, require_linux_exec: bool = False, idempotency_key: str | None = None,
    ):
        from .sandbox import Sandbox
        payload = _compact({"start": start, "copy_keychain": copy_keychain, "require_linux_exec": require_linux_exec, "name": name, "from_snapshot": from_snapshot, "profile": profile, "sandbox_type": sandbox_type, "env": env or None, "idle_ttl_secs": idle_ttl_secs})
        data = self._ctrl_request("POST", _sbx_path(sandbox_id, "fork"), json_body=payload, headers={"Idempotency-Key": idempotency_key} if idempotency_key else None)
        return Sandbox(self, SandboxInfo.from_dict(data))

    def checkpoint_sandbox(self, sandbox_id: str) -> dict[str, Any]: return self._ctrl_request("POST", _sbx_path(sandbox_id, "checkpoint"))
    def mint_lease_ticket(self, sandbox_id: str, *, ttl_secs: int = 60) -> LeaseTicket: return LeaseTicket.from_dict(self._ctrl_request("POST", _sbx_path(sandbox_id, "lease-ticket"), json_body={"ttl_secs": ttl_secs}))

    # ---------------- Data Plane: Exec ----------------

    def exec(
        self, sandbox_id: str, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None,
        stdin: str | None = None, timeout_ms: int | None = None, max_output_bytes: int | None = None,
        auto_wake: bool = True, keychain_keys: list[str] | None = None,
    ) -> ExecResult:
        payload = _exec_payload(command, workdir, env, stdin, timeout_ms, max_output_bytes, auto_wake, keychain_keys)
        return ExecResult.from_dict(self._data_request(sandbox_id, "POST", "exec", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, timeout_ms), vault_sensitive=True))

    def exec_stream(
        self, sandbox_id: str, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None,
        stdin: str | None = None, timeout_ms: int | None = None, max_output_bytes: int | None = None,
        auto_wake: bool = True, keychain_keys: list[str] | None = None,
    ) -> Iterator[dict[str, Any]]:
        payload = _exec_payload(command, workdir, env, stdin, timeout_ms, max_output_bytes, auto_wake, keychain_keys)
        return self._data_stream(sandbox_id, "exec/stream", json_body=payload, timeout=_effective_timeout(self.timeout, timeout_ms), vault_sensitive=True)

    def list_execs(self, sandbox_id: str) -> list[dict[str, Any]]: return self._data_request(sandbox_id, "GET", "execs", idempotent=True)
    def kill_exec(self, sandbox_id: str, exec_id: str) -> dict[str, Any]: return self._data_request(sandbox_id, "POST", f"execs/{_seg(exec_id, 'exec_id')}/kill", idempotent=True)

    # ---------------- Data Plane: Workspace FS ----------------

    def fs_read(self, sandbox_id: str, path: str, *, max_bytes: int = 4 * 1024 * 1024, auto_wake: bool = True) -> FsReadResult:
        return FsReadResult.from_dict(self._data_request(sandbox_id, "POST", "fs/read", json_body={"path": path, "max_bytes": max_bytes, "auto_wake": auto_wake}, idempotent=True))

    def fs_download(self, sandbox_id: str, path: str, *, auto_wake: bool = True) -> bytes:
        _validate_path_segment(sandbox_id, "sandbox_id")
        payload = {"path": path, "auto_wake": auto_wake}
        if self.direct_worker and (ticket := self._get_or_mint_ticket(sandbox_id)) is not None:
            kw = self._req_kwargs(self._direct_headers(ticket, "application/octet-stream"), payload)
            try:
                resp = self._http.request("POST", self._direct_url(ticket, "fs/download"), **kw)
                if resp.status_code < 400:
                    return resp.content
                if not _should_fallback_direct(resp, idempotent=True):
                    _decode_response(resp)
                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
            except httpx.HTTPError as exc:
                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                if isinstance(exc, httpx.TimeoutException):
                    raise _wrap_httpx_error(exc, "Direct worker POST fs/download") from exc
        kw = self._req_kwargs(_auth_headers(self.api_token, {"Accept": "application/octet-stream"}), payload)
        try:
            resp = self._http.request("POST", f"{self.base_url}{_sbx_path(sandbox_id, 'fs/download')}", **kw)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, "Controller POST fs/download") from exc
        if resp.status_code >= 400:
            _decode_response(resp)
        return resp.content

    def fs_write(
        self, sandbox_id: str, path: str, content: str, *, encoding: str = "utf-8",
        append: bool = False, create_new: bool = False, auto_wake: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"path": path, "content": content, "encoding": encoding, "append": append, "auto_wake": auto_wake}
        if create_new:
            body["create_new"] = True
        return self._data_request(sandbox_id, "POST", "fs/write", json_body=body, idempotent=(not append and not create_new))

    def fs_write_bytes(
        self, sandbox_id: str, path: str, data: bytes, *, append: bool = False,
        create_new: bool = False, auto_wake: bool = True,
    ) -> dict[str, Any]:
        return self.fs_write(sandbox_id, path, base64.b64encode(data).decode("ascii"), encoding="base64", append=append, create_new=create_new, auto_wake=auto_wake)

    def fs_patch(self, sandbox_id: str, path: str, *, edits: list[dict[str, Any]] | None = None, diff: str | None = None, dry_run: bool = False, auto_wake: bool = True) -> FsPatchResult:
        return FsPatchResult.from_dict(self._data_request(sandbox_id, "POST", "fs/patch", json_body=_patch_payload(path, edits, diff, dry_run, auto_wake), idempotent=dry_run))

    def fs_glob(self, sandbox_id: str, pattern: str, *, base_path: str | None = None, include_dirs: bool = False, max_results: int = 500, auto_wake: bool = True) -> FsGlobResult:
        return FsGlobResult.from_dict(self._data_request(sandbox_id, "POST", "fs/glob", json_body=_compact({"pattern": pattern, "include_dirs": include_dirs, "max_results": max_results, "auto_wake": auto_wake, "base_path": base_path}), idempotent=True))

    def fs_grep(
        self, sandbox_id: str, pattern: str, *, fixed_strings: bool = False, case_insensitive: bool = False,
        base_path: str | None = None, glob: str | None = None, context_before: int = 0, context_after: int = 0,
        max_matches: int = 100, max_file_bytes: int = 2 * 1024 * 1024, auto_wake: bool = True,
    ) -> FsGrepResult:
        payload = _compact({"pattern": pattern, "fixed_strings": fixed_strings, "case_insensitive": case_insensitive, "context_before": context_before, "context_after": context_after, "max_matches": max_matches, "max_file_bytes": max_file_bytes, "auto_wake": auto_wake, "base_path": base_path, "glob": glob})
        return FsGrepResult.from_dict(self._data_request(sandbox_id, "POST", "fs/grep", json_body=payload, idempotent=True))

    def fs_list(self, sandbox_id: str, path: str = "/workspace", *, auto_wake: bool = True) -> list[dict[str, Any]]: return self._data_request(sandbox_id, "POST", "fs/list", json_body={"path": path, "auto_wake": auto_wake}, idempotent=True)
    def fs_mkdir(self, sandbox_id: str, path: str, *, auto_wake: bool = True) -> dict[str, Any]: return self._data_request(sandbox_id, "POST", "fs/mkdir", json_body={"path": path, "auto_wake": auto_wake}, idempotent=True)
    def fs_delete(self, sandbox_id: str, path: str, *, recursive: bool = False, auto_wake: bool = True) -> dict[str, Any]: return self._data_request(sandbox_id, "POST", "fs/delete", json_body={"path": path, "recursive": recursive, "auto_wake": auto_wake}, idempotent=False)

    # ---------------- Data Plane: Built-in SQLite ----------------

    def db_query(self, sandbox_id: str, sql: str, *, params: Any = None, db_path: str = "/workspace/data.db", max_rows: int = 500, timeout_ms: int | None = None, auto_wake: bool = True) -> dict[str, Any]:
        payload = {"db_path": db_path, "sql": sql, "params": params, "max_rows": max_rows, "auto_wake": auto_wake, **_compact({"timeout_ms": timeout_ms})}
        return self._data_request(sandbox_id, "POST", "db/query", json_body=payload, idempotent=True, timeout=_effective_timeout(self.timeout, timeout_ms))

    def db_exec(self, sandbox_id: str, sql: str | None = None, *, params: Any = None, statements: list[dict[str, Any]] | None = None, db_path: str = "/workspace/data.db", timeout_ms: int | None = None, auto_wake: bool = True) -> dict[str, Any]:
        payload = {"db_path": db_path, "params": params, "statements": statements or [], "auto_wake": auto_wake, **_compact({"sql": sql, "timeout_ms": timeout_ms})}
        return self._data_request(sandbox_id, "POST", "db/exec", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, timeout_ms))

    def db_schema(self, sandbox_id: str, *, db_path: str = "/workspace/data.db", auto_wake: bool = True) -> dict[str, Any]: return self._data_request(sandbox_id, "POST", "db/schema", json_body={"db_path": db_path, "auto_wake": auto_wake}, idempotent=True)

    # ---------------- Data Plane: Persistent Sessions ----------------

    def session_create(
        self, sandbox_id: str, *, kind: str = "shell", workdir: str = "/workspace",
        env: dict[str, str] | None = None, keychain_keys: list[str] | None = None,
        idle_timeout_secs: int | None = None, auto_wake: bool = True,
    ) -> SessionInfo:
        payload = _compact({
            "kind": kind, "workdir": workdir, "env": env or {}, "auto_wake": auto_wake,
            "idle_timeout_secs": idle_timeout_secs, "keychain_keys": _validate_keychain_keys(keychain_keys),
        })
        return SessionInfo.from_dict(self._data_request(sandbox_id, "POST", "sessions", json_body=payload, idempotent=False, vault_sensitive=True))

    def session_list(self, sandbox_id: str) -> list[SessionInfo]: return [SessionInfo.from_dict(r) for r in _unwrap_list_field(self._data_request(sandbox_id, "GET", "sessions", idempotent=True), "sessions")]

    def session_exec(self, sandbox_id: str, session_id: str, code: str, *, timeout_ms: int | None = None, max_output_bytes: int | None = None, auto_attach_images: bool = False, auto_wake: bool = True) -> SessionExecResult:
        payload = _session_exec_payload(code, timeout_ms, max_output_bytes, auto_attach_images, auto_wake)
        return SessionExecResult.from_dict(self._data_request(sandbox_id, "POST", f"sessions/{_seg(session_id, 'session_id')}/exec", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, timeout_ms)))

    def session_exec_stream(self, sandbox_id: str, session_id: str, code: str, *, timeout_ms: int | None = None, max_output_bytes: int | None = None, auto_attach_images: bool = False, auto_wake: bool = True) -> Iterator[dict[str, Any]]:
        payload = _session_exec_payload(code, timeout_ms, max_output_bytes, auto_attach_images, auto_wake)
        return self._data_stream(sandbox_id, f"sessions/{_seg(session_id, 'session_id')}/exec/stream", json_body=payload, timeout=_effective_timeout(self.timeout, timeout_ms))

    def session_interrupt(self, sandbox_id: str, session_id: str) -> dict[str, Any]: return self._data_request(sandbox_id, "POST", f"sessions/{_seg(session_id, 'session_id')}/interrupt", idempotent=True)
    def session_close(self, sandbox_id: str, session_id: str) -> dict[str, Any]: return self._data_request(sandbox_id, "DELETE", f"sessions/{_seg(session_id, 'session_id')}", idempotent=True)

    # ---------------- Data Plane: Managed Background Services ----------------

    def service_start(
        self, sandbox_id: str, name: str, command: list[str], *, workdir: str = "/workspace",
        env: dict[str, str] | None = None, keychain_keys: list[str] | None = None,
        ready_regex: str | None = None, wait_ready_ms: int | None = None, auto_wake: bool = True,
    ) -> ServiceInfo:
        _validate_path_segment(name, "service_name")
        payload = _compact({
            "name": name, "command": command, "workdir": workdir, "env": env or {}, "auto_wake": auto_wake,
            "ready_regex": ready_regex, "wait_ready_ms": wait_ready_ms, "keychain_keys": _validate_keychain_keys(keychain_keys),
        })
        return ServiceInfo.from_dict(self._data_request(sandbox_id, "POST", "services", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, wait_ready_ms), vault_sensitive=True))

    def service_list(self, sandbox_id: str) -> list[ServiceInfo]: return [ServiceInfo.from_dict(r) for r in _unwrap_list_field(self._data_request(sandbox_id, "GET", "services", idempotent=True), "services")]

    def service_logs(self, sandbox_id: str, name: str, *, tail: int | None = None, since_seq: int | None = None, auto_wake: bool = True) -> ServiceLogsResult:
        params = _compact({"auto_wake": str(auto_wake).lower(), "tail": tail, "since_seq": since_seq})
        return ServiceLogsResult.from_dict(self._data_request(sandbox_id, "GET", f"services/{_seg(name, 'service_name')}/logs", params=params, idempotent=True))

    def service_stop(self, sandbox_id: str, name: str) -> dict[str, Any]: return self._data_request(sandbox_id, "DELETE", f"services/{_seg(name, 'service_name')}", idempotent=True)

    # ---------------- Snapshots & Keychain ----------------

    def snapshot_list(self, sandbox_id: str) -> dict[str, Any]: return self._ctrl_request("GET", _sbx_path(sandbox_id, "snapshots"))
    def snapshot_create(self, sandbox_id: str, name: str, *, auto_wake: bool = True) -> dict[str, Any]:
        _validate_path_segment(name, "snapshot_name")
        return self._ctrl_request("POST", _sbx_path(sandbox_id, "snapshots"), json_body={"name": name, "auto_wake": auto_wake})
    def snapshot_restore(self, sandbox_id: str, name: str, *, auto_wake: bool = True) -> dict[str, Any]: return self._ctrl_request("POST", _sbx_path(sandbox_id, f"snapshots/{_seg(name, 'snapshot_name')}/restore"), params={"auto_wake": str(auto_wake).lower()})
    def snapshot_delete(self, sandbox_id: str, name: str) -> dict[str, Any]: return self._ctrl_request("DELETE", _sbx_path(sandbox_id, f"snapshots/{_seg(name, 'snapshot_name')}"))
    def keychain_list(self, sandbox_id: str) -> dict[str, Any]: return self._data_request(sandbox_id, "GET", "keychain", idempotent=True)
    def keychain_get(self, sandbox_id: str, key: str, *, raw_ref: bool = False) -> dict[str, Any]:
        sub = _keychain_path(key)
        if raw_ref:
            return self._ctrl_request("GET", _sbx_path(sandbox_id, sub), params={"raw_ref": "true"})
        res = self._data_request(sandbox_id, "GET", sub, idempotent=True)
        if isinstance(res, dict) and res.get("source") == "vault" and not res.get("value"):
            return self._ctrl_request("GET", _sbx_path(sandbox_id, sub))
        return res
    def keychain_set(self, sandbox_id: str, key: str, value: str | None = None, *, vault_ref: str | None = None) -> dict[str, Any]:
        if (value is None) == (vault_ref is None):
            raise ValueError("keychain_set requires exactly one of value or vault_ref")
        sub = _keychain_path(key)
        if vault_ref is not None:
            res = self._ctrl_request("PUT", _sbx_path(sandbox_id, sub), json_body={"vault_ref": vault_ref})
            self._leases.invalidate(sandbox_id)
            return res
        return self._data_request(sandbox_id, "PUT", sub, json_body={"value": value}, idempotent=True)
    def keychain_delete(self, sandbox_id: str, key: str) -> dict[str, Any]:
        sub = _keychain_path(key)
        had_vault = bool((cached := self._leases.get(sandbox_id)) is not None and cached.has_vault_keychain)
        res = self._data_request(sandbox_id, "DELETE", sub, idempotent=True, vault_sensitive=True)
        if had_vault or ((after := self._leases.get(sandbox_id)) is not None and after.has_vault_keychain):
            self._leases.invalidate(sandbox_id)
        return res


class AsyncRSandboxClient(_BaseClient):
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
        super().__init__(base_url, api_token, timeout, direct_worker, ticket_ttl_secs, http_client, httpx.AsyncClient)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._http.aclose()

    async def __aenter__(self) -> AsyncRSandboxClient: return self
    async def __aexit__(self, *_exc: object) -> None: await self.aclose()

    async def _ctrl_request(
        self, method: str, path: str, *, json_body: Any = None, params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None, timeout: float | None = None,
    ) -> Any:
        kw = self._req_kwargs(_auth_headers(self.api_token, headers), json_body, params, timeout)
        try:
            resp = await self._http.request(method, f"{self.base_url}{path}", **kw)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller {method} {path}") from exc
        return _decode_response(resp)

    async def _get_or_mint_ticket(self, sandbox_id: str) -> LeaseTicket | None:
        _validate_path_segment(sandbox_id, "sandbox_id")
        async def _mint() -> LeaseTicket | None:
            try:
                return await self.mint_lease_ticket(sandbox_id, ttl_secs=self.ticket_ttl_secs)
            except RSandboxError as exc:
                if exc.status_code in (400, 409):
                    self._leases.mark_unreachable(sandbox_id, backoff_secs=_MINT_FAIL_BACKOFF_SECS)
                return None
            except httpx.HTTPError:
                return None
        return await self._leases.get_or_mint_async(sandbox_id, _mint)

    async def _data_request(
        self, sandbox_id: str, method: str, subpath: str, *, json_body: Any = None,
        params: dict[str, Any] | None = None, idempotent: bool = True, timeout: float | None = None,
        vault_sensitive: bool = False,
    ) -> Any:
        _validate_path_segment(sandbox_id, "sandbox_id")
        clean_sub = subpath.lstrip("/")
        if self.direct_worker and (ticket := await self._get_or_mint_ticket(sandbox_id)) is not None:
            if not (vault_sensitive and ticket.has_vault_keychain):
                kw = self._req_kwargs(self._direct_headers(ticket), json_body, params, timeout)
                try:
                    resp = await self._http.request(method, self._direct_url(ticket, clean_sub), **kw)
                    if resp.status_code < 400 or not _should_fallback_direct(resp, idempotent=idempotent):
                        return _decode_response(resp)
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    if not idempotent or isinstance(exc, httpx.TimeoutException):
                        raise _wrap_httpx_error(exc, f"Direct worker {method} {clean_sub}") from exc
        return await self._ctrl_request(method, _sbx_path(sandbox_id, clean_sub), json_body=json_body, params=params, timeout=timeout)

    async def _iter_ndjson_async(self, resp: httpx.Response, label: str) -> AsyncIterator[dict[str, Any]]:
        try:
            async with contextlib.aclosing(resp.aiter_lines()) as lines:
                async for line in lines:
                    if stripped := line.strip():
                        yield _parse_ndjson_line(stripped)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, label) from exc

    async def _data_stream(
        self, sandbox_id: str, subpath: str, *, json_body: Any, timeout: float | None = None,
        vault_sensitive: bool = False,
    ) -> AsyncIterator[dict[str, Any]]:
        _validate_path_segment(sandbox_id, "sandbox_id")
        clean_sub = subpath.lstrip("/")
        if self.direct_worker and (ticket := await self._get_or_mint_ticket(sandbox_id)) is not None:
            if not (vault_sensitive and ticket.has_vault_keychain):
                kw = self._req_kwargs(self._direct_headers(ticket, "application/x-ndjson"), json_body, timeout=timeout)
                ctx = self._http.stream("POST", self._direct_url(ticket, clean_sub), **kw)
                resp: httpx.Response | None = None
                try:
                    resp = await ctx.__aenter__()
                except (httpx.ConnectError, httpx.ConnectTimeout):
                    self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
                except httpx.HTTPError as exc:
                    self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                    raise _wrap_httpx_error(exc, f"Direct worker stream {clean_sub}") from exc
                if resp is not None:
                    fallback = False
                    try:
                        if resp.status_code >= 400:
                            try:
                                await resp.aread()
                            except httpx.HTTPError as exc:
                                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                                raise _wrap_httpx_error(exc, f"Direct worker stream {clean_sub}") from exc
                            if _should_fallback_direct(resp, idempotent=False):
                                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                                fallback = True
                            else:
                                _decode_response(resp)
                        else:
                            async with contextlib.aclosing(self._iter_ndjson_async(resp, f"Direct stream {clean_sub}")) as events:
                                async for ev in events:
                                    yield ev
                            return
                    finally:
                        await ctx.__aexit__(None, None, None)
                    if not fallback:
                        return
        kw = self._req_kwargs(_auth_headers(self.api_token, {"Accept": "application/x-ndjson"}), json_body, timeout=timeout)
        try:
            async with self._http.stream("POST", f"{self.base_url}{_sbx_path(sandbox_id, clean_sub)}", **kw) as resp:
                if resp.status_code >= 400:
                    await resp.aread()
                    _decode_response(resp)
                async with contextlib.aclosing(self._iter_ndjson_async(resp, f"Controller stream {clean_sub}")) as events:
                    async for ev in events:
                        yield ev
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, f"Controller stream {clean_sub}") from exc

    # ---------------- Cluster / Control Plane ----------------

    async def healthz(self) -> dict[str, Any]: return await self._ctrl_request("GET", "/v1/healthz")
    async def readyz(self) -> dict[str, Any]: return await self._ctrl_request("GET", "/v1/readyz")
    async def metrics(self) -> dict[str, Any]: return await self._ctrl_request("GET", "/v1/metrics")
    async def list_profiles(self) -> list[dict[str, Any]]: return await self._ctrl_request("GET", "/v1/profiles")
    async def upsert_profile(self, profile: dict[str, Any]) -> dict[str, Any]: return await self._ctrl_request("POST", "/v1/profiles", json_body=profile)
    async def list_types(self) -> list[dict[str, Any]]: return await self._ctrl_request("GET", "/v1/types")
    async def list_type_presets(self, profile: str | None = None) -> list[dict[str, Any]]: return await self._ctrl_request("GET", "/v1/types/presets", params={"profile": profile} if profile else None)
    async def upsert_type(self, sandbox_type: dict[str, Any]) -> dict[str, Any]: return await self._ctrl_request("POST", "/v1/types", json_body=sandbox_type)
    async def list_sandboxes(self) -> list[SandboxInfo]: return [SandboxInfo.from_dict(r) for r in await self._ctrl_request("GET", "/v1/sandboxes")]
    async def get_sandbox(self, sandbox_id: str) -> SandboxInfo: return SandboxInfo.from_dict(await self._ctrl_request("GET", _sbx_path(sandbox_id)))

    async def create_sandbox(
        self, *, profile: str | None = None, sandbox_type: str | None = None, name: str | None = None,
        env: dict[str, str] | None = None, mounts: list[dict[str, Any]] | None = None, idle_ttl_secs: int | None = None,
        auto_start: bool = True, require_linux_exec: bool = False, idempotency_key: str | None = None,
        auto_hibernate: bool = False, auto_destroy: bool = False,
    ):
        from .sandbox import AsyncSandbox
        payload = _compact({"auto_start": auto_start, "require_linux_exec": require_linux_exec, "profile": profile, "sandbox_type": sandbox_type, "name": name, "env": env or None, "mounts": mounts or None, "idle_ttl_secs": idle_ttl_secs})
        data = await self._ctrl_request("POST", "/v1/sandboxes", json_body=payload, headers={"Idempotency-Key": idempotency_key} if idempotency_key else None)
        return AsyncSandbox(self, SandboxInfo.from_dict(data), auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    async def sandbox(self, sandbox_id: str, *, auto_hibernate: bool = False, auto_destroy: bool = False):
        from .sandbox import AsyncSandbox
        return AsyncSandbox(self, await self.get_sandbox(sandbox_id), auto_hibernate=auto_hibernate, auto_destroy=auto_destroy)

    async def start_sandbox(self, sandbox_id: str, *, target_node: str | None = None, require_linux_exec: bool = False) -> SandboxInfo:
        _validate_path_segment(sandbox_id, "sandbox_id")
        self._leases.invalidate(sandbox_id)
        return SandboxInfo.from_dict(await self._ctrl_request("POST", _sbx_path(sandbox_id, "start"), json_body=_compact({"require_linux_exec": require_linux_exec, "target_node": target_node})))

    async def shutdown_sandbox(self, sandbox_id: str, *, mode: str = "hibernate", grace_ms: int = 5000, keep_remote: bool = False) -> dict[str, Any]:
        _validate_path_segment(sandbox_id, "sandbox_id")
        self._leases.invalidate(sandbox_id)
        return await self._ctrl_request("POST", _sbx_path(sandbox_id, "shutdown"), json_body={"mode": mode, "grace_ms": grace_ms, "keep_remote": keep_remote})

    async def delete_sandbox(self, sandbox_id: str, *, keep_remote: bool = False) -> dict[str, Any]:
        _validate_path_segment(sandbox_id, "sandbox_id")
        self._leases.invalidate(sandbox_id)
        return await self._ctrl_request("DELETE", _sbx_path(sandbox_id), params={"keep_remote": "true"} if keep_remote else None)

    async def fork_sandbox(
        self, sandbox_id: str, *, name: str | None = None, from_snapshot: str | None = None, profile: str | None = None,
        sandbox_type: str | None = None, start: bool = True, copy_keychain: bool = False, env: dict[str, str] | None = None,
        idle_ttl_secs: int | None = None, require_linux_exec: bool = False, idempotency_key: str | None = None,
    ):
        from .sandbox import AsyncSandbox
        payload = _compact({"start": start, "copy_keychain": copy_keychain, "require_linux_exec": require_linux_exec, "name": name, "from_snapshot": from_snapshot, "profile": profile, "sandbox_type": sandbox_type, "env": env or None, "idle_ttl_secs": idle_ttl_secs})
        data = await self._ctrl_request("POST", _sbx_path(sandbox_id, "fork"), json_body=payload, headers={"Idempotency-Key": idempotency_key} if idempotency_key else None)
        return AsyncSandbox(self, SandboxInfo.from_dict(data))

    async def checkpoint_sandbox(self, sandbox_id: str) -> dict[str, Any]: return await self._ctrl_request("POST", _sbx_path(sandbox_id, "checkpoint"))
    async def mint_lease_ticket(self, sandbox_id: str, *, ttl_secs: int = 60) -> LeaseTicket: return LeaseTicket.from_dict(await self._ctrl_request("POST", _sbx_path(sandbox_id, "lease-ticket"), json_body={"ttl_secs": ttl_secs}))

    # ---------------- Data Plane: Exec ----------------

    async def exec(
        self, sandbox_id: str, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None,
        stdin: str | None = None, timeout_ms: int | None = None, max_output_bytes: int | None = None,
        auto_wake: bool = True, keychain_keys: list[str] | None = None,
    ) -> ExecResult:
        payload = _exec_payload(command, workdir, env, stdin, timeout_ms, max_output_bytes, auto_wake, keychain_keys)
        return ExecResult.from_dict(await self._data_request(sandbox_id, "POST", "exec", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, timeout_ms), vault_sensitive=True))

    def exec_stream(
        self, sandbox_id: str, command: list[str], *, workdir: str = "/workspace", env: dict[str, str] | None = None,
        stdin: str | None = None, timeout_ms: int | None = None, max_output_bytes: int | None = None,
        auto_wake: bool = True, keychain_keys: list[str] | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        payload = _exec_payload(command, workdir, env, stdin, timeout_ms, max_output_bytes, auto_wake, keychain_keys)
        return self._data_stream(sandbox_id, "exec/stream", json_body=payload, timeout=_effective_timeout(self.timeout, timeout_ms), vault_sensitive=True)

    async def list_execs(self, sandbox_id: str) -> list[dict[str, Any]]: return await self._data_request(sandbox_id, "GET", "execs", idempotent=True)
    async def kill_exec(self, sandbox_id: str, exec_id: str) -> dict[str, Any]: return await self._data_request(sandbox_id, "POST", f"execs/{_seg(exec_id, 'exec_id')}/kill", idempotent=True)

    # ---------------- Data Plane: Workspace FS ----------------

    async def fs_read(self, sandbox_id: str, path: str, *, max_bytes: int = 4 * 1024 * 1024, auto_wake: bool = True) -> FsReadResult:
        return FsReadResult.from_dict(await self._data_request(sandbox_id, "POST", "fs/read", json_body={"path": path, "max_bytes": max_bytes, "auto_wake": auto_wake}, idempotent=True))

    async def fs_download(self, sandbox_id: str, path: str, *, auto_wake: bool = True) -> bytes:
        _validate_path_segment(sandbox_id, "sandbox_id")
        payload = {"path": path, "auto_wake": auto_wake}
        if self.direct_worker and (ticket := await self._get_or_mint_ticket(sandbox_id)) is not None:
            kw = self._req_kwargs(self._direct_headers(ticket, "application/octet-stream"), payload)
            try:
                resp = await self._http.request("POST", self._direct_url(ticket, "fs/download"), **kw)
                if resp.status_code < 400:
                    return resp.content
                if not _should_fallback_direct(resp, idempotent=True):
                    _decode_response(resp)
                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
            except (httpx.ConnectError, httpx.ConnectTimeout):
                self._leases.mark_unreachable(sandbox_id, expected_ticket=ticket.ticket)
            except httpx.HTTPError as exc:
                self._leases.invalidate(sandbox_id, expected_ticket=ticket.ticket)
                if isinstance(exc, httpx.TimeoutException):
                    raise _wrap_httpx_error(exc, "Direct worker POST fs/download") from exc
        kw = self._req_kwargs(_auth_headers(self.api_token, {"Accept": "application/octet-stream"}), payload)
        try:
            resp = await self._http.request("POST", f"{self.base_url}{_sbx_path(sandbox_id, 'fs/download')}", **kw)
        except httpx.HTTPError as exc:
            raise _wrap_httpx_error(exc, "Controller POST fs/download") from exc
        if resp.status_code >= 400:
            _decode_response(resp)
        return resp.content

    async def fs_write(
        self, sandbox_id: str, path: str, content: str, *, encoding: str = "utf-8",
        append: bool = False, create_new: bool = False, auto_wake: bool = True,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"path": path, "content": content, "encoding": encoding, "append": append, "auto_wake": auto_wake}
        if create_new:
            body["create_new"] = True
        return await self._data_request(sandbox_id, "POST", "fs/write", json_body=body, idempotent=(not append and not create_new))

    async def fs_write_bytes(
        self, sandbox_id: str, path: str, data: bytes, *, append: bool = False,
        create_new: bool = False, auto_wake: bool = True,
    ) -> dict[str, Any]:
        return await self.fs_write(sandbox_id, path, base64.b64encode(data).decode("ascii"), encoding="base64", append=append, create_new=create_new, auto_wake=auto_wake)

    async def fs_patch(self, sandbox_id: str, path: str, *, edits: list[dict[str, Any]] | None = None, diff: str | None = None, dry_run: bool = False, auto_wake: bool = True) -> FsPatchResult:
        return FsPatchResult.from_dict(await self._data_request(sandbox_id, "POST", "fs/patch", json_body=_patch_payload(path, edits, diff, dry_run, auto_wake), idempotent=dry_run))

    async def fs_glob(self, sandbox_id: str, pattern: str, *, base_path: str | None = None, include_dirs: bool = False, max_results: int = 500, auto_wake: bool = True) -> FsGlobResult:
        return FsGlobResult.from_dict(await self._data_request(sandbox_id, "POST", "fs/glob", json_body=_compact({"pattern": pattern, "include_dirs": include_dirs, "max_results": max_results, "auto_wake": auto_wake, "base_path": base_path}), idempotent=True))

    async def fs_grep(
        self, sandbox_id: str, pattern: str, *, fixed_strings: bool = False, case_insensitive: bool = False,
        base_path: str | None = None, glob: str | None = None, context_before: int = 0, context_after: int = 0,
        max_matches: int = 100, max_file_bytes: int = 2 * 1024 * 1024, auto_wake: bool = True,
    ) -> FsGrepResult:
        payload = _compact({"pattern": pattern, "fixed_strings": fixed_strings, "case_insensitive": case_insensitive, "context_before": context_before, "context_after": context_after, "max_matches": max_matches, "max_file_bytes": max_file_bytes, "auto_wake": auto_wake, "base_path": base_path, "glob": glob})
        return FsGrepResult.from_dict(await self._data_request(sandbox_id, "POST", "fs/grep", json_body=payload, idempotent=True))

    async def fs_list(self, sandbox_id: str, path: str = "/workspace", *, auto_wake: bool = True) -> list[dict[str, Any]]: return await self._data_request(sandbox_id, "POST", "fs/list", json_body={"path": path, "auto_wake": auto_wake}, idempotent=True)
    async def fs_mkdir(self, sandbox_id: str, path: str, *, auto_wake: bool = True) -> dict[str, Any]: return await self._data_request(sandbox_id, "POST", "fs/mkdir", json_body={"path": path, "auto_wake": auto_wake}, idempotent=True)
    async def fs_delete(self, sandbox_id: str, path: str, *, recursive: bool = False, auto_wake: bool = True) -> dict[str, Any]: return await self._data_request(sandbox_id, "POST", "fs/delete", json_body={"path": path, "recursive": recursive, "auto_wake": auto_wake}, idempotent=False)

    # ---------------- Data Plane: Built-in SQLite ----------------

    async def db_query(self, sandbox_id: str, sql: str, *, params: Any = None, db_path: str = "/workspace/data.db", max_rows: int = 500, timeout_ms: int | None = None, auto_wake: bool = True) -> dict[str, Any]:
        payload = {"db_path": db_path, "sql": sql, "params": params, "max_rows": max_rows, "auto_wake": auto_wake, **_compact({"timeout_ms": timeout_ms})}
        return await self._data_request(sandbox_id, "POST", "db/query", json_body=payload, idempotent=True, timeout=_effective_timeout(self.timeout, timeout_ms))

    async def db_exec(self, sandbox_id: str, sql: str | None = None, *, params: Any = None, statements: list[dict[str, Any]] | None = None, db_path: str = "/workspace/data.db", timeout_ms: int | None = None, auto_wake: bool = True) -> dict[str, Any]:
        payload = {"db_path": db_path, "params": params, "statements": statements or [], "auto_wake": auto_wake, **_compact({"sql": sql, "timeout_ms": timeout_ms})}
        return await self._data_request(sandbox_id, "POST", "db/exec", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, timeout_ms))

    async def db_schema(self, sandbox_id: str, *, db_path: str = "/workspace/data.db", auto_wake: bool = True) -> dict[str, Any]: return await self._data_request(sandbox_id, "POST", "db/schema", json_body={"db_path": db_path, "auto_wake": auto_wake}, idempotent=True)

    # ---------------- Data Plane: Persistent Sessions ----------------

    async def session_create(
        self, sandbox_id: str, *, kind: str = "shell", workdir: str = "/workspace",
        env: dict[str, str] | None = None, keychain_keys: list[str] | None = None,
        idle_timeout_secs: int | None = None, auto_wake: bool = True,
    ) -> SessionInfo:
        payload = _compact({
            "kind": kind, "workdir": workdir, "env": env or {}, "auto_wake": auto_wake,
            "idle_timeout_secs": idle_timeout_secs, "keychain_keys": _validate_keychain_keys(keychain_keys),
        })
        return SessionInfo.from_dict(await self._data_request(sandbox_id, "POST", "sessions", json_body=payload, idempotent=False, vault_sensitive=True))

    async def session_list(self, sandbox_id: str) -> list[SessionInfo]: return [SessionInfo.from_dict(r) for r in _unwrap_list_field(await self._data_request(sandbox_id, "GET", "sessions", idempotent=True), "sessions")]

    async def session_exec(self, sandbox_id: str, session_id: str, code: str, *, timeout_ms: int | None = None, max_output_bytes: int | None = None, auto_attach_images: bool = False, auto_wake: bool = True) -> SessionExecResult:
        payload = _session_exec_payload(code, timeout_ms, max_output_bytes, auto_attach_images, auto_wake)
        return SessionExecResult.from_dict(await self._data_request(sandbox_id, "POST", f"sessions/{_seg(session_id, 'session_id')}/exec", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, timeout_ms)))

    def session_exec_stream(self, sandbox_id: str, session_id: str, code: str, *, timeout_ms: int | None = None, max_output_bytes: int | None = None, auto_attach_images: bool = False, auto_wake: bool = True) -> AsyncIterator[dict[str, Any]]:
        payload = _session_exec_payload(code, timeout_ms, max_output_bytes, auto_attach_images, auto_wake)
        return self._data_stream(sandbox_id, f"sessions/{_seg(session_id, 'session_id')}/exec/stream", json_body=payload, timeout=_effective_timeout(self.timeout, timeout_ms))

    async def session_interrupt(self, sandbox_id: str, session_id: str) -> dict[str, Any]: return await self._data_request(sandbox_id, "POST", f"sessions/{_seg(session_id, 'session_id')}/interrupt", idempotent=True)
    async def session_close(self, sandbox_id: str, session_id: str) -> dict[str, Any]: return await self._data_request(sandbox_id, "DELETE", f"sessions/{_seg(session_id, 'session_id')}", idempotent=True)

    # ---------------- Data Plane: Managed Background Services ----------------

    async def service_start(
        self, sandbox_id: str, name: str, command: list[str], *, workdir: str = "/workspace",
        env: dict[str, str] | None = None, keychain_keys: list[str] | None = None,
        ready_regex: str | None = None, wait_ready_ms: int | None = None, auto_wake: bool = True,
    ) -> ServiceInfo:
        _validate_path_segment(name, "service_name")
        payload = _compact({
            "name": name, "command": command, "workdir": workdir, "env": env or {}, "auto_wake": auto_wake,
            "ready_regex": ready_regex, "wait_ready_ms": wait_ready_ms, "keychain_keys": _validate_keychain_keys(keychain_keys),
        })
        return ServiceInfo.from_dict(await self._data_request(sandbox_id, "POST", "services", json_body=payload, idempotent=False, timeout=_effective_timeout(self.timeout, wait_ready_ms), vault_sensitive=True))

    async def service_list(self, sandbox_id: str) -> list[ServiceInfo]: return [ServiceInfo.from_dict(r) for r in _unwrap_list_field(await self._data_request(sandbox_id, "GET", "services", idempotent=True), "services")]

    async def service_logs(self, sandbox_id: str, name: str, *, tail: int | None = None, since_seq: int | None = None, auto_wake: bool = True) -> ServiceLogsResult:
        params = _compact({"auto_wake": str(auto_wake).lower(), "tail": tail, "since_seq": since_seq})
        return ServiceLogsResult.from_dict(await self._data_request(sandbox_id, "GET", f"services/{_seg(name, 'service_name')}/logs", params=params, idempotent=True))

    async def service_stop(self, sandbox_id: str, name: str) -> dict[str, Any]: return await self._data_request(sandbox_id, "DELETE", f"services/{_seg(name, 'service_name')}", idempotent=True)

    # ---------------- Snapshots & Keychain ----------------

    async def snapshot_list(self, sandbox_id: str) -> dict[str, Any]: return await self._ctrl_request("GET", _sbx_path(sandbox_id, "snapshots"))
    async def snapshot_create(self, sandbox_id: str, name: str, *, auto_wake: bool = True) -> dict[str, Any]:
        _validate_path_segment(name, "snapshot_name")
        return await self._ctrl_request("POST", _sbx_path(sandbox_id, "snapshots"), json_body={"name": name, "auto_wake": auto_wake})
    async def snapshot_restore(self, sandbox_id: str, name: str, *, auto_wake: bool = True) -> dict[str, Any]: return await self._ctrl_request("POST", _sbx_path(sandbox_id, f"snapshots/{_seg(name, 'snapshot_name')}/restore"), params={"auto_wake": str(auto_wake).lower()})
    async def snapshot_delete(self, sandbox_id: str, name: str) -> dict[str, Any]: return await self._ctrl_request("DELETE", _sbx_path(sandbox_id, f"snapshots/{_seg(name, 'snapshot_name')}"))
    async def keychain_list(self, sandbox_id: str) -> dict[str, Any]: return await self._data_request(sandbox_id, "GET", "keychain", idempotent=True)
    async def keychain_get(self, sandbox_id: str, key: str, *, raw_ref: bool = False) -> dict[str, Any]:
        sub = _keychain_path(key)
        if raw_ref:
            return await self._ctrl_request("GET", _sbx_path(sandbox_id, sub), params={"raw_ref": "true"})
        res = await self._data_request(sandbox_id, "GET", sub, idempotent=True)
        if isinstance(res, dict) and res.get("source") == "vault" and not res.get("value"):
            return await self._ctrl_request("GET", _sbx_path(sandbox_id, sub))
        return res
    async def keychain_set(self, sandbox_id: str, key: str, value: str | None = None, *, vault_ref: str | None = None) -> dict[str, Any]:
        if (value is None) == (vault_ref is None):
            raise ValueError("keychain_set requires exactly one of value or vault_ref")
        sub = _keychain_path(key)
        if vault_ref is not None:
            res = await self._ctrl_request("PUT", _sbx_path(sandbox_id, sub), json_body={"vault_ref": vault_ref})
            self._leases.invalidate(sandbox_id)
            return res
        return await self._data_request(sandbox_id, "PUT", sub, json_body={"value": value}, idempotent=True)
    async def keychain_delete(self, sandbox_id: str, key: str) -> dict[str, Any]:
        sub = _keychain_path(key)
        had_vault = bool((cached := self._leases.get(sandbox_id)) is not None and cached.has_vault_keychain)
        res = await self._data_request(sandbox_id, "DELETE", sub, idempotent=True, vault_sensitive=True)
        if had_vault or ((after := self._leases.get(sandbox_id)) is not None and after.has_vault_keychain):
            self._leases.invalidate(sandbox_id)
        return res
