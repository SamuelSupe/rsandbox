from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from rsandbox import AsyncRSandboxClient, RSandboxClient
from rsandbox.adapters import build_anthropic_tools, build_langgraph_tools, build_openai_tools
from rsandbox.lease import LeaseTicketCache
from rsandbox.models import LeaseTicket


def test_lease_ticket_cache_pre_expiry_margin() -> None:
    cache = LeaseTicketCache(refresh_margin_secs=15.0)
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    valid_ticket = LeaseTicket(
        sandbox_id="sbx-1",
        node_id="node-1",
        lease_epoch=1,
        worker_direct_url="http://worker-1:9000",
        ticket="tok-valid",
        expires_at=(now + timedelta(seconds=60)).isoformat(),
    )
    cache.put("sbx-1", valid_ticket)
    assert cache.get("sbx-1", now=now.timestamp()) is not None
    # Within 15s of expiry -> proactively expired to trigger refresh
    assert cache.get("sbx-1", now=(now + timedelta(seconds=46)).timestamp()) is None


def test_direct_worker_1hop_and_409_lease_fenced_fallback() -> None:
    calls: list[tuple[str, str, str | None]] = []
    fenced_once = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fenced_once
        url = str(request.url)
        calls.append((request.method, url, request.headers.get("X-Lease-Ticket")))

        if url.endswith("/v1/sandboxes/sbx-1"):
            return httpx.Response(
                200,
                json={"id": "sbx-1", "profile": "p1", "state": "running", "encrypted": False},
            )
        if url.endswith("/v1/sandboxes/sbx-1/lease-ticket"):
            exp = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
            return httpx.Response(
                200,
                json={
                    "sandbox_id": "sbx-1",
                    "node_id": "node-a",
                    "lease_epoch": 2,
                    "worker_direct_url": "http://worker-direct.local:9100",
                    "ticket": "signed-ticket-1",
                    "expires_at": exp,
                },
            )
        if url == "http://worker-direct.local:9100/worker/v1/sandboxes/sbx-1/fs/read":
            assert request.headers.get("X-Lease-Ticket") == "signed-ticket-1"
            if not fenced_once:
                fenced_once = True
                return httpx.Response(
                    409,
                    json={"error": {"code": "LEASE_FENCED", "message": "stale epoch"}},
                )
            return httpx.Response(
                200,
                json={
                    "path": "/workspace/a.txt",
                    "size_bytes": 5,
                    "truncated": False,
                    "encoding": "utf-8",
                    "content": "hello",
                    "mime_type": "text/plain",
                },
            )
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/read":
            return httpx.Response(
                200,
                json={
                    "path": "/workspace/a.txt",
                    "size_bytes": 8,
                    "truncated": False,
                    "encoding": "utf-8",
                    "content": "fallback",
                    "mime_type": "text/plain",
                },
            )
        raise AssertionError(f"unexpected request: {request.method} {url}")

    transport = httpx.MockTransport(handler)
    http_client = httpx.Client(transport=transport)
    with RSandboxClient(
        "http://ctrl.local:8080", api_token="tok", direct_worker=True, http_client=http_client
    ) as client:
        # 1st call mints ticket -> direct worker returns 409 LEASE_FENCED -> invalidates & falls back to controller
        r1 = client.fs_read("sbx-1", "/workspace/a.txt")
        assert r1.content == "fallback"
        # 2nd call re-mints ticket -> succeeds on direct worker in 1 hop
        r2 = client.fs_read("sbx-1", "/workspace/a.txt")
        assert r2.content == "hello"
        # 3rd call reuses cached ticket (no extra lease-ticket call!)
        r3 = client.fs_read("sbx-1", "/workspace/a.txt")
        assert r3.content == "hello"

    mint_calls = [c for c in calls if c[1].endswith("/lease-ticket")]
    assert len(mint_calls) == 2


@pytest.mark.asyncio
async def test_async_ndjson_exec_stream_and_adapters() -> None:
    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
    png_b64 = base64.b64encode(png_bytes).decode("ascii")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/v1/sandboxes/sbx-2"):
            return httpx.Response(
                200,
                json={"id": "sbx-2", "profile": "p1", "state": "running", "encrypted": False},
            )
        if url.endswith("/v1/sandboxes/sbx-2/exec/stream"):
            ndjson = "\n".join(
                [
                    json.dumps({"event": "started", "exec_id": "ex-1", "sandbox_id": "sbx-2", "node_id": "n1", "lease_epoch": 1}),
                    json.dumps({"event": "stdout", "data": "line1\n"}),
                    json.dumps({"event": "exit", "exec_id": "ex-1", "exit_code": 0, "timed_out": False, "duration_ms": 12}),
                ]
            )
            return httpx.Response(200, content=ndjson.encode("utf-8"), headers={"Content-Type": "application/x-ndjson"})
        if url.endswith("/v1/sandboxes/sbx-2/fs/read"):
            return httpx.Response(
                200,
                json={
                    "path": "/workspace/plot.png",
                    "size_bytes": len(png_bytes),
                    "truncated": False,
                    "encoding": "base64",
                    "content": png_b64,
                    "mime_type": "image/png",
                },
            )
        raise AssertionError(f"unexpected request: {request.method} {url}")

    async with AsyncRSandboxClient(
        "http://ctrl.local:8080",
        direct_worker=False,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    ) as aclient:
        events = [ev async for ev in aclient.exec_stream("sbx-2", ["/bin/echo", "line1"])]
        assert [e["event"] for e in events] == ["started", "stdout", "exit"]

    with RSandboxClient(
        "http://ctrl.local:8080",
        direct_worker=False,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    ) as sclient:
        sbx = sclient.sandbox("sbx-2")
        anthropic_kit = build_anthropic_tools(sbx, include_shell=True, include_sqlite=True)
        res = anthropic_kit.execute_tool_use(
            {"id": "tu_1", "name": "fs_read", "input": {"path": "/workspace/plot.png"}}
        )
        assert res["type"] == "tool_result"
        assert res["is_error"] is False
        assert isinstance(res["content"], list)
        assert res["content"][1]["type"] == "image"
        assert res["content"][1]["source"]["media_type"] == "image/png"
        assert res["content"][1]["source"]["data"] == png_b64

        openai_kit = build_openai_tools(sbx)
        assert any(t["function"]["name"] == "fs_patch" for t in openai_kit.tools)

        lg_tools = build_langgraph_tools(sbx)
        assert len(lg_tools) >= 6


def test_session_service_list_unwrap_fs_read_size_and_slots_adapter() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/v1/sandboxes/sbx-3"):
            return httpx.Response(
                200,
                json={"id": "sbx-3", "profile": "p1", "state": "running", "encrypted": False},
            )
        if url.endswith("/v1/sandboxes/sbx-3/sessions"):
            return httpx.Response(
                200,
                json={
                    "sessions": [
                        {
                            "session_id": "sess-1",
                            "sandbox_id": "sbx-3",
                            "kind": "shell",
                            "status": "running",
                            "cwd": "/workspace",
                            "exec_count": 1,
                            "idle_timeout_secs": 900,
                            "created_at": "2026-12-06T00:00:00Z",
                            "last_active_at": "2026-12-06T00:00:01Z",
                        }
                    ]
                },
            )
        if url.endswith("/v1/sandboxes/sbx-3/services"):
            return httpx.Response(
                200,
                json={
                    "services": [
                        {
                            "name": "web",
                            "sandbox_id": "sbx-3",
                            "command": ["/bin/sh"],
                            "workdir": "/workspace",
                            "status": "ready",
                            "started_at": "2026-12-06T00:00:00Z",
                            "updated_at": "2026-12-06T00:00:01Z",
                            "log_lines": 2,
                            "log_bytes": 40,
                            "ready_matched": True,
                        }
                    ]
                },
            )
        if url.endswith("/v1/sandboxes/sbx-3/fs/read"):
            return httpx.Response(
                200,
                json={
                    "path": "/workspace/note.txt",
                    "size": 11,
                    "truncated": False,
                    "encoding": "utf-8",
                    "content": "hello world",
                },
            )
        raise AssertionError(f"unexpected request: {request.method} {url}")

    with RSandboxClient(
        "http://ctrl.local:8080",
        direct_worker=False,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    ) as client:
        sbx = client.sandbox("sbx-3")
        sessions = sbx.sessions.list()
        assert len(sessions) == 1 and sessions[0].session_id == "sess-1"
        services = sbx.services.list()
        assert len(services) == 1 and services[0].name == "web"
        rd = sbx.fs.read("/workspace/note.txt")
        assert rd.size_bytes == 11

        oai = build_openai_tools(sbx, include_services=True, include_shell=False, include_sqlite=False)
        svc_json = oai.execute_tool_call("service_manage", '{"action": "list"}')
        parsed = json.loads(svc_json)
        assert isinstance(parsed, list) and parsed[0]["name"] == "web"
        # Malformed JSON args return clean JSON error instead of raising
        bad = json.loads(oai.execute_tool_call("fs_read", "{bad json"))
        assert "error" in bad


def test_lease_nanosecond_timestamp_monotonic_epoch_and_non_idempotent_safety() -> None:
    from rsandbox.errors import ConflictError, ServerError

    cache = LeaseTicketCache(refresh_margin_secs=15.0)
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    # 9-digit nanosecond RFC 3339 timestamp (as emitted by Rust chrono::DateTime::to_rfc3339)
    t_epoch2 = LeaseTicket(
        sandbox_id="sbx-ns",
        node_id="n1",
        lease_epoch=2,
        worker_direct_url="http://w:9000",
        ticket="tok-2",
        expires_at="2026-12-06T12:01:00.123456789Z",
    )
    t_epoch1 = LeaseTicket(
        sandbox_id="sbx-ns",
        node_id="n1",
        lease_epoch=1,
        worker_direct_url="http://w:9000",
        ticket="tok-1",
        expires_at="2026-12-06T12:02:00.000000000Z",
    )
    cache.put("sbx-ns", t_epoch2, now=now.timestamp())
    # Stale epoch 1 must not overwrite epoch 2
    cache.put("sbx-ns", t_epoch1, now=now.timestamp())
    assert cache.get("sbx-ns", now=now.timestamp()).ticket == "tok-2"  # type: ignore[union-attr]
    # Compare-and-delete with stale ticket must not evict tok-2
    cache.invalidate("sbx-ns", expected_ticket="tok-1")
    assert cache.get("sbx-ns", now=now.timestamp()) is not None

    # Business 409 CONFLICT and 502 OUTCOME_UNKNOWN on non-idempotent exec must NOT fall back
    ctrl_exec_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ctrl_exec_hits
        url = str(request.url)
        if url.endswith("/lease-ticket"):
            exp = (datetime.now(timezone.utc) + timedelta(seconds=60)).isoformat()
            return httpx.Response(
                200,
                json={
                    "sandbox_id": "sbx-ni",
                    "node_id": "n1",
                    "lease_epoch": 1,
                    "worker_direct_url": "http://w.local:9100",
                    "ticket": "t-ni",
                    "expires_at": exp,
                },
            )
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-ni/fs/patch":
            return httpx.Response(
                409, json={"error": {"code": "CONFLICT", "message": "old_string not found"}}
            )
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-ni/exec":
            return httpx.Response(
                502, json={"error": {"code": "OUTCOME_UNKNOWN", "message": "worker crashed"}}
            )
        if url.startswith("http://ctrl.local:8080/v1/sandboxes/sbx-ni/"):
            ctrl_exec_hits += 1
            return httpx.Response(200, json={})
        raise AssertionError(f"unexpected: {url}")

    with RSandboxClient(
        "http://ctrl.local:8080",
        direct_worker=True,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    ) as client:
        with pytest.raises(ConflictError):
            client.fs_patch("sbx-ni", "/workspace/a.txt", edits=[{"old_string": "x", "new_string": "y"}])
        with pytest.raises(ServerError):
            client.exec("sbx-ni", ["/bin/true"])
    assert ctrl_exec_hits == 0
