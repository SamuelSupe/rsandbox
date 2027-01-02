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


@pytest.mark.asyncio
async def test_property_keychain_key_path_encoding_no_double_slashes() -> None:
    import random
    from urllib.parse import quote

    rng = random.Random(0x5EED2026)
    valid_alphabet = list("abcXYZ019-_.:")
    captured: list[tuple[str, bytes, bytes, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.method, request.url.raw_path, request.url.query, request.url.fragment))
        return httpx.Response(200, json={"ok": True})

    # 150 deterministic seeded valid cases with 0..4 leading slashes, 1..4 nested segments
    cases: list[tuple[str, list[str], str]] = [
        ("/secret", ["secret"], "get"),
        ("/////a/b/c", ["a", "b", "c"], "set"),
        ("/prod/db_password/v1:primary", ["prod", "db_password", "v1:primary"], "delete"),
        ("plain_key", ["plain_key"], "get"),
        ("ns/api-key.v2", ["ns", "api-key.v2"], "set"),
    ]
    ops = ("get", "set", "delete")
    while len(cases) < 150:
        lead = "/" * rng.randint(0, 4)
        n_segs = rng.randint(1, 4)
        segs: list[str] = []
        for _ in range(n_segs):
            length = rng.randint(1, 10)
            seg = "".join(rng.choice(valid_alphabet) for _ in range(length))
            while ".." in seg or seg == ".":
                seg = seg.replace("..", "_").replace(".", "a")
            segs.append(seg)
        sep_join = "/".join(segs)
        if len(sep_join) > 128:
            continue
        cases.append((f"{lead}{sep_join}", segs, rng.choice(ops)))

    with RSandboxClient(
        "http://ctrl.local:8080",
        direct_worker=False,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    ) as client:
        for idx, (raw_key, expected_segs, op) in enumerate(cases):
            captured.clear()
            if op == "get":
                client.keychain_get("sbx-kc", raw_key)
                expected_method = "GET"
            elif op == "set":
                client.keychain_set("sbx-kc", raw_key, "val")
                expected_method = "PUT"
            else:
                client.keychain_delete("sbx-kc", raw_key)
                expected_method = "DELETE"
            assert len(captured) == 1
            method, raw_path_bytes, query, fragment = captured[0]
            raw_path = raw_path_bytes.decode("ascii")
            assert method == expected_method, f"case {idx}: wrong method"
            assert "//" not in raw_path, f"case {idx} ({raw_key!r}): double slash in {raw_path!r}"
            assert query == b"", f"case {idx} ({raw_key!r}): unencoded '?' leaked into query {query!r}"
            assert fragment == "", f"case {idx} ({raw_key!r}): unencoded '#' leaked into fragment {fragment!r}"
            expected_suffix = "/".join(quote(s, safe="") for s in expected_segs)
            assert raw_path == f"/v1/sandboxes/sbx-kc/keychain/{expected_suffix}", (
                f"case {idx} ({raw_key!r}): got {raw_path!r}, expected suffix {expected_suffix!r}"
            )

    # Also verify AsyncRSandboxClient across get/set/delete with leading slashes and colons
    async with AsyncRSandboxClient(
        "http://ctrl.local:8080",
        direct_worker=False,
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    ) as aclient:
        for raw_key, expected_segs, op in cases[:30]:
            captured.clear()
            if op == "get":
                await aclient.keychain_get("sbx-kc", raw_key)
            elif op == "set":
                await aclient.keychain_set("sbx-kc", raw_key, "val")
            else:
                await aclient.keychain_delete("sbx-kc", raw_key)
            raw_path = captured[0][1].decode("ascii")
            assert "//" not in raw_path
            expected_suffix = "/".join(quote(s, safe="") for s in expected_segs)
            assert raw_path == f"/v1/sandboxes/sbx-kc/keychain/{expected_suffix}"


@pytest.mark.asyncio
async def test_models_from_dict_and_async_sandbox_handle_delegation() -> None:
    from rsandbox.models import (
        FsGlobResult, FsGrepResult, FsReadResult, SandboxInfo, ServiceLogsResult, SessionExecResult,
    )

    # FsReadResult size_bytes=0 must not be overwritten by fallback size
    r0 = FsReadResult.from_dict({"path": "/workspace/empty", "size_bytes": 0, "size": 99, "content": ""})
    assert r0.size_bytes == 0
    r_fb = FsReadResult.from_dict({"path": "/workspace/a", "size": 42, "content": "x"})
    assert r_fb.size_bytes == 42
    assert not hasattr(r_fb, "__dict__")  # slots preserved through _Model

    lt = LeaseTicket.from_dict({
        "sandbox_id": "s1", "node_id": "n1", "lease_epoch": 1,
        "worker_direct_url": "http://w:9000///", "ticket": "t", "expires_at": "2026-12-08T00:00:00Z",
    })
    assert lt.worker_direct_url == "http://w:9000"

    info = SandboxInfo.from_dict({"id": "sbx-m", "extra_field": 123})
    assert info.raw["extra_field"] == 123
    assert FsGlobResult.from_dict({"entries": [{"path": "/workspace/a.py"}]}).entries[0].kind == "file"
    assert FsGrepResult.from_dict({"matches": [{"path": "/a", "line": 3}]}).matches[0].column == 1
    assert ServiceLogsResult.from_dict({"name": "s", "sandbox_id": "x", "status": "ready", "entries": [{"seq": 1}]}).entries[0].stream == "stdout"
    se = SessionExecResult.from_dict({"session_id": "s1", "sandbox_id": "x", "attached_images": [{"path": "/p.png", "mime_type": "image/png", "data_base64": "AQID"}]})
    assert se.attached_images[0].as_bytes() == b"\x01\x02\x03"

    # AsyncSandbox pure-forwarding + specialized methods (read_bytes, sessions.create, refresh, aenter/aexit)
    closed: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.method == "GET" and url.endswith("/v1/sandboxes/sbx-a"):
            return httpx.Response(200, json={"id": "sbx-a", "profile": "p1", "state": "running", "encrypted": False})
        if request.method == "POST" and url.endswith("/v1/sandboxes/sbx-a/fs/read"):
            return httpx.Response(200, json={"path": "/workspace/b", "size_bytes": 3, "truncated": False, "encoding": "base64", "content": base64.b64encode(b"abc").decode()})
        if request.method == "POST" and url.endswith("/v1/sandboxes/sbx-a/sessions"):
            return httpx.Response(200, json={"session_id": "sess-a", "sandbox_id": "sbx-a", "kind": "shell", "status": "running"})
        if request.method == "DELETE" and url.endswith("/v1/sandboxes/sbx-a/sessions/sess-a"):
            closed.append("sess-a")
            return httpx.Response(200, json={"closed": True})
        if request.method == "DELETE" and url.endswith("/v1/sandboxes/sbx-a"):
            closed.append("sbx-a")
            return httpx.Response(200, json={"deleted": True})
        raise AssertionError(f"unexpected: {request.method} {url}")

    async with AsyncRSandboxClient(
        "http://ctrl.local:8080", direct_worker=False, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as aclient:
        async with await aclient.sandbox("sbx-a", auto_destroy=True) as sbx:
            assert await sbx.fs.read_bytes("/workspace/b") == b"abc"
            assert (await sbx.refresh()).id == "sbx-a"
            async with await sbx.sessions.create(kind="shell") as sess:
                assert sess.session_id == "sess-a"
    assert closed == ["sess-a", "sbx-a"]


@pytest.mark.asyncio
async def test_vault_keychain_set_and_get_routing() -> None:
    calls: list[tuple[str, str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode()) if request.content else None
        calls.append((request.method, url, body))
        if url.endswith("/lease-ticket"):
            return httpx.Response(200, json={
                "sandbox_id": "sbx-v", "node_id": "n1", "lease_epoch": 1,
                "worker_direct_url": "http://worker.local:9100", "ticket": "tk-v",
                "expires_at": "2099-01-01T00:00:00Z",
            })
        if request.method == "PUT" and url == "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/tok":
            return httpx.Response(200, json={"key": "app/tok", "source": "vault"})
        if request.method == "GET" and url == "http://worker.local:9100/worker/v1/sandboxes/sbx-v/keychain/app/tok":
            return httpx.Response(200, json={"key": "app/tok", "value": "", "source": "vault", "vault_ref": "vault://secret/app#tok"})
        if request.method == "GET" and url == "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/tok":
            return httpx.Response(200, json={"key": "app/tok", "value": "live-val", "source": "vault", "vault_ref": "vault://secret/app#tok"})
        if request.method == "GET" and url == "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/tok?raw_ref=true":
            return httpx.Response(200, json={"key": "app/tok", "value": "", "source": "vault", "vault_ref": "vault://secret/app#tok"})
        raise AssertionError(f"unexpected: {request.method} {url}")

    with RSandboxClient(
        "http://ctrl.local:8080", direct_worker=True, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as client:
        client.keychain_set("sbx-v", "app/tok", vault_ref="vault://secret/app#tok")
        res = client.keychain_get("sbx-v", "app/tok")
        assert res["value"] == "live-val"
        raw = client.keychain_get("sbx-v", "app/tok", raw_ref=True)
        assert raw["vault_ref"] == "vault://secret/app#tok"
        with pytest.raises(ValueError):
            client.keychain_set("sbx-v", "app/tok", "lit", vault_ref="vault://secret/app#tok")

    assert calls[0] == ("PUT", "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/tok", {"vault_ref": "vault://secret/app#tok"})

    async with AsyncRSandboxClient(
        "http://ctrl.local:8080", direct_worker=True, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as aclient:
        await aclient.keychain_set("sbx-v", "app/tok", vault_ref="vault://secret/app#tok")
        assert (await aclient.keychain_get("sbx-v", "app/tok"))["value"] == "live-val"
        assert (await aclient.keychain_get("sbx-v", "app/tok", raw_ref=True))["vault_ref"] == "vault://secret/app#tok"


def test_lease_ticket_cache_striped_locks_bounded() -> None:
    import concurrent.futures
    from datetime import datetime, timedelta, timezone
    from rsandbox.lease import LeaseTicketCache
    from rsandbox.models import LeaseTicket

    cache = LeaseTicketCache()
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()

    # Minting across 2,000 distinct sandbox IDs must NOT grow an unbounded per-sandbox lock dict.
    for i in range(2_000):
        sid = f"sbx-ephemeral-{i}"
        ticket = LeaseTicket(
            sandbox_id=sid,
            node_id="node-1",
            worker_direct_url="http://127.0.0.1:9001",
            ticket=f"tok-{i}",
            lease_epoch=1,
            expires_at=expires,
        )
        got = cache.get_or_mint_sync(sid, lambda t=ticket: t)
        assert got is not None and got.ticket == f"tok-{i}"
        cache.invalidate(sid)

    assert len(cache._sync_lock_stripes) == 64
    assert not hasattr(cache, "_sync_locks")

    # Concurrent minting for the same sandbox ID must remain singleflight.
    calls = 0
    calls_lock = __import__("threading").Lock()

    def slow_mint() -> LeaseTicket:
        nonlocal calls
        __import__("time").sleep(0.05)
        with calls_lock:
            calls += 1
        return LeaseTicket(
            sandbox_id="sbx-race",
            node_id="node-1",
            worker_direct_url="http://127.0.0.1:9001",
            ticket="tok-race",
            lease_epoch=2,
            expires_at=expires,
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(cache.get_or_mint_sync, "sbx-race", slow_mint) for _ in range(8)]
        results = [f.result() for f in futs]
    assert calls == 1
    assert all(r is not None and r.ticket == "tok-race" for r in results)


@pytest.mark.asyncio
async def test_or01_path_segment_keychain_validation_and_narrow_403_fallback() -> None:
    from rsandbox.errors import ForbiddenError

    http_calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        http_calls.append((request.method, url))
        if url.endswith("/v1/sandboxes/sbx-1"):
            return httpx.Response(200, json={"id": "sbx-1", "profile": "p1", "state": "running", "encrypted": False})
        if url.endswith("/lease-ticket"):
            return httpx.Response(200, json={
                "sandbox_id": "sbx-1", "node_id": "node-1", "lease_epoch": 1,
                "worker_direct_url": "http://worker.local:9100", "ticket": "tk-1",
                "expires_at": "2099-01-01T00:00:00Z",
            })
        if url == "http://worker.local:9100/worker/v1/sandboxes/sbx-1/fs/read":
            return httpx.Response(403, json={"error": {"code": "FORBIDDEN", "message": "lease ticket is scoped to sandbox 'sbx-1', not 'sbx-2'"}})
        if url == "http://worker.local:9100/worker/v1/sandboxes/sbx-1/fs/list":
            return httpx.Response(403, json={"error": {"code": "FORBIDDEN", "message": "lease ticket is scoped to node 'node-1', not 'node-2'"}})
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/list":
            return httpx.Response(200, json=[])
        raise AssertionError(f"unexpected request: {request.method} {url}")

    bad_segments = ["", ".", "..", "a/b", "a\\b", "a?x=1", "a#frag", "a%20b", "bad\x00id", "bad\nid", "bad\x7fid"]
    bad_keys = [
        "", "/", "///", ".", "..", "../secret", "../../sbx2/keychain/secret", "a/./b", "a/../b",
        "a..b", "a//b", "a/b/", " leading", "trailing ", "a b", "a?x=1", "a#f", "a%2fb", "a\\b",
        "a\x00b", "a\nb", "x" * 129,
    ]

    with RSandboxClient("http://ctrl.local:8080", direct_worker=True, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        for bad in bad_segments:
            with pytest.raises(ValueError):
                client.get_sandbox(bad)
            with pytest.raises(ValueError):
                client.session_close("sbx-1", bad)
            with pytest.raises(ValueError):
                client.service_stop("sbx-1", bad)
            with pytest.raises(ValueError):
                client.service_start("sbx-1", bad, ["/bin/true"])
            with pytest.raises(ValueError):
                client.snapshot_delete("sbx-1", bad)
            with pytest.raises(ValueError):
                client.kill_exec("sbx-1", bad)
        for bad_k in bad_keys:
            with pytest.raises(ValueError):
                client.keychain_get("sbx-1", bad_k)
            with pytest.raises(ValueError):
                client.keychain_set("sbx-1", bad_k, "val")
            with pytest.raises(ValueError):
                client.keychain_delete("sbx-1", bad_k)
        # No network call should have been sent for any invalid path segment or keychain key
        assert http_calls == []

        # Adapter must block LLM service_manage(action="stop", name="..")
        sbx = client.sandbox("sbx-1")
        oai = build_openai_tools(sbx, include_services=True, include_shell=False, include_sqlite=False)
        res = json.loads(oai.execute_tool_call("service_manage", {"action": "stop", "name": ".."}))
        assert "error" in res

        # 403 sandbox scope mismatch MUST NOT fall back to controller
        http_calls.clear()
        with pytest.raises(ForbiddenError):
            client.fs_read("sbx-1", "/workspace/a.txt")
        assert not any(u == "http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/read" for _, u in http_calls)

        # 403 node mismatch MUST fall back to controller
        http_calls.clear()
        assert client.fs_list("sbx-1") == []
        assert any(u == "http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/list" for _, u in http_calls)

    # Async client rejects traversal too
    async with AsyncRSandboxClient("http://ctrl.local:8080", direct_worker=False, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))) as aclient:
        with pytest.raises(ValueError):
            await aclient.keychain_delete("sbx-1", "../../sbx2/keychain/secret")
        with pytest.raises(ValueError):
            await aclient.session_close("sbx-1", "..")


def test_or13_non_idempotent_direct_fallback_blocks_503_and_post_exec_409() -> None:
    from rsandbox.errors import ConflictError, LeaseFencedError, ServerError

    worker_response: dict[str, Any] = {"status": 503, "json": {"error": {"code": "WORKER_UNAVAILABLE", "message": "busy"}}}
    ctrl_exec_hits = 0
    ctrl_read_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ctrl_exec_hits, ctrl_read_hits
        url = str(request.url)
        if url.endswith("/lease-ticket"):
            return httpx.Response(200, json={
                "sandbox_id": "sbx-13", "node_id": "n1", "lease_epoch": 1,
                "worker_direct_url": "http://w.local:9100", "ticket": "tk-13",
                "expires_at": "2099-01-01T00:00:00Z",
            })
        if url.startswith("http://w.local:9100/"):
            return httpx.Response(worker_response["status"], json=worker_response["json"])
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-13/exec":
            ctrl_exec_hits += 1
            return httpx.Response(200, json={
                "sandbox_id": "sbx-13", "exec_id": "ex-1", "node_id": "n1", "lease_epoch": 2,
                "exit_code": 0, "signal": None, "timed_out": False, "oom_killed": False,
                "duration_ms": 1, "stdout": "ok", "stderr": "",
            })
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-13/fs/read":
            ctrl_read_hits += 1
            return httpx.Response(200, json={"path": "/workspace/a", "size_bytes": 2, "truncated": False, "encoding": "utf-8", "content": "ok"})
        raise AssertionError(f"unexpected: {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=True, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        # Non-idempotent exec MUST NOT fall back on 503
        worker_response = {"status": 503, "json": {"error": {"code": "WORKER_UNAVAILABLE", "message": "worker unavailable"}}}
        with pytest.raises(ServerError):
            client.exec("sbx-13", ["/bin/echo", "hi"])
        assert ctrl_exec_hits == 0

        # Idempotent fs_read MAY still fall back on 503
        assert client.fs_read("sbx-13", "/workspace/a").content == "ok"
        assert ctrl_read_hits == 1

        # Non-idempotent exec MUST NOT fall back on self-fenced / post-exec 409 LEASE_FENCED or closing/shutting down
        for err_body in (
            {"error": {"code": "LEASE_FENCED", "message": "worker 'n1' became self-fenced while spawning exec"}},
            {"error": {"code": "LEASE_FENCED", "message": "worker 'n1' is self-fenced after losing controller heartbeat"}},
            {"error": {"code": "LEASE_FENCED", "message": "stale fence on sync_push"}},
            {"error": {"code": "CONFLICT", "message": "sandbox 'sbx-13' started shutting down while spawning exec"}},
            {"error": {"code": "CONFLICT", "message": "sandbox 'sbx-13' is closing on worker 'n1'"}},
        ):
            worker_response = {"status": 409, "json": err_body}
            with pytest.raises((LeaseFencedError, ConflictError)):
                client.exec("sbx-13", ["/bin/echo", "hi"])
        assert ctrl_exec_hits == 0

        # Confirmed pre-exec rejections (401, 404 slot not loaded, pre-exec 409 lease epoch mismatch) DO fall back
        for status, body in (
            (401, {"error": {"code": "UNAUTHORIZED", "message": "expired ticket"}}),
            (404, {"error": {"code": "NOT_FOUND", "message": "sandbox 'sbx-13' is not loaded on worker 'n1'"}}),
            (409, {"error": {"code": "LEASE_FENCED", "message": "lease epoch mismatch for sandbox 'sbx-13': request=1, worker=2"}}),
        ):
            worker_response = {"status": status, "json": body}
            out = client.exec("sbx-13", ["/bin/echo", "hi"])
            assert out.stdout == "ok"
        assert ctrl_exec_hits == 3


@pytest.mark.asyncio
async def test_or10_vault_keychain_routing_and_keychain_keys() -> None:
    calls: list[tuple[str, str, Any]] = []
    ticket_has_vault = True

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode()) if request.content else None
        calls.append((request.method, url, body))
        if url.endswith("/lease-ticket"):
            return httpx.Response(200, json={
                "sandbox_id": "sbx-v10", "node_id": "n1", "lease_epoch": 1,
                "worker_direct_url": "http://w.local:9100", "ticket": f"tk-{'v' if ticket_has_vault else 'p'}",
                "expires_at": "2099-01-01T00:00:00Z",
                "has_vault_keychain": ticket_has_vault,
            })
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-v10/fs/read":
            return httpx.Response(200, json={"path": "/workspace/a", "size_bytes": 1, "truncated": False, "encoding": "utf-8", "content": "x"})
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-v10/exec":
            return httpx.Response(403, json={"error": {"code": "FORBIDDEN", "message": "sandbox uses Vault keychain references and requires the Controller API"}})
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-v10/exec":
            return httpx.Response(200, json={
                "sandbox_id": "sbx-v10", "exec_id": "ex-1", "node_id": "n1", "lease_epoch": 1,
                "exit_code": 0, "signal": None, "timed_out": False, "oom_killed": False,
                "duration_ms": 1, "stdout": "ctrl-exec", "stderr": "",
            })
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-v10/exec/stream":
            ndjson = json.dumps({"event": "exit", "exec_id": "ex-s", "exit_code": 0, "timed_out": False, "duration_ms": 1}) + "\n"
            return httpx.Response(200, content=ndjson.encode("utf-8"), headers={"Content-Type": "application/x-ndjson"})
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-v10/sessions":
            return httpx.Response(201, json={
                "session_id": "sess-v", "sandbox_id": "sbx-v10", "kind": "shell", "status": "running",
                "keychain_isolated": True,
            })
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-v10/services":
            return httpx.Response(201, json={
                "name": "svc-v", "sandbox_id": "sbx-v10", "command": ["/bin/true"], "status": "running",
                "keychain_isolated": True,
            })
        if request.method == "DELETE" and url == "http://ctrl.local:8080/v1/sandboxes/sbx-v10/keychain/app/tok":
            return httpx.Response(200, json={"key": "app/tok", "deleted": True})
        raise AssertionError(f"unexpected: {request.method} {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=True, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        # With has_vault_keychain=True, fs_read still goes direct, while exec/exec_stream/session_create/service_start/keychain_delete route to Controller
        assert client.fs_read("sbx-v10", "/workspace/a").content == "x"
        ex = client.exec("sbx-v10", ["/bin/echo", "hi"], keychain_keys=["app/tok"])
        assert ex.stdout == "ctrl-exec"
        stream_evs = list(client.exec_stream("sbx-v10", ["/bin/echo", "hi"], keychain_keys=[]))
        assert stream_evs[0]["event"] == "exit"
        sess = client.session_create("sbx-v10", keychain_keys=[])
        assert sess.keychain_isolated is True
        svc = client.service_start("sbx-v10", "svc-v", ["/bin/true"], keychain_keys=[])
        assert svc.keychain_isolated is True
        client.keychain_delete("sbx-v10", "app/tok")

        # Verify keychain_keys payloads
        exec_call = [c for c in calls if c[1].endswith("/v1/sandboxes/sbx-v10/exec")][0]
        assert exec_call[2]["keychain_keys"] == ["app/tok"]
        stream_call = [c for c in calls if c[1].endswith("/v1/sandboxes/sbx-v10/exec/stream")][0]
        assert stream_call[2]["keychain_keys"] == []
        sess_call = [c for c in calls if c[1].endswith("/v1/sandboxes/sbx-v10/sessions")][0]
        assert sess_call[2]["keychain_keys"] == []
        svc_call = [c for c in calls if c[1].endswith("/v1/sandboxes/sbx-v10/services")][0]
        assert svc_call[2]["keychain_keys"] == []

        # Also test stale ticket (has_vault_keychain=False) where direct worker returns 403 "requires the Controller API"
        ticket_has_vault = False
        calls.clear()
        ex2 = client.exec("sbx-v10", ["/bin/echo", "hi"])
        assert ex2.stdout == "ctrl-exec"
        assert any(u == "http://w.local:9100/worker/v1/sandboxes/sbx-v10/exec" for _, u, _ in calls)
        assert any(u == "http://ctrl.local:8080/v1/sandboxes/sbx-v10/exec" for _, u, _ in calls)

    # Also verify AsyncRSandboxClient with has_vault_keychain=True
    ticket_has_vault = True
    calls.clear()
    async with AsyncRSandboxClient("http://ctrl.local:8080", direct_worker=True, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))) as aclient:
        aex = await aclient.exec("sbx-v10", ["/bin/echo", "hi"], keychain_keys=["app/tok"])
        assert aex.stdout == "ctrl-exec"
        aevs = [ev async for ev in aclient.exec_stream("sbx-v10", ["/bin/echo", "hi"], keychain_keys=[])]
        assert aevs[0]["event"] == "exit"
        assert (await aclient.session_create("sbx-v10", keychain_keys=[])).keychain_isolated is True
        assert (await aclient.service_start("sbx-v10", "svc-v", ["/bin/true"], keychain_keys=[])).keychain_isolated is True
        await aclient.keychain_delete("sbx-v10", "app/tok")
    assert not any(u.startswith("http://w.local:9100/") for _, u, _ in calls)


def test_or24_adapters_error_prefix_null_args_clamp_and_locked_session_close() -> None:
    import concurrent.futures
    import time
    from rsandbox.adapters._common import build_sandbox_tool_definitions
    from rsandbox.adapters.langgraph import _build_pydantic_args_schema, _make_langgraph_runner

    created_sessions: list[str] = []
    closed_sessions: list[str] = []
    seen_timeouts: list[int | None] = []
    seen_glob_max: list[int] = []
    seen_list_paths: list[str] = []
    exec_mode = {"exit_code": 1, "timed_out": False}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode()) if request.content else None
        if url.endswith("/v1/sandboxes/sbx-ad"):
            return httpx.Response(200, json={"id": "sbx-ad", "profile": "p1", "state": "running", "encrypted": False})
        if request.method == "POST" and url.endswith("/v1/sandboxes/sbx-ad/sessions"):
            time.sleep(0.03)
            sid = f"sess-{len(created_sessions) + 1}"
            created_sessions.append(sid)
            return httpx.Response(200, json={"session_id": sid, "sandbox_id": "sbx-ad", "kind": body["kind"], "status": "running"})
        if request.method == "POST" and "/sessions/" in url and url.endswith("/exec"):
            seen_timeouts.append(body.get("timeout_ms"))
            return httpx.Response(200, json={
                "session_id": "sess-1", "sandbox_id": "sbx-ad",
                "exit_code": exec_mode["exit_code"], "stdout": "", "stderr": "",
                "stdout_truncated": False, "stderr_truncated": False,
                "timed_out": exec_mode["timed_out"], "cwd": "/workspace", "duration_ms": 5,
            })
        if request.method == "DELETE" and "/sessions/" in url:
            closed_sessions.append(url.rsplit("/", 1)[-1])
            return httpx.Response(200, json={"closed": True})
        if url.endswith("/fs/glob"):
            seen_glob_max.append(body["max_results"])
            return httpx.Response(200, json={"base_path": "/workspace", "pattern": body["pattern"], "entries": [], "truncated": False})
        if url.endswith("/fs/list"):
            seen_list_paths.append(body["path"])
            return httpx.Response(200, json=[])
        raise AssertionError(f"unexpected: {request.method} {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=False, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        sbx = client.sandbox("sbx-ad")
        with build_openai_tools(sbx, include_shell=True, include_sqlite=True) as oai:
            # Non-zero exit with empty output MUST NOT return "(ok)"
            out_err = oai.execute_tool_call("shell_exec", {"code": "false", "timeout_ms": 9_999_999})
            assert out_err != "(ok)"
            assert "exit_code=1" in out_err and out_err.startswith("[error")
            assert seen_timeouts[-1] == 300_000  # clamped to MAX_TIMEOUT_MS

            # Timed out with empty output MUST NOT return "(ok)"
            exec_mode["timed_out"] = True
            out_to = oai.execute_tool_call("shell_exec", {"code": "sleep 10", "timeout_ms": 1})
            assert out_to != "(ok)"
            assert "timed out" in out_to and out_to.startswith("[error")
            assert seen_timeouts[-1] == 100  # clamped to MIN_TIMEOUT_MS

            # Explicit JSON null optional args must not crash
            assert oai.execute_tool_call("fs_glob", {"pattern": "*", "max_results": None, "base_path": None, "include_dirs": None}) == "(no matches)"
            assert seen_glob_max[-1] == 500
            assert oai.execute_tool_call("fs_list", {"path": None}) == "[]"
            assert seen_list_paths[-1] == "/workspace"
            oai.execute_tool_call("shell_exec", {"code": "echo 1", "timeout_ms": None, "reset": None})
            assert seen_timeouts[-1] is None
        # Toolkit context exit closes cached session
        assert closed_sessions == ["sess-1"]

        # Concurrent shell_exec calls create only ONE session
        created_sessions.clear()
        closed_sessions.clear()
        exec_mode["exit_code"] = 0
        exec_mode["timed_out"] = False
        defs = build_sandbox_tool_definitions(sbx, include_shell=True, include_sqlite=False)
        shell_tool = next(t for t in defs if t.name == "shell_exec")
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            futs = [ex.submit(shell_tool.handler, {"code": "true"}) for _ in range(6)]
            for f in futs:
                assert f.result().text == "(ok)"
        assert len(created_sessions) == 1
        defs.close()
        assert closed_sessions == [created_sessions[0]]

        # LangGraph runner propagates error prefix on non-zero exit & builds schema without `Any | None`
        exec_mode["exit_code"] = 2
        lg_defs = build_sandbox_tool_definitions(sbx, include_shell=True, include_sqlite=True)
        lg_shell = next(t for t in lg_defs if t.name == "shell_exec")
        lg_out = _make_langgraph_runner(lg_shell)(code="exit 2")
        assert isinstance(lg_out, str) and lg_out.startswith("[error") and "exit_code=2" in lg_out
        lg_sql = next(t for t in lg_defs if t.name == "sqlite_query")
        # Exercise _build_pydantic_args_schema with a lightweight stub pydantic module to verify Optional[Any] (Py 3.10 compat)
        import sys, types
        fake_pydantic = types.ModuleType("pydantic")
        captured_fields: dict[str, Any] = {}
        fake_pydantic.Field = lambda default=..., **kw: (default, kw)  # type: ignore[attr-defined]
        fake_pydantic.create_model = lambda name, **f: (captured_fields.update(f), name)[1]  # type: ignore[attr-defined]
        old_pydantic = sys.modules.get("pydantic")
        sys.modules["pydantic"] = fake_pydantic
        try:
            assert _build_pydantic_args_schema(lg_sql) == "SqliteQueryInput"
            assert "params" in captured_fields and "sql" in captured_fields
        finally:
            if old_pydantic is None:
                sys.modules.pop("pydantic", None)
            else:
                sys.modules["pydantic"] = old_pydantic
        lg_defs.close()


@pytest.mark.asyncio
async def test_or25_async_stream_early_break_closes_underlying_http_stream() -> None:
    import contextlib

    closed_count = 0

    class TrackedStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield (json.dumps({"event": "started", "exec_id": "ex-1", "sandbox_id": "sbx-s", "node_id": "n1", "lease_epoch": 1}) + "\n").encode()
            yield (json.dumps({"event": "stdout", "data": "chunk1\n"}) + "\n").encode()
            yield (json.dumps({"event": "stdout", "data": "chunk2\n"}) + "\n").encode()

        async def aclose(self) -> None:
            nonlocal closed_count
            closed_count += 1

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, stream=TrackedStream(), headers={"Content-Type": "application/x-ndjson"})

    async with AsyncRSandboxClient(
        "http://ctrl.local:8080", direct_worker=False, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as aclient:
        async with contextlib.aclosing(aclient.exec_stream("sbx-s", ["/bin/echo", "hi"])) as stream:
            async for ev in stream:
                assert ev["event"] == "started"
                break
        assert closed_count == 1

        async with contextlib.aclosing(aclient.session_exec_stream("sbx-s", "sess-1", "echo hi")) as stream:
            async for ev in stream:
                assert ev["event"] == "started"
                break
        assert closed_count == 2


def test_or28_lease_lru_cap_and_mint_400_409_backoff() -> None:
    cache = LeaseTicketCache(refresh_margin_secs=15.0, max_entries=2)
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    exp = (now + timedelta(seconds=120)).isoformat()
    for sid in ("sbx-a", "sbx-b"):
        cache.put(sid, LeaseTicket(sid, "n1", 1, "http://w:9000", f"t-{sid}", exp), now=now.timestamp())
    # Touch sbx-a so sbx-b becomes LRU
    assert cache.get("sbx-a", now=now.timestamp()) is not None
    cache.put("sbx-c", LeaseTicket("sbx-c", "n1", 1, "http://w:9000", "t-sbx-c", exp), now=now.timestamp())
    assert cache.get("sbx-b", now=now.timestamp()) is None
    assert cache.get("sbx-a", now=now.timestamp()) is not None
    assert cache.get("sbx-c", now=now.timestamp()) is not None

    # Backoff map is also bounded by max_entries
    for i in range(10):
        cache.mark_unreachable(f"sbx-dead-{i}", backoff_secs=60.0)
    assert len(cache._backoff_until) == 2

    # 400/409 mint failure sets short backoff and prevents repeated POST /lease-ticket
    mint_hits = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal mint_hits
        url = str(request.url)
        if url.endswith("/lease-ticket"):
            mint_hits += 1
            return httpx.Response(400, json={"error": {"code": "BAD_REQUEST", "message": "worker has no direct_url"}})
        if url.endswith("/fs/list"):
            return httpx.Response(200, json=[])
        raise AssertionError(f"unexpected: {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=True, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        for _ in range(5):
            assert client.fs_list("sbx-nd") == []
    assert mint_hits == 1


def test_or31_create_new_and_fs_download() -> None:
    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/fs/write"):
            seen_bodies.append(json.loads(request.content.decode()))
            return httpx.Response(200, json={"path": "/workspace/new.txt", "bytes_written": 3, "mode": "create_new"})
        if url.endswith("/fs/download"):
            return httpx.Response(200, content=b"\x00\x01\x02bin", headers={"Content-Type": "application/octet-stream"})
        raise AssertionError(f"unexpected: {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=False, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        client.fs_write("sbx-31", "/workspace/new.txt", "abc", create_new=True)
        client.fs_write("sbx-31", "/workspace/over.txt", "abc")
        assert seen_bodies[0]["create_new"] is True
        assert "create_new" not in seen_bodies[1]
        assert client.fs_download("sbx-31", "/workspace/blob.bin") == b"\x00\x01\x02bin"


@pytest.mark.asyncio
async def test_su03_su07_su13_lease_validation_invalidation_race_and_structured_fallback() -> None:
    import asyncio
    from rsandbox.errors import RSandboxError, TimeoutError as RSandboxTimeoutError

    cache = LeaseTicketCache(refresh_margin_secs=15.0)
    now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    valid_exp = (now + timedelta(seconds=120)).isoformat()

    # SU-03: invalid worker_direct_url or mismatched sandbox_id must be rejected
    for bad_url in (
        "ftp://worker:9000",
        "javascript:alert(1)",
        "http://user:pass@worker:9000",
        "http://worker:9000?a=1",
        "http://worker:9000#frag",
        "http://worker:9000/bad path",
        "http://worker:9000\nheader:1",
    ):
        cache.put("sbx-1", LeaseTicket("sbx-1", "n1", 1, bad_url, "tk", valid_exp), now=now.timestamp())
        assert cache.get("sbx-1", now=now.timestamp()) is None

    cache.put("sbx-1", LeaseTicket("sbx-other", "n1", 1, "http://worker:9000", "tk", valid_exp), now=now.timestamp())
    assert cache.get("sbx-1", now=now.timestamp()) is None

    # SU-07: expired ticket must not be returned by get_or_mint_sync
    expired_exp = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    got_expired = cache.get_or_mint_sync(
        "sbx-exp",
        lambda: LeaseTicket("sbx-exp", "n1", 1, "http://worker:9000", "tk-exp", expired_exp),
    )
    assert got_expired is None
    assert cache.get("sbx-exp") is None

    # SU-07: in-flight async mint racing unconditional invalidate() must NOT repopulate cache
    mint_started = asyncio.Event()
    release_mint = asyncio.Event()

    async def slow_mint() -> LeaseTicket:
        mint_started.set()
        await release_mint.wait()
        return LeaseTicket(
            "sbx-race-inv",
            "n1",
            1,
            "http://worker:9000",
            "tk-stale",
            (datetime.now(timezone.utc) + timedelta(seconds=120)).isoformat(),
        )

    mint_task = asyncio.create_task(cache.get_or_mint_async("sbx-race-inv", slow_mint))
    await mint_started.wait()
    cache.invalidate("sbx-race-inv")
    release_mint.set()
    assert await mint_task is None
    assert cache.get("sbx-race-inv") is None

    # SU-13: X-Rsandbox-Fallback-Safe header takes precedence over legacy message substrings
    ctrl_exec_hits = 0
    worker_mode = {"headers": {"X-Rsandbox-Fallback-Safe": "pre-exec"}, "status": 409, "body": {"error": {"code": "CONFLICT", "message": "opaque wording"}}}

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal ctrl_exec_hits
        url = str(request.url)
        if url.endswith("/lease-ticket"):
            return httpx.Response(200, json={
                "sandbox_id": "sbx-fb", "node_id": "n1", "lease_epoch": 1,
                "worker_direct_url": "http://w.local:9100", "ticket": "tk-fb",
                "expires_at": "2099-01-01T00:00:00Z",
            })
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-fb/exec":
            return httpx.Response(worker_mode["status"], json=worker_mode["body"], headers=worker_mode["headers"])
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-fb/fs/download":
            raise httpx.ReadTimeout("worker download timed out")
        if url == "http://w.local:9100/worker/v1/sandboxes/sbx-fb/exec/stream":
            class FailingErrStream(httpx.SyncByteStream):
                def __iter__(self):
                    raise httpx.RemoteProtocolError("broken 500 body")
            return httpx.Response(500, stream=FailingErrStream())
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-fb/exec":
            ctrl_exec_hits += 1
            return httpx.Response(200, json={
                "sandbox_id": "sbx-fb", "exec_id": "e1", "node_id": "n1", "lease_epoch": 2,
                "exit_code": 0, "signal": None, "timed_out": False, "oom_killed": False,
                "duration_ms": 1, "stdout": "ok", "stderr": "",
            })
        if url == "http://ctrl.local:8080/v1/sandboxes/sbx-fb/fs/download":
            raise AssertionError("fs_download must not silently retry on ReadTimeout")
        raise AssertionError(f"unexpected: {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=True, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        assert client.exec("sbx-fb", ["/bin/true"]).stdout == "ok"
        assert ctrl_exec_hits == 1

        # Explicit non-pre-exec header blocks fallback even if message has legacy substring
        worker_mode = {
            "headers": {"X-Rsandbox-Fallback-Safe": "post-exec"},
            "status": 409,
            "body": {"error": {"code": "LEASE_FENCED", "message": "lease epoch mismatch"}},
        }
        with pytest.raises(RSandboxError):
            client.exec("sbx-fb", ["/bin/true"])
        assert ctrl_exec_hits == 1

        # SU-07: fs_download ReadTimeout raises RSandboxTimeoutError without controller retry
        with pytest.raises(RSandboxTimeoutError):
            client.fs_download("sbx-fb", "/workspace/big.bin")

        # SU-07: direct stream resp.read() transport error wraps into RSandboxError
        with pytest.raises(RSandboxError):
            list(client.exec_stream("sbx-fb", ["/bin/true"]))


def test_su11_python_adapter_close_during_create_and_strict_arg_validation() -> None:
    import threading
    import time

    create_entered = threading.Event()
    release_create = threading.Event()
    closed_sessions: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/v1/sandboxes/sbx-ad2"):
            return httpx.Response(200, json={"id": "sbx-ad2", "profile": "p1", "state": "running", "encrypted": False})
        if request.method == "POST" and url.endswith("/sessions"):
            create_entered.set()
            release_create.wait(timeout=2.0)
            return httpx.Response(200, json={"session_id": "sess-race", "sandbox_id": "sbx-ad2", "kind": "shell", "status": "running"})
        if request.method == "DELETE" and url.endswith("/sessions/sess-race"):
            closed_sessions.append("sess-race")
            return httpx.Response(200, json={"closed": True})
        raise AssertionError(f"unexpected: {request.method} {url}")

    with RSandboxClient("http://ctrl.local:8080", direct_worker=False, http_client=httpx.Client(transport=httpx.MockTransport(handler))) as client:
        sbx = client.sandbox("sbx-ad2")
        oai = build_openai_tools(sbx, include_shell=True, include_services=True, include_sqlite=True)

        # Strict argument validation rejects bad types/enums before hitting HTTP
        assert "error" in json.loads(oai.execute_tool_call("fs_write", {"path": "/workspace/a", "content": "hi", "encoding": "latin1"}))
        assert "error" in json.loads(oai.execute_tool_call("service_manage", {"action": "start", "name": "web", "command": ["/bin/sh", 123]}))
        assert "error" in json.loads(oai.execute_tool_call("fs_patch", {"path": "/workspace/a", "edits": "bad"}))
        assert "error" in json.loads(oai.execute_tool_call("fs_patch", {"path": "/workspace/a", "edits": [{"old_string": "", "new_string": "x"}]}))
        assert "error" in json.loads(oai.execute_tool_call("sqlite_exec", {"statements": [{"sql": ""}]}))

        # Race: close() while sessions.create() is in-flight must close newly created session with zero leak
        result_holder: list[str] = []
        t_exec = threading.Thread(target=lambda: result_holder.append(oai.execute_tool_call("shell_exec", {"code": "echo 1"})))
        t_exec.start()
        assert create_entered.wait(timeout=2.0)

        close_done = threading.Event()
        t_close = threading.Thread(target=lambda: (oai.close(), close_done.set()))
        t_close.start()
        time.sleep(0.05)
        release_create.set()
        t_exec.join(timeout=2.0)
        t_close.join(timeout=2.0)
        assert close_done.is_set()
        assert closed_sessions == ["sess-race"]
        assert "closed" in json.loads(result_holder[0])["error"].lower()
