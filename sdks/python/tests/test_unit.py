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
    special_alphabet = list("abcXYZ019-_~ .?#%&+=:@;!$,()[]") + ["é", "中", "🚀"]
    captured: list[tuple[str, bytes, bytes, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request.method, request.url.raw_path, request.url.query, request.url.fragment))
        return httpx.Response(200, json={"ok": True})

    # 150 deterministic seeded cases with 0..5 leading slashes, 1..4 nested segments, special chars
    cases: list[tuple[str, list[str], str]] = [
        # Explicit edge cases first
        ("/secret", ["secret"], "get"),
        ("/////a/b/c", ["a", "b", "c"], "set"),
        ("/prod/db password/v1?x=1#frag%20", ["prod", "db password", "v1?x=1#frag%20"], "delete"),
        ("plain_key", ["plain_key"], "get"),
        ("///nested//empty///seg", ["nested", "empty", "seg"], "set"),
    ]
    ops = ("get", "set", "delete")
    while len(cases) < 150:
        lead = "/" * rng.randint(0, 5)
        n_segs = rng.randint(1, 4)
        segs: list[str] = []
        for _ in range(n_segs):
            length = rng.randint(1, 10)
            seg = "".join(rng.choice(special_alphabet) for _ in range(length))
            # Avoid bare RFC 3986 dot-segments "." / ".." which HTTP clients normalize before wire
            if seg in (".", ".."):
                seg = f"k{seg}k"
            segs.append(seg)
        sep_join = "/".join(segs)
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

    # Also verify AsyncRSandboxClient across get/set/delete with leading slashes and special chars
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
