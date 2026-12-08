from __future__ import annotations

import os
import uuid

import pytest

from rsandbox import AsyncRSandboxClient, RSandboxClient
from rsandbox.adapters import build_anthropic_tools, build_openai_tools

E2E_URL = os.environ.get("RSANDBOX_E2E_URL")
E2E_TOKEN = os.environ.get("RSANDBOX_E2E_TOKEN")
E2E_PROFILE = os.environ.get("RSANDBOX_E2E_PROFILE", "default")


@pytest.mark.skipif(not E2E_URL, reason="Set RSANDBOX_E2E_URL to run live rsandboxd E2E tests")
def test_python_sdk_live_e2e_sync() -> None:
    suffix = uuid.uuid4().hex[:8]
    with RSandboxClient(E2E_URL or "", api_token=E2E_TOKEN, direct_worker=True) as client:
        assert client.healthz()["ok"] is True
        presets = client.list_type_presets()
        assert any(p["id"] == "coding_agent" for p in presets)

        with client.create_sandbox(
            profile=E2E_PROFILE, name=f"pysdk-{suffix}", auto_destroy=True
        ) as sbx:
            # 1) FS write, patch, glob, grep, binary write/read
            sbx.fs.write("/workspace/hello.py", "def msg():\n    return 'old'\n")
            patch_res = sbx.fs.patch(
                "/workspace/hello.py",
                edits=[{"old_string": "'old'", "new_string": "'from-python-sdk'"}],
            )
            assert patch_res.applied is True
            assert patch_res.replacements == 1

            glob_res = sbx.fs.glob("**/*.py")
            assert any(e.path == "/workspace/hello.py" for e in glob_res.entries)

            grep_res = sbx.fs.grep("from-python-sdk")
            assert len(grep_res.matches) == 1

            png_1x1 = (
                b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
                b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc`\x00\x00"
                b"\x00\x02\x00\x01\xe2!\xbc3\x00\x00\x00\x00IEND\xaeB`\x82"
            )
            sbx.fs.write_bytes("/workspace/pixel.png", png_1x1)
            img_read = sbx.fs.read("/workspace/pixel.png")
            assert img_read.mime_type == "image/png"
            assert img_read.as_bytes() == png_1x1

            # 2) Default SQLite repo ready out of the box
            sbx.db.exec("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT)")
            sbx.db.exec("INSERT INTO kv (k, v) VALUES (?1, ?2)", params=["sdk", "python"])
            q = sbx.db.query("SELECT v FROM kv WHERE k = ?1", params=["sdk"])
            assert q["rows"][0]["v"] == "python"

            # 3) Persistent shell session retains cwd & env across calls
            sbx.fs.mkdir("/workspace/p4")
            with sbx.sessions.create(kind="shell") as sh:
                listed_sessions = sbx.sessions.list()
                assert any(s.session_id == sh.session_id for s in listed_sessions)
                r1 = sh.exec("cd /workspace/p4 && export PYSDK_VAR=ok42 && pwd")
                assert r1.exit_code == 0
                assert "/workspace/p4" in r1.stdout
                frames = list(sh.exec_stream(
                    "printf 'python-stream:%2048s' ''", max_output_bytes=1024,
                ))
                assert frames[0]["event"] == "started"
                assert frames[0]["session_id"] == sh.session_id
                stdout = "".join(ev["data"] for ev in frames if ev["event"] == "stdout")
                assert stdout.startswith("python-stream:")
                assert len(stdout.encode()) == 1024
                assert frames[-1]["event"] == "exit"
                assert frames[-1]["exit_code"] == 0
                r2 = sh.exec('echo "$PWD:$PYSDK_VAR"')
                assert r2.exit_code == 0
                assert "/workspace/p4:ok42" in r2.stdout

            # 4) Managed background service with ready_regex + ring logs + stop
            svc = sbx.services.start(
                "py-svc",
                ["/bin/sh", "-c", "echo PY_READY_LINE; sleep 20"],
                ready_regex="PY_READY_LINE",
                wait_ready_ms=5000,
            )
            assert svc.status == "ready"
            listed_services = sbx.services.list()
            assert any(s.name == "py-svc" for s in listed_services)
            logs = sbx.services.logs("py-svc", tail=50)
            assert any("PY_READY_LINE" in entry.line for entry in logs.entries)
            sbx.services.stop("py-svc")

            # 5) Adapters work end-to-end against live sandbox
            claude_kit = build_anthropic_tools(sbx, include_shell=False, include_sqlite=True)
            img_tool_res = claude_kit.execute_tool_use(
                {"id": "tu_img", "name": "fs_read", "input": {"path": "/workspace/pixel.png"}}
            )
            assert img_tool_res["is_error"] is False
            assert img_tool_res["content"][1]["type"] == "image"

            oai_kit = build_openai_tools(sbx, include_shell=False, include_sqlite=True)
            grep_txt = oai_kit.execute_tool_call("fs_grep", '{"pattern": "from-python-sdk"}')
            assert "hello.py" in grep_txt

            # 4) Fork sandbox and verify child independence
            child = sbx.fork(name=f"pysdk-fork-{suffix}")
            try:
                assert child.info.forked_from == sbx.id
                assert "from-python-sdk" in child.fs.read("/workspace/hello.py").content
                child.fs.write("/workspace/child_only.txt", "isolated")
                parent_glob = sbx.fs.glob("child_only.txt")
                assert len(parent_glob.entries) == 0
            finally:
                child.destroy()


@pytest.mark.asyncio
@pytest.mark.skipif(not E2E_URL, reason="Set RSANDBOX_E2E_URL to run live rsandboxd E2E tests")
async def test_python_sdk_live_e2e_async() -> None:
    suffix = uuid.uuid4().hex[:8]
    async with AsyncRSandboxClient(E2E_URL or "", api_token=E2E_TOKEN, direct_worker=True) as client:
        async with await client.create_sandbox(
            profile=E2E_PROFILE, name=f"pysdk-async-{suffix}", auto_destroy=True
        ) as sbx:
            await sbx.fs.write("/workspace/async.txt", "async-hello")
            rd = await sbx.fs.read("/workspace/async.txt")
            assert rd.content == "async-hello"
            async with await sbx.sessions.create(kind="shell") as sh:
                frames = [ev async for ev in sh.exec_stream("cat /workspace/async.txt")]
                assert frames[0]["session_id"] == sh.session_id
                assert any(ev["event"] == "stdout" and "async-hello" in ev["data"] for ev in frames)
                assert frames[-1]["event"] == "exit"
                assert frames[-1]["exit_code"] == 0
