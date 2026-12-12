"""Run mixed workloads against installed Linux release binaries with only loopback available."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import time

from offline_release import install
from release_storage import concurrent_appends, storage_failures


class Client:
    """One persistent HTTP connection per sandbox. Do not retry ambiguous writes."""

    def __init__(self, port, token, mcp_token):
        self.http = HTTPConnection("127.0.0.1", port, timeout=60)
        self.headers = {
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        self.mcp_token = mcp_token
        self.calls = 0

    def request(self, path, body=None, *, method=None, headers=None):
        method = method or ("GET" if body is None else "POST")
        data = json.dumps(body).encode() if body is not None else None
        self.http.request(method, path, data, self.headers | (headers or {}))
        response = self.http.getresponse()
        payload = response.read()
        self.calls += 1
        if not 200 <= response.status < 300:
            raise RuntimeError(f"{path}: HTTP {response.status}, {payload[:300]!r}")
        return payload, response.headers

    def api(self, *args, **kwargs):
        data, _ = self.request(*args, **kwargs)
        return json.loads(data) if data else None

    def create(self, i):
        name = "encrypted" if i % 2 else "plain"
        sb = self.api("/v1/sandboxes", {
            "name": f"load-{i}", "sandbox_type": f"agent-{name}",
            "require_linux_exec": True, "auto_start": True,
        })
        assert sb["profile"] == name
        self.path = "/v1/sandboxes/" + sb["id"]
        self.mcp_path = "/mcp/sandboxes/" + sb["id"]

    def verify_python(self, expected):
        headers = {"Authorization": "Bearer " + self.mcp_token}
        init, response_headers = self.request(self.mcp_path, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "release-load", "version": "1"}},
        }, headers=headers)
        headers["Mcp-Session-Id"] = response_headers["Mcp-Session-Id"]
        headers["MCP-Protocol-Version"] = json.loads(init)["result"]["protocolVersion"]
        self.api(self.mcp_path, {
            "jsonrpc": "2.0", "method": "notifications/initialized",
        }, headers=headers)
        script = "from pathlib import Path\nprint(Path('/workspace/proof').read_text())\n"
        for seq, tool, args in (
            (2, "fs_write", {"path": "check.py", "content": script}),
            (3, "shell_exec", {"code": "python3 /workspace/check.py"}),
        ):
            reply = self.api(self.mcp_path, {
                "jsonrpc": "2.0", "id": seq, "method": "tools/call",
                "params": {"name": tool, "arguments": args},
            }, headers=headers)
            assert not reply.get("error") and not reply["result"]["isError"], (tool, reply)
        result = reply["result"]["structuredContent"]
        assert result["exit_code"] == 0 and result["stdout"].strip() == expected, result
        self.api(self.mcp_path, method="DELETE", headers=headers)

    def verify(self, value):
        data = self.api(self.path + "/fs/read", {"path": "/workspace/proof"})
        assert data["content"] == value, (self.path, "file", value, data)
        rows = self.api(self.path + "/db/query", {"sql": "SELECT v FROM kv WHERE k=1"})["rows"]
        assert rows == [{"v": value}], (self.path, "SQLite", value, rows)
        last = self.api(self.path + "/keychain/last")["value"]
        assert last == value, (self.path, "Keychain", value, last)

    def exercise(self, first, last):
        for n in range(first, last + 1):
            value = f"{self.path}-{n}"
            self.api(self.path + "/fs/write", {"path": "/workspace/proof", "content": value})
            self.api(self.path + "/db/exec", {
                "sql": "INSERT OR REPLACE INTO kv (k,v) VALUES (1, ?1)", "params": [value],
            })
            self.api(self.path + "/keychain/last", {"value": value}, method="PUT")
            self.verify(value)
            if n % 4 == 1:
                self.api(self.path + "/snapshots", {"name": "latest"})
                self.api(self.path + "/fs/write", {"path": "/workspace/proof", "content": "discard"})
                self.api(self.path + "/db/exec", {"sql": "DELETE FROM kv"})
                self.api(self.path + "/keychain/last", {"value": "discard"}, method="PUT")
                self.api(self.path + "/snapshots/latest/restore", {})
                self.verify(value)
            if n % 5 == 1:
                self.verify_python(value)
            if n % 3 == 0 or n == last:
                self.api(self.path + "/checkpoint", {})
            if n % 17 == 0:
                assert self.api(self.path + "/shutdown", {"mode": "hibernate"})["state"] == "hibernated"
                self.verify(value)

    def session(self, i, cycle, rounds):
        kind = "shell" if (cycle // 2 + i) % 2 == 0 else "python"
        sessions = self.path + "/sessions"
        path = sessions + "/" + self.api(sessions, {"kind": kind})["session_id"]
        seed = cycle * 1000 + i

        def execute(code, stream=False):
            args = {"code": code, "timeout_ms": 8000}
            if stream:
                data, _ = self.request(path + "/exec/stream", args)
                frames = [json.loads(line) for line in data.splitlines() if line]
                assert frames[0]["event"] == "started" and frames[-1]["event"] == "exit", frames
                assert frames[-1]["exit_code"] == 0 and not frames[-1]["timed_out"], frames[-1]
                return "".join(f["data"] for f in frames if f["event"] == "stdout")
            result = self.api(path + "/exec", args)
            assert result["exit_code"] == 0 and not result["timed_out"], result
            return result["stdout"]

        execute(f"n={seed}")
        increment = 'n=$((n+1)); echo "$n"' if kind == "shell" else "n+=1; print(n)"
        for j in range(1, rounds + 1):
            actual = execute(increment, stream=j % 2 == 0).strip()
            assert actual == str(seed + j), (kind, self.path, seed + j, actual)
            if j % 10 == 0:
                self.api(self.path + "/checkpoint", {})
        execute('printf %s "$n" > /workspace/last' if kind == "shell" else
                "from pathlib import Path; _=Path('/workspace/last').write_text(str(n))")
        self.api(path, method="DELETE")
        self.verify_session(seed + rounds)
        self.api(self.path + "/checkpoint", {})

    def verify_session(self, expected):
        assert not self.api(self.path + "/sessions")["sessions"]
        actual = self.api(self.path + "/fs/read", {"path": "/workspace/last"})["content"]
        assert actual == str(expected), (self.path, expected, actual)


class Standalone:
    def __init__(self, bins, root, count):
        self.root = root
        self.store = (root / "bucket").as_uri()
        self.env = dict(
            os.environ, RUST_LOG="warn", RSANDBOX_MASTER_KEY=secrets.token_hex(32),
            RSANDBOXD_API_TOKEN=secrets.token_hex(24), RSANDBOXD_CLUSTER_TOKEN=secrets.token_hex(24),
            RSANDBOXD_MCP_TOKEN=secrets.token_hex(24),
        )
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address, port = sock.getsockname()
        self.command = [
            bins / "rsandboxd", "standalone", "--listen", f"{address}:{port}",
            "--store-url", self.store, "--data-dir", root / "data",
        ]
        self.clients = [
            Client(port, self.env["RSANDBOXD_API_TOKEN"], self.env["RSANDBOXD_MCP_TOKEN"])
            for _ in range(count)
        ]
        self.proc = None
        self.start_time = time.monotonic()
        subprocess.run([
            bins / "rsandbox", "--home", root / "image", "--store-url", self.store,
            "image", "bootstrap", "default",
        ], check=True, env=self.env, timeout=90)

    def start(self):
        self.proc = subprocess.Popen(self.command, env=self.env)
        admin = self.clients[0]
        deadline = time.monotonic() + 45
        while self.proc.poll() is None and time.monotonic() < deadline:
            try:
                admin.api("/v1/readyz")
                if any(n["state"] == "ready" for n in admin.api("/v1/nodes")):
                    return
            except (ConnectionError, RuntimeError):
                admin.http.close()
            time.sleep(0.2)
        raise RuntimeError(f"standalone did not become ready, exit={self.proc.poll()}")

    def populate(self):
        admin = self.clients[0]
        for name in ("plain", "encrypted"):
            profile = admin.api("/v1/profiles", {
                "name": name, "image": "default", "encrypted": name == "encrypted",
                "sync_strategy": "write_back", "idle_ttl_secs": 0, "checkpoint_interval_secs": 1,
            })
            assert profile["encrypted"] == (name == "encrypted")
            presets = admin.api("/v1/types/presets?profile=" + name)
            template = next(p["template"] for p in presets if p["id"] == "coding_agent")
            admin.api("/v1/types", {**template, "name": "agent-" + name})
        for i, c in enumerate(self.clients):
            c.create(i)

    def stop(self, sig=signal.SIGTERM):
        for client in self.clients:
            client.http.close()
        if self.proc is None:
            return
        assert self.proc.poll() is None, f"standalone exited unexpectedly: {self.proc.returncode}"
        self.proc.send_signal(sig)
        try:
            rc = self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            raise
        assert rc == -sig or (sig == signal.SIGTERM and rc == 0), (sig, rc)
        self.proc = None

    def stats(self, label):
        proc = Path("/proc", str(self.proc.pid))
        rss = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmRSS:"))
        calls = sum(c.calls for c in self.clients)
        print(f"{label}: {calls} calls, {time.monotonic()-self.start_time:.1f}s, "
              f"fds={len(list((proc / 'fd').iterdir()))}, {rss}", flush=True)


@contextmanager
def cluster(bins, count):
    with tempfile.TemporaryDirectory() as temp:
        server = Standalone(bins, Path(temp), count)
        try:
            server.start()
            server.populate()
            with ThreadPoolExecutor(max_workers=count) as pool:
                yield server, pool
        finally:
            server.stop()


def mixed_workload(bins, clients, batches, rounds, restart):
    with cluster(bins, clients) as (server, pool):
        for c in server.clients:
            c.api(c.path + "/db/exec", {"sql": "CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT)"})
        for batch in range(1, batches + 1):
            end = batch * rounds
            list(pool.map(lambda c: c.exercise(end - rounds + 1, end), server.clients))
            server.stats(f"batch {batch}/{batches}")
            if restart or batch == batches:
                sig = signal.SIGKILL if batch % 2 or not restart else signal.SIGTERM
                server.stop(sig)
                server.start()
            list(pool.map(lambda c: c.verify(f"{c.path}-{end}"), server.clients))
            if restart or batch == batches:
                server.stats(f"verified files, SQLite and Keychain after {sig.name}")
        print(f"PASS: {clients * batches * rounds} mixed rounds, "
              f"{clients * batches * rounds // 4} restores, {clients * batches * rounds // 5} MCP scripts")


def persistent_sessions(bins, clients, cycles, rounds):
    with cluster(bins, clients) as (server, pool):
        for cycle in range(cycles):
            list(pool.map(lambda i: server.clients[i].session(i, cycle, rounds), range(clients)))
        server.stop(signal.SIGKILL)
        server.start()
        for i, c in enumerate(server.clients):
            c.verify_session((cycles - 1) * 1000 + i + rounds)
        server.stats(f"PASS: {cycles * clients} sessions, {cycles * clients * (rounds + 2)} executions")


if __name__ == "__main__":
    suite, archive = sys.argv[1:]
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    with tempfile.TemporaryDirectory() as tmp:
        bins = install(Path(archive).resolve(), Path(tmp))
        if suite == "concurrency":
            concurrent_appends(bins)
            persistent_sessions(bins, 6, 35, 40)
            persistent_sessions(bins, 4, 90, 60)
            mixed_workload(bins, 6, 24, 80, restart=False)
        elif suite == "recovery":
            storage_failures(bins, Path("disk"))
            mixed_workload(bins, 8, 30, 100, restart=True)
        else:
            raise ValueError(suite)
