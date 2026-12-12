"""Verify a Linux release archive in a network namespace with only loopback."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.error import URLError
from urllib.request import Request, urlopen


def request(base_url, path, token, payload=None, headers=None):
    req = Request(
        base_url + path,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            "Authorization": "Bearer " + token,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            **(headers or {}),
        },
    )
    with urlopen(req, timeout=15) as response:
        data = response.read()
        return (json.loads(data) if data else None), response.headers


def install(package, root):
    subprocess.run(["tar", "-xzf", package, "-C", root], check=True)
    (extracted,) = root.glob("rsandbox-*-linux-*")
    bin_dir = root / "install" / "bin"
    bin_dir.mkdir(parents=True)
    for name in ("rsandbox", "rsandboxd", "rsandbox-default-rootfs.tar.gz"):
        shutil.copy2(extracted / name, bin_dir / name)
    shutil.rmtree(extracted)
    return bin_dir


def check_cli(bin_dir, root):
    def cli(home, *args):
        return subprocess.check_output(
            [bin_dir / "rsandbox", "--home", home, *args], text=True
        )

    cli(root / "bootstrap", "image", "bootstrap", "default")
    home = root / "fresh-cli"
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(cli, home, "create", "--name", "offline-first")
        second = pool.submit(cli, home, "create", "--name", "offline-second")
        first.result()
        second.result()
    result = cli(home, "exec", "offline-second", "--", "python3", "-c", "print(6 * 7)")
    assert result.strip() == "42", result

    existing = root / "existing-cli"
    cli(existing, "image", "bootstrap", "default", "--busybox", shutil.which("true"))
    images_before = json.loads(cli(existing, "--json", "image", "list"))["data"]
    cli(existing, "create", "--name", "existing")
    assert json.loads(cli(existing, "--json", "image", "list"))["data"] == images_before
    print("CLI bootstrap, concurrent first use, and preservation of an existing default passed", flush=True)


@contextmanager
def standalone(bin_dir, root):
    admin_token, mcp_token = secrets.token_hex(24), secrets.token_hex(24)
    data = root / "fresh-daemon"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        address, port = listener.getsockname()
    listen = f"{address}:{port}"
    base = f"http://{listen}"

    def admin(path, payload=None):
        return request(base, path, admin_token, payload)[0]

    log = root / "daemon.log"
    with log.open("w") as output:
        daemon = subprocess.Popen(
            [bin_dir / "rsandboxd", "standalone", "--listen", listen, "--data-dir", data],
            env={
                **os.environ,
                "RSANDBOXD_API_TOKEN": admin_token,
                "RSANDBOXD_MCP_TOKEN": mcp_token,
            },
            stdout=output, stderr=subprocess.STDOUT,
        )
    try:
        for attempt in range(100):
            try:
                admin("/v1/readyz")
                break
            except URLError:
                if daemon.poll() is not None or attempt == 99:
                    raise
                time.sleep(0.1)

        profile = admin("/v1/profiles", {"name": "default"})
        assert profile["image"] == "default" and profile["network_policy"] == "isolated"
        yield base, admin, admin_token, mcp_token
    except BaseException:
        print(log.read_text(), file=sys.stderr)
        raise
    finally:
        if daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()


def check_mcp(bin_dir, root):
    with standalone(bin_dir, root) as (base, admin, _, mcp_token):
        presets = admin("/v1/types/presets?profile=default")
        template = next(p["template"] for p in presets if p["id"] == "coding_agent")
        admin("/v1/types", template)
        sandbox = admin("/v1/sandboxes", {
            "name": "mcp-offline-python", "sandbox_type": template["name"],
            "auto_start": True, "require_linux_exec": True,
        })
        path = "/mcp/sandboxes/" + sandbox["id"]
        init, headers = request(base, path, mcp_token, {
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                       "clientInfo": {"name": "offline-release", "version": "1"}},
        })
        session = {
            "Mcp-Session-Id": headers["Mcp-Session-Id"],
            "MCP-Protocol-Version": init["result"]["protocolVersion"],
        }
        request(base, path, mcp_token,
                {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)

        def call(call_id, tool, arguments):
            response, _ = request(base, path, mcp_token, {
                "jsonrpc": "2.0", "id": call_id, "method": "tools/call",
                "params": {"name": tool, "arguments": arguments},
            }, session)
            assert not response.get("error") and not response["result"]["isError"], response
            return response["result"]

        call(2, "fs_write", {"path": "task.py", "content": "import math\nprint(math.factorial(5))\n"})
        result = call(3, "shell_exec", {"code": "python3 /workspace/task.py"})["structuredContent"]
        assert result["exit_code"] == 0 and result["stdout"].strip() == "120", result
        print("MCP executed task.py on the implicit default profile", flush=True)


if __name__ == "__main__":
    assert {name for _, name in socket.if_nameindex()} == {"lo"}, "Run without network interfaces other than loopback"
    with tempfile.TemporaryDirectory(prefix="rsandbox-release-") as temp:
        root = Path(temp)
        bin_dir = install(Path(sys.argv[1]).resolve(), root)
        check_cli(bin_dir, root)
        check_mcp(bin_dir, root)
