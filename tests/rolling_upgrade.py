"""Linux process-level rolling upgrade test. Pass the old and new binary directories."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import signal
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for(check):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for cluster readiness")


def run(old, new, directory, processes, encrypted, same_protocol):
    address = f"127.0.0.1:{free_port()}"
    token = secrets.token_hex(24)
    env = {
        **os.environ,
        "RSANDBOXD_CLUSTER_TOKEN": token,
        "RSANDBOXD_API_TOKEN": secrets.token_hex(24),
        "RSANDBOX_MASTER_KEY": secrets.token_hex(32),
    }
    store = env.get("RSANDBOX_ROLL_STORE_URL", (directory / "bucket").as_uri())
    if store.startswith("s3://"):
        store = store.rstrip("/") + "/roll-" + secrets.token_hex(12)
        print("Disposable rolling test prefix", store, flush=True)

    def api(path, body=None, method=None, expect=None):
        req = urllib.request.Request(
            "http://" + address + path,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + env["RSANDBOXD_API_TOKEN"],
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=40) as response:
                status, data = response.status, response.read()
        except urllib.error.HTTPError as e:
            status, data = e.code, e.read()
        if expect is None and not 200 <= status < 300 or expect is not None and status != expect:
            raise AssertionError(f"{path}: HTTP {status}, {data[:500]!r}")
        return json.loads(data) if data else None

    def stop(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def start(bins, *args):
        log = processes.enter_context(
            open(directory / (args[0] + "-" + secrets.token_hex(3) + ".log"), "wb")
        )
        proc = subprocess.Popen(
            [bins / "rsandboxd", *args, "--store-url", store], env=env, stdout=log, stderr=log
        )
        processes.callback(stop, proc)
        return proc

    def controller(bins):
        proc = start(
            bins,
            "controller",
            "--listen",
            address,
            "--state-dir",
            directory / "controller",
            "--node-timeout-secs",
            "3",
            "--reconcile-interval-secs",
            "1",
        )
        wait_for(lambda: api("/v1/nodes") is not None)
        return proc

    def worker(bins, node):
        addr = f"127.0.0.1:{free_port()}"
        proc = start(
            bins,
            "worker",
            "--node-id",
            node,
            "--home-dir",
            directory / node,
            "--listen",
            addr,
            "--controller-url",
            "http://" + address,
            "--rsandbox-bin",
            bins / "rsandbox",
            "--heartbeat-interval-secs",
            "1",
        )
        wait_for(lambda: any(n["rpc_url"] == "http://" + addr for n in api("/v1/nodes")))
        return proc

    root = directory / "rootfs"
    (root / "bin").mkdir(parents=True)
    shutil.copy("/bin/sh", root / "bin/sh")
    for t in subprocess.check_output(["ldd", "/bin/sh"], text=True).split():
        if t.startswith("/") and Path(t).is_file():
            dest = root / t.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(t, dest)
    subprocess.run(
        [
            old / "rsandbox",
            "--home",
            directory / "a",
            "--store-url",
            store,
            "image",
            "import",
            "rollimg",
            "--from",
            root,
        ],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    ctrl = controller(old)
    if not same_protocol:
        early = start(
            new,
            "worker",
            "--node-id",
            "early",
            "--home-dir",
            directory / "early",
            "--listen",
            "127.0.0.1:0",
            "--controller-url",
            "http://" + address,
            "--rsandbox-bin",
            new / "rsandbox",
        )
        assert early.wait(8) != 0
        assert all(n["node_id"] != "early" for n in api("/v1/nodes"))
    a = worker(old, "a")
    api(
        "/v1/profiles",
        {
            "name": "roll",
            "image": "rollimg",
            "encrypted": encrypted,
            "sync_strategy": "write_back",
            "idle_ttl_secs": 0,
        },
    )
    sandbox = api("/v1/sandboxes", {"profile": "roll", "name": "existing", "auto_start": True})
    assert sandbox["assigned_node"] == "a"
    path = "/v1/sandboxes/" + sandbox["id"]
    file = "/workspace/proof.txt"

    def read(expected):
        result = api(path + "/fs/read", {"path": file})
        assert result["content"] == expected, result

    api(path + "/fs/write", {"path": file, "content": "legacy"})
    api(path + "/keychain/roll.key", {"value": "legacy-secret"}, "PUT")
    api(path + "/db/exec", {"sql": "CREATE TABLE records (v TEXT)"})
    api(path + "/db/exec", {"sql": "INSERT INTO records VALUES ('from-old')"})
    sleeper = api("/v1/sandboxes", {"profile": "roll", "name": "sleeping", "auto_start": True})
    sleeping_path = "/v1/sandboxes/" + sleeper["id"]
    api(sleeping_path + "/fs/write", {"path": file, "content": "before-hibernation"})
    assert api(sleeping_path + "/shutdown", {"mode": "hibernate"})["state"] == "hibernated"
    stop(ctrl)
    ctrl = controller(new)
    if not same_protocol:
        a.send_signal(signal.SIGSTOP)
        try:
            wait_for(
                lambda: any(n["node_id"] == "a" and n["state"] == "offline" for n in api("/v1/nodes"))
            )
            state = api(path)
            assert state["state"] == "running" and state["assigned_node"] == "a"
        finally:
            a.send_signal(signal.SIGCONT)
    wait_for(lambda: any(n["node_id"] == "a" and n["state"] == "ready" for n in api("/v1/nodes")))
    cmd = {"command": ["/bin/sh", "-c", "true"], "keychain_keys": []}
    if same_protocol:
        assert api(path + "/exec", cmd)["exit_code"] == 0
    else:
        api(path + "/exec", cmd, expect=409)
    read("legacy")
    api(path + "/fs/write", {"path": file, "append": True, "content": "-mixed"})
    worker(new, "b")
    if not same_protocol:
        fresh = api("/v1/sandboxes", {"profile": "roll", "name": "fresh", "auto_start": True})
        assert fresh["assigned_node"] == "b"
    moved = api(path + "/migrate", {"target_node": "b"})
    assert moved["assigned_node"] == "b" and moved["lease_epoch"] > sandbox["lease_epoch"], moved
    read("legacy-mixed")
    assert api(path + "/keychain/roll.key")["value"] == "legacy-secret"
    assert "from-old" in json.dumps(api(path + "/db/query", {"sql": "SELECT v FROM records"}))
    api(path + "/fs/write", {"path": file, "append": True, "content": "-new"})
    api(path + "/keychain/roll.key", {"value": "written-by-new"}, "PUT")
    state = api(path)
    if not same_protocol:
        api(path + "/migrate", {"target_node": "a"}, expect=409)
        unchanged = api(path)
        assert (unchanged["state"], unchanged["assigned_node"], unchanged["lease_epoch"]) == (
            "running",
            "b",
            state["lease_epoch"],
        )
    assert api("/v1/nodes/a/drain", {})["state"] == "draining"
    stop(a)
    worker(new, "a")
    api("/v1/nodes/a/uncordon", {})
    moved = api(path + "/migrate", {"target_node": "a"})
    assert moved["assigned_node"] == "a" and moved["lease_epoch"] > state["lease_epoch"]
    stop(ctrl)
    controller(new)
    read("legacy-mixed-new")
    assert api(sleeping_path)["state"] == "hibernated"
    restored = api(sleeping_path + "/fs/read", {"path": file, "auto_wake": True})
    assert restored["content"] == "before-hibernation", restored
    assert api(path + "/keychain/roll.key")["value"] == "written-by-new"
    assert "from-old" in json.dumps(api(path + "/db/query", {"sql": "SELECT v FROM records"}))
    protocol = "same protocol" if same_protocol else "protocol 1 to 2"
    storage = "encrypted" if encrypted else "plain"
    print(f"PASS: {protocol}, {storage} workspace, mixed-version migration, Worker replacement and Controller restart")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--encrypted", action="store_true")
    parser.add_argument("--same-protocol", action="store_true", help="test two releases using the current Worker protocol")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp, ExitStack() as processes:
        run(args.old.resolve(), args.new.resolve(), Path(temp), processes, args.encrypted, args.same_protocol)
