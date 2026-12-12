"""Storage checks for the CLI from the candidate archive."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import random
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time


class Workspace:
    def __init__(self, bins, home, *, store=None, key=None):
        self.home = home
        self.env = dict(os.environ, RSANDBOX_MASTER_KEY=key or secrets.token_hex(32))
        self.command = [bins / "rsandbox", "--home", home, "--json", "--sync-mode"]
        self.command += ["manual", "--store-url", store] if store else ["off"]

    def create(self, encrypted):
        image = self.home / "tiny"
        (image / "bin").mkdir(parents=True)
        (image / "bin/demo").write_text("local test image\n")
        self.run("image", "import", "tiny", "--from", image)
        return self.run("create", "--image", "tiny", "--name", "box", "--quota-mb", "96",
                        *(["--encrypted"] if encrypted else []))["id"]

    def run(self, *args, content=None, full=False, retry_busy=False):
        deadline = time.monotonic() + 30
        delay = 0.005
        while True:
            proc = subprocess.run(self.command + list(args), input=content, capture_output=True,
                                  env=self.env, timeout=45)
            if full:
                assert proc.returncode > 0 and b"os error 28" in proc.stdout + proc.stderr, (
                    args, proc.returncode, proc.stderr[:300], proc.stdout[:300],
                )
                return
            result = json.loads(proc.stdout)
            if proc.returncode == 0:
                assert result["ok"], result
                return result["data"]
            # A busy lock means the operation never started. Other errors can have ambiguous outcomes.
            if not retry_busy or result["error"]["code"] != "SANDBOX_BUSY" or time.monotonic() >= deadline:
                raise RuntimeError((args, result))
            time.sleep(random.uniform(0, delay))
            delay = min(0.25, 2 * delay)

    def read(self, box="box"):
        data = self.run("fs", "read", box, "state")
        assert not data["truncated"]
        return data["content"]


def concurrent_appends(bins):
    for encrypted in (False, True):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Workspace(bins, Path(tmp))
            ws.create(encrypted)
            ws.run("fs", "write", "box", "state", "--stdin", content=b"")
            barrier = threading.Barrier(7, timeout=60)

            def writer(i):
                for batch in range(12):
                    barrier.wait()
                    if i == 6:
                        ws.run("snapshot", "create", "box", f"copy-{batch}", retry_busy=True)
                    else:
                        for n in range(batch * 100 // 12, (batch + 1) * 100 // 12):
                            ws.run("fs", "write", "box", "state", "--append", "--content", f"{i}:{n}\n",
                                   retry_busy=True)

            with ThreadPoolExecutor(max_workers=7) as pool:
                list(pool.map(writer, range(7)))
            final = ws.read()
            assert len(final.splitlines()) == 600
            assert set(final.splitlines()) == {f"{i}:{n}" for i in range(6) for n in range(100)}
            previous = ""
            for batch in range(12):
                ws.run("snapshot", "restore", "box", f"copy-{batch}")
                current = ws.read()
                # The barrier bounds the prefix even if the snapshot wins every race.
                lines = len(current.splitlines())
                assert 6 * (batch * 100 // 12) <= lines <= 6 * ((batch + 1) * 100 // 12), (batch, lines)
                assert not current or current.endswith("\n")
                assert current.startswith(previous) and final.startswith(current), batch
                previous = current
            print(f"PASS: encrypted={encrypted}, 600 unique appends, 12 consistent snapshots")


def crash_at_commit(ws):
    ws.run("fs", "write", "box", "state", "--content", "snapshot")
    ws.run("keychain", "set", "box", "proof", "--value", "snapshot")
    ws.run("snapshot", "create", "box", "stable")
    for _ in range(10):
        for phase, expected in (("before", "live"), ("after", "snapshot")):
            ws.run("fs", "write", "box", "state", "--content", "live")
            ws.run("keychain", "set", "box", "proof", "--value", "live")
            proc = subprocess.run(
                ws.command + ["snapshot", "restore", "box", "stable"],
                env=dict(ws.env, LD_PRELOAD=str(Path("restore_crash.so").resolve()), RESTORE_CRASH=phase),
                timeout=30, capture_output=True,
            )
            assert proc.returncode == -signal.SIGKILL, (phase, proc.returncode, proc.stderr[:300])
            # The first open completes recovery. A second open must observe the same generation.
            for _ in range(2):
                assert ws.read() == expected, phase
                assert ws.run("keychain", "get", "box", "proof")["value"] == expected, phase


def disk_full(ws, disk):
    first, second = "A" * (1024 * 1024), "B" * (1024 * 1024)
    write = ("fs", "write", "box", "state", "--stdin")
    save = ("snapshot", "create", "box", "stable")
    restore = ("snapshot", "restore", "box", "stable")
    ws.run(*write, content=first.encode())
    ws.run(*save)
    ws.run(*write, content=second.encode())
    free = shutil.disk_usage(disk).free
    assert 16 * 1024**2 < free <= 48 * 1024**2
    with tempfile.TemporaryFile(dir=disk) as filler:
        os.posix_fallocate(filler.fileno(), 0, free - 128 * 1024)
        ws.run(*write, content=first.encode(), full=True)
        assert ws.read() == second
        for args in (save, restore):
            ws.run(*args, full=True)
            assert ws.read() == second
    ws.run(*restore)
    assert ws.read() == first
    ws.run(*write, content=second.encode())
    ws.run(*save)
    ws.run(*write, content=first.encode())
    ws.run(*restore)
    assert ws.read() == second


def storage_failures(bins, disk):
    assert disk.is_mount() and shutil.disk_usage(disk).total == 48 * 1024**2
    for encrypted in (False, True):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Workspace(bins, Path(tmp))
            ws.create(encrypted)
            crash_at_commit(ws)
        with tempfile.TemporaryDirectory(dir=disk) as tmp:
            ws = Workspace(bins, Path(tmp))
            ws.create(encrypted)
            disk_full(ws, disk)
        print(f"PASS: encrypted={encrypted}, 10 rollbacks, 10 roll-forwards, 3 ENOSPC failures and retries")


def upgrade_snapshots(root, writer, reader, current, encrypted):
    options = dict(key=secrets.token_hex(32), store=(root / "bucket").as_uri())
    source = Workspace(writer, root / "source", **options)
    target = Workspace(reader, root / "target", **options)
    upgraded = Workspace(current, target.home, **options)
    sid = source.create(encrypted)
    write = ("fs", "write", sid, "state", "--content")
    save = ("snapshot", "create", sid, "stable")
    restore = ("snapshot", "restore", sid, "stable")
    source.run(*write, "original")
    source.run("sync", "push", sid)
    source.run(*save)
    for node in (Workspace(reader, source.home, **options), target):
        alias = "remote-copy" if node is target else "local-copy"
        if node is target:
            node.run("sync", "pull", sid)
        node.run(*write, "unrelated")
        node.run(*restore)
        assert node.read(sid) == "original"
        node.run("fork", sid, "--from-snapshot", "stable", "--name", alias)
        assert node.read(alias) == "original"
        node.run("fs", "write", alias, "state", "--content", "independent")
        assert node.read(sid) == "original"

    # Upgrade a reader with a same-size corrupt snapshot cache, then change the remote generation.
    cache = target.home / "sandboxes" / sid / "snapshots/stable/workspace/state"
    data = cache.read_bytes()
    cache.write_bytes(bytes([data[0] ^ 1]) + data[1:])
    upgraded.run(*write, "unrelated")
    upgraded.run(*restore)
    assert upgraded.read(sid) == "original"
    source.run(*write, "version2")
    source.run(*save)
    upgraded.run(*restore)
    assert upgraded.read(sid) == "version2"
    source.run("snapshot", "rm", sid, "stable")
    proc = subprocess.run(upgraded.command + list(restore), env=upgraded.env, capture_output=True, timeout=45)
    assert proc.returncode == 3 and json.loads(proc.stdout)["error"]["code"] == "SNAPSHOT_NOT_FOUND", proc
    assert upgraded.read(sid) == "version2" and upgraded.read("remote-copy") == "independent"
    print(f"PASS: {writer.name} to {reader.name}, encrypted={encrypted}, local/remote snapshots and cache repair")


if __name__ == "__main__":
    old, new = (Path(arg).resolve() for arg in sys.argv[1:])
    for encrypted in (False, True):
        for writer, reader in ((old, new), (new, old)):
            with tempfile.TemporaryDirectory() as tmp:
                upgrade_snapshots(Path(tmp), writer, reader, new, encrypted)
