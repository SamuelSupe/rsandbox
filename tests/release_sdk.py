"""Require the SDK unit and live suites to run with the installed candidate."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

from offline_release import install, standalone


def verify(report, label):
    tree = ET.parse(report)
    cases = tree.findall(".//testcase")
    assert cases and not tree.findall(".//skipped"), f"{label}: missing or skipped tests"
    print(f"PASS: {label}, {len(cases)} tests")


if __name__ == "__main__":
    archive, sdks = map(Path, sys.argv[1:])
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        bins = install(archive.resolve(), root)
        with standalone(bins, root) as (base, _, token, _):
            env = dict(os.environ, RSANDBOX_E2E_URL=base, RSANDBOX_E2E_TOKEN=token,
                       RSANDBOX_E2E_PROFILE="default")
            for suite in ("unit", "e2e"):
                ts = root / f"{suite}-ts.xml"
                py = root / f"{suite}-py.xml"
                subprocess.run([
                    "node", "--test", "--test-reporter=tap", "--test-reporter-destination=stdout",
                    "--test-reporter=junit", f"--test-reporter-destination={ts}", f"tests/{suite}.test.mjs",
                ], env=env, cwd=sdks / "typescript", check=True, timeout=240)
                verify(ts, f"TypeScript {suite}")
                subprocess.run([
                    sys.executable, "-m", "pytest", "-q", f"--junitxml={py}", f"tests/test_{suite}.py",
                ], env=env, cwd=sdks / "python", check=True, timeout=240)
                verify(py, f"Python {suite}")
