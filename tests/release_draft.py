"""Exercise the actual draft-upload step offline with bash, jq and PyYAML."""

import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

import yaml


workflow = yaml.safe_load(Path(".github/workflows/release-linux.yml").read_text())
step = next(s for s in workflow["jobs"]["prepare"]["steps"] if s.get("id") == "candidate")
tag = "v1.2.3"

# The first list can be empty even after a successful create. Never contact GitHub.
stub = r"""
sleep() { :; }
gh() {
  case "$1 $2" in
    "api repos/example/test/git/ref/tags/$RELEASE_TAG") echo '{"type":"commit","sha":"abc"}' ;;
    "api --paginate")
      echo read >> "$RUNNER_TEMP/reads"
      if (( $(wc -l < "$RUNNER_TEMP/reads") <= HIDDEN_READS )); then echo '[[]]'
      else echo "[[$RELEASE]]"; fi ;;
    "release create") echo create >> "$RUNNER_TEMP/writes" ;;
    "release upload") echo upload >> "$RUNNER_TEMP/writes" ;;
    "api repos/example/test/releases/123") echo "$RELEASE" ;;
    *) echo "unexpected gh command: $*" >&2; return 1 ;;
  esac
}
"""


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def check(hidden_reads, *, writes, success, draft=True, prerelease=False, bad_digest=False):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        dist = root / "dist/release"
        dist.mkdir(parents=True)
        archives = [dist / f"rsandbox-{tag}-linux-{arch}.tar.gz" for arch in ("amd64", "arm64")]
        for file in archives:
            file.write_bytes(file.name.encode())
        sums = dist / "SHA256SUMS"
        sums.write_text("".join(f"{digest(f)}  {f.name}\n" for f in archives))
        assets = [
            dict(id=i, name=f.name, state="uploaded", digest="sha256:" + digest(f))
            for i, f in enumerate([*archives, sums], 1)
        ]
        if bad_digest:
            assets[0]["digest"] = "sha256:" + "0" * 64
        release = dict(id=123, tag_name=tag, draft=draft, prerelease=prerelease, assets=assets)
        (root / "writes").touch()
        output = root / "output"
        env = dict(
            GITHUB_REPOSITORY="example/test", GITHUB_SHA="abc", GITHUB_EVENT_NAME="push",
            BUILT_COMMIT="abc", PUBLISH="true", RELEASE_TAG=tag, GITHUB_OUTPUT=str(output),
            RELEASE_SNAPSHOT=workflow["env"]["RELEASE_SNAPSHOT"], RUNNER_TEMP=folder,
            RELEASE=json.dumps(release), HIDDEN_READS=str(hidden_reads),
        )
        result = subprocess.run(
            ["bash", "-e", "-o", "pipefail", "-c", stub + step["run"]],
            cwd=root, env=env, text=True, capture_output=True, timeout=10,
        )
        assert (result.returncode == 0) == success, result.stderr
        assert (root / "writes").read_text().splitlines() == writes, result.stderr
        assert output.exists() == success
        if success:
            values = dict(line.split("=", 1) for line in output.read_text().splitlines())
            candidate = json.loads(values["release"])
            assert candidate["id"] == release["id"] and values["source_commit"] == "abc"
            assert candidate["assets"] == sorted(assets, key=lambda a: a["name"])


if __name__ == "__main__":
    check(3, writes=["create", "upload"], success=True)
    check(99, writes=["create"], success=False)
    check(0, writes=["upload"], success=True)
    check(0, draft=False, writes=[], success=False)
    check(0, prerelease=True, writes=[], success=False)
    check(0, bad_digest=True, writes=["upload"], success=False)
    print("PASS: delayed visibility, timeout, draft reuse, public release, prerelease and digest mismatch")
