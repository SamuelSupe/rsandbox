"""Exercise the real publication step with a local GitHub fixture and no credentials."""

import json
from pathlib import Path
import subprocess
import tempfile

import yaml


workflow = yaml.safe_load(Path(".github/workflows/release-linux.yml").read_text())
step = workflow["jobs"]["publish"]["steps"][0]["run"]
renderer = Path("scripts/render-release-notes.py").resolve()
names = ["Full regression (debug)", "Full regression (release)"] + [
    f"Native {arch} {suite}" for arch in ("amd64", "arm64")
    for suite in ("offline Python through MCP", "concurrent workload", "fault recovery")
]
stub = r"""
gh() {
    case "$*" in
        "api --paginate --slurp "*) echo "$JOBS" ;;
        "api -H Accept: application/vnd.github.raw+json "*) cat "$RENDERER" ;;
        "api repos/example/test/git/ref/tags/v1.2.3 --jq .object.sha") echo "$TAG_OBJECT" ;;
        "api repos/example/test/releases/123") echo "$RELEASE" ;;
        "api --method PATCH repos/example/test/releases/123 -F draft=false "*)
            echo publish >> "$RUNNER_TEMP/writes"
            cp "${8#body=@}" "$RUNNER_TEMP/notes" ;;
        *) echo "unexpected gh command: $*" >&2; return 1 ;;
    esac
}
"""


def job(name, conclusion="success", attempt=1):
    number = 100 * attempt + names.index(name)
    return dict(name=name, conclusion=conclusion, run_attempt=attempt, id=number,
                html_url=f"https://github.com/example/test/actions/runs/42/job/{number}")


def check(jobs, *, success=False, preview=False, tag="abc", changed_asset=False):
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        summary = root / "summary"
        release = dict(id=123, tag_name="v1.2.3", draft=not preview, prerelease=False, assets=[])
        verified = json.dumps(release, separators=(",", ":"))
        if changed_asset:
            release["assets"].append(dict(id=99, name="extra"))
        env = dict(
            GITHUB_REPOSITORY="example/test", GITHUB_SERVER_URL="https://github.com", GITHUB_RUN_ID="42",
            PUBLISH="false" if preview else "true", GITHUB_STEP_SUMMARY=str(summary),
            RELEASE_TAG="v1.2.3", VERIFIED_RELEASE=verified, RELEASE=json.dumps(release),
            RELEASE_SNAPSHOT=workflow["env"]["RELEASE_SNAPSHOT"], VERIFIED_TAG_OBJECT="abc",
            TAG_OBJECT=tag, SOURCE_COMMIT="abc", RUNNER_TEMP=folder, TMPDIR=folder, RENDERER=str(renderer),
            JOBS=json.dumps([{"jobs": jobs[:4]}, {"jobs": jobs[4:]}]),
        )
        result = subprocess.run(["bash", "-e", "-o", "pipefail", "-c", stub + step],
                                cwd=root, env=env, text=True, capture_output=True, timeout=10)
        writes = root / "writes"
        assert (result.returncode == 0) == success, (result.stderr, result.stdout)
        assert writes.exists() == (success and not preview), jobs
        if success:
            if not preview:
                assert writes.read_text().splitlines() == ["publish"]
            notes = (summary if preview else root / "notes").read_text()
            assert "https://github.com/example/test/actions/runs/42)" in notes
            for arch in ("amd64", "arm64"):
                name = f"Native {arch} offline Python through MCP"
                latest = max((j for j in jobs if j["name"] == name), key=lambda j: j["run_attempt"])
                assert latest["html_url"] in notes


if __name__ == "__main__":
    passed = [job(name) for name in names]
    check(passed, success=True)
    check(passed, success=True, preview=True)
    for i, name in enumerate(names):
        check(passed[:i] + passed[i+1:])
        check([job(name, "failure", 2)] + passed)
    check(passed + [job(names[0], "cancelled", 2)])
    check(passed + [job(names[-1], "skipped", 2)])
    check(passed + [job(names[2], "failure", 2), job(names[2], "success", 3)], success=True)
    check(passed, tag="moved")
    check(passed, changed_asset=True)
    print("PASS: 8 mandatory jobs, latest attempts, cancellation, skip, tag/asset changes and read-only preview")
