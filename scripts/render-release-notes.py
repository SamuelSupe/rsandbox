"""Read a Release draft body from stdin and write it with verified Linux notes."""

import argparse
import re
import sys
from urllib.parse import urlsplit


START = "<!-- rsandbox:linux-release:start -->"
END = "<!-- rsandbox:linux-release:end -->"
TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$")
_FORBIDDEN_URL_CHARS = re.compile(r"[\s<>()\[\]`\"'\\\x00-\x1f\x7f]")


def _validate_tag(tag):
    if not isinstance(tag, str) or not TAG_RE.fullmatch(tag):
        raise ValueError(f"Invalid release tag {tag!r}: expected vMAJOR.MINOR.PATCH[-prerelease]")
    return tag


def _validate_https_url(value, label):
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {label}: must be a non-empty https:// URL")
    if _FORBIDDEN_URL_CHARS.search(value):
        raise ValueError(f"Invalid {label}: contains forbidden whitespace, control, or Markdown characters")
    parsed = urlsplit(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError(f"Invalid {label}: must be an https:// URL without embedded credentials")
    return value.rstrip("/") if label == "repository" else value


def render(body, repository, tag, arm64_log, amd64_log, stability_run=None):
    repository = _validate_https_url(repository, "repository")
    tag = _validate_tag(tag)
    arm64_log = _validate_https_url(arm64_log, "arm64_log")
    amd64_log = _validate_https_url(amd64_log, "amd64_log")
    if stability_run is not None:
        stability_run = _validate_https_url(stability_run, "stability_run")
    downloads = f"{repository}/releases/download/{tag}"
    stability = f"- [Full regression, concurrency and recovery logs]({stability_run})\n" if stability_run else ""
    block = f"""{START}
## Linux downloads

Download your architecture's archive and `SHA256SUMS`, then transfer both files to the offline Linux host.

- [Linux ARM64 (AArch64)]({downloads}/rsandbox-{tag}-linux-arm64.tar.gz)
- [Linux AMD64 (x86_64)]({downloads}/rsandbox-{tag}-linux-amd64.tar.gz)
- [SHA256SUMS]({downloads}/SHA256SUMS)

## Offline installation

Run these commands from the directory containing the two downloaded files. The host must enable unprivileged user namespaces. See the [installation requirements]({repository}/blob/{tag}/docs/getting-started.md#install-the-linux-binaries).

```sh
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported Linux architecture" >&2; exit 1 ;;
esac
archive="rsandbox-{tag}-linux-$arch.tar.gz"
package="${{archive%.tar.gz}}"

awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --check &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 755 "$package/rsandbox" "$package/rsandboxd" "$HOME/.local/bin/" &&
  install -m 644 "$package/rsandbox-default-rootfs.tar.gz" "$HOME/.local/bin/" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rsandbox --version &&
  rsandboxd --version
```

## Offline acceptance

Both Linux archives passed installation and Python script execution through MCP on their native architectures with only loopback available.

- [ARM64 acceptance log]({arm64_log})
- [AMD64 acceptance log]({amd64_log})
{stability}{END}"""
    start, end = body.find(START), body.find(END)
    if start == end == -1:
        gap = ""
        if body and not body.endswith("\n\n"):
            gap = "\n" if body.endswith("\n") else "\n\n"
        return body + gap + block + "\n"
    if start == -1 or end <= start or body.count(START) != 1 or body.count(END) != 1:
        raise ValueError("Expected one complete generated Linux release section")
    return body[:start] + block + body[end + len(END):]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository")
    parser.add_argument("tag")
    parser.add_argument("arm64_log")
    parser.add_argument("amd64_log")
    parser.add_argument("--stability-run")
    args = parser.parse_args()
    body = sys.stdin.buffer.read().decode("utf-8")
    notes = render(body, args.repository, args.tag, args.arm64_log, args.amd64_log, args.stability_run)
    sys.stdout.buffer.write(notes.encode("utf-8"))
