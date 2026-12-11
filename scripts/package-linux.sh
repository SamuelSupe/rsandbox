#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 4 || ! $1 =~ ^v[0-9]+[.][0-9]+[.][0-9]+(-[A-Za-z0-9.-]+)?$ ]]; then
    echo "Usage: $0 <release> <amd64-bin-dir> <arm64-bin-dir> <output-dir>" >&2
    exit 2
fi

release=$1
amd64_bins=$(realpath "$2")
arm64_bins=$(realpath "$3")
output=$4
case $(uname -m) in
    x86_64) image_tool="$amd64_bins/rsandbox" ;;
    aarch64) image_tool="$arm64_bins/rsandbox" ;;
    *) echo "Packaging requires an amd64 or arm64 Linux host." >&2; exit 2 ;;
esac

# Docker Official Image python:3.13.17-alpine3.23, pinned to its multi-platform index.
python_image=docker.io/library/python@sha256:df8241c52fff8aefebb789ce9e140fb20e9f1f1ff9e5bca28b2064831eb6ff04
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
archives=()

package() {
    local arch=$1 bins=$2 package_name="rsandbox-$release-linux-$1"
    local home="$stage/image-$arch" rootfs="$stage/image-$arch/images/python/rootfs"
    local package_dir="$stage/$package_name"
    mkdir "$package_dir"
    install -m 755 "$bins/rsandbox" "$bins/rsandboxd" "$package_dir/"
    env -u RSANDBOX_STORE_URL "$image_tool" --home "$home" --sync-mode off \
        image pull "$python_image" --platform "linux/$arch" --as python
    test -x "$rootfs/usr/local/bin/python3"
    tar -C "$rootfs" --sort=name --numeric-owner --owner=0 --group=0 --mtime=@0 \
        -czf "$package_dir/rsandbox-default-rootfs.tar.gz" .
    tar -C "$stage" -czf "$stage/$package_name.tar.gz" "$package_name"
    archives+=("$package_name.tar.gz")
}

package amd64 "$amd64_bins"
package arm64 "$arm64_bins"
(cd "$stage" && sha256sum "${archives[@]}" > SHA256SUMS)
mkdir -p "$output"
for artifact in "${archives[@]}" SHA256SUMS; do
    install -m 644 "$stage/$artifact" "$output/$artifact"
done
