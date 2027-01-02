#!/usr/bin/env bash
# Run a single native gate from a verified archive. No runner credentials or external network.
set -euo pipefail
suite=$1
archive=$2
stage=$(mktemp -d /var/tmp/rsandbox-package.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT

install -m 644 "$archive" "$stage/"
install -m 644 tests/{offline_release,release_storage,release_stability}.py "$stage/"
if [[ $suite == recovery ]]; then
    mkdir "$stage/disk"
    cc -Wall -Werror -fPIC -shared tests/restore_crash.c -o "$stage/restore_crash.so" -ldl
fi
chmod 755 "$stage"
cd "$stage"
sudo -n unshare --net --mount --propagation private -- bash -euc '
    ip link set lo up
    ip -br address show
    test -z "$(ip -4 route show)"
    test -z "$(ip -6 route show default)"
    if ip -4 route get 192.0.2.1; then exit 1; fi
    if [[ $1 == recovery ]]; then
        mount -t tmpfs -o "size=48m,mode=0700,uid=$(id -u nobody),gid=$(id -g nobody)" tmpfs disk
    fi
    if [[ $1 == offline ]]; then
        set -- offline_release.py "$2"
    else
        set -- release_stability.py "$1" "$2"
    fi
    exec setpriv --reuid nobody --regid "$(id -g nobody)" --clear-groups --no-new-privs \
        env -i PATH=/usr/local/bin:/usr/bin:/usr/sbin:/bin:/sbin python3 -u "$@"
' release-test "$suite" "$(basename "$archive")"
