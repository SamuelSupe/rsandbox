#!/usr/bin/env bash
# Compare the last stable release with this tag, using only disposable storage.
set -euo pipefail
live_s3=$1
old=$2
new=$3
tests_dir=$(cd "$(dirname "$0")/../tests" && pwd)
unset RSANDBOX_ROLL_STORE_URL RSANDBOX_TEST_UNSUPPORTED_DELETE
rolling() {
    python3 "$tests_dir/rolling_upgrade.py" "$old" "$new" --same-protocol
    python3 "$tests_dir/rolling_upgrade.py" "$old" "$new" --same-protocol --encrypted
}

python3 "$tests_dir/release_storage.py" "$old" "$new"
rolling
for backend in rustfs minio; do (
    export AWS_REGION=us-east-1
    AWS_ACCESS_KEY_ID="local$(openssl rand -hex 8)"
    AWS_SECRET_ACCESS_KEY=$(openssl rand -hex 24)
    export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
    if [[ $backend == rustfs ]]; then
        args=(-e "RUSTFS_ACCESS_KEY=$AWS_ACCESS_KEY_ID" -e "RUSTFS_SECRET_KEY=$AWS_SECRET_ACCESS_KEY"
              -e RUSTFS_CONSOLE_ENABLE=false
              rustfs/rustfs@sha256:b81d16a90ee25bd9511280127ca1471788c6e874cf0f0da759645f46b2dc1d74)
    else
        export RSANDBOX_TEST_UNSUPPORTED_DELETE=1
        args=(-e "MINIO_ROOT_USER=$AWS_ACCESS_KEY_ID" -e "MINIO_ROOT_PASSWORD=$AWS_SECRET_ACCESS_KEY"
              -e MINIO_BROWSER=off --entrypoint /opt/bitnami/minio/bin/minio
              bitnamilegacy/minio@sha256:8935e75fa5d11295c17171e4aa49efe390a1193cd7f12e4d21b92af9ffef09d7
              server /tmp/data)
    fi
    cid=$(sudo -n docker run --rm -d -p 127.0.0.1::9000 "${args[@]}")
    trap 'sudo -n docker stop -t 5 "$cid" >/dev/null 2>&1 || true' EXIT INT TERM
    RSANDBOX_S3_ENDPOINT="http://$(sudo -n docker port "$cid" 9000/tcp | sed -n '1p')"
    RSANDBOX_TEST_S3_URL="s3://rsandbox-test/gate-$(openssl rand -hex 8)"
    export RSANDBOX_S3_ENDPOINT RSANDBOX_TEST_S3_URL
    curl --silent --show-error --fail --retry 10 --retry-all-errors --retry-delay 1 --max-time 15 \
        --aws-sigv4 aws:amz:us-east-1:s3 -u "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \
        -X PUT "$RSANDBOX_S3_ENDPOINT/rsandbox-test"
    for ((i=1; i<=20; i++)); do
        "$live_s3" --ignored --exact live_s3_conditional_mutations --nocapture |
            grep -F 'test result: ok. 1 passed;'
    done
    echo "PASS: $backend, 20 conditional mutation races"
    export RSANDBOX_ROLL_STORE_URL="$RSANDBOX_TEST_S3_URL"
    rolling
); done
