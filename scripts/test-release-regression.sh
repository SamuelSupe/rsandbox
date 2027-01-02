#!/usr/bin/env bash
# Run from the tagged source tree. Cargo's JSON manifest selects this build's test executables.
set -euo pipefail
: "${RSANDBOXD_TEST_POSTGRES_URL:?PostgreSQL HA tests need a temporary server}"
: "${RSANDBOXD_TEST_DATABASE_URL:?audit tests need an empty database}"
case "${1:-}" in
    debug) profile=(--all-features) ;;
    release) profile=(--release) ;;
    *) echo "Usage: $0 <debug|release>" >&2; exit 2 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tests=(--offline --locked --workspace --all-targets "${profile[@]}")
cargo test "${tests[@]}" --no-run --message-format=json-render-diagnostics > "$tmp/targets.json"
test_bin() {
    jq -ers --arg name "$1" '
        [.[] | select(.reason == "compiler-artifact" and .profile.test and
            .target.name == $name and .target.kind == ["test"]) | .executable] |
        if length == 1 then .[0] else error("missing or ambiguous test binary: " + $name) end
    ' "$tmp/targets.json"
}

# The normal runner may not own a cgroup subtree. Run that case under explicit delegation below.
hard=test_linux_cgroups_v2_hard_memory_oom_cpu_quota_pids_max_and_cgroupns
cargo test "${tests[@]}" --no-fail-fast -- --show-output --skip "$hard" 2>&1 | tee "$tmp/tests.log"
if grep -E 'SKIP pg_ha_e2e|skipping (pg_ha_|test_r2_p1_08)' "$tmp/tests.log"; then
    echo "PostgreSQL coverage is mandatory" >&2
    exit 1
fi
grep -F 'test pg_ha_audit_events_query_and_pagination ... ok' "$tmp/tests.log"
grep -F 'test test_pg_ha_ungraceful_crash_lease_expiry_orphan_recovery_and_cli_migrate ... ok' "$tmp/tests.log"
isolation=$(test_bin linux_isolation)
# Keep the delegated parent empty so cgroup v2 can enable controllers for the sandboxes.
sudo -n systemd-run --quiet --collect --wait --pipe --uid="$(id -u)" --working-directory="$PWD" \
    --property=Delegate=yes --property=DelegateSubgroup=supervisor \
    --setenv="PATH=$PATH" --setenv="HOME=$HOME" \
    "$isolation" --exact "$hard" --nocapture 2>&1 | tee "$tmp/cgroup.log"
grep -F '1 passed' "$tmp/cgroup.log"
if grep -F 'skipping real kernel cgroups' "$tmp/cgroup.log"; then
    echo "Delegated memory, CPU and pids enforcement is mandatory" >&2
    exit 1
fi
cargo test --offline --locked --workspace --doc "${profile[@]}"

if [[ $1 == debug ]]; then
    cargo clippy "${tests[@]}"
    exit 0
fi

# Opt-in performance tests run serially. live_s3 is exercised against both servers below.
cargo test "${tests[@]}" --no-fail-fast -- --ignored --skip live_s3_conditional_mutations \
    --test-threads=1 --show-output 2>&1 | tee "$tmp/opt-in.log"
for bench in bench_all_core bench_all_orch bench_vault_hot_paths bench_secret_redactor; do
    grep -F "$bench ... ok" "$tmp/opt-in.log"
done

repeat_tests() {
    local rounds=$1 binary=$2 expected=$3
    shift 3
    for ((i=1; i<=rounds; i++)); do
        if ! "$binary" "$@" --test-threads=2 >"$tmp/round.log" 2>&1 ||
           ! grep -qF "test result: ok. $expected passed;" "$tmp/round.log"; then
            cat "$tmp/round.log" >&2
            exit 1
        fi
    done
    echo "PASS: $rounds rounds of $*"
}
repeat_tests 20 "$(test_bin fs_and_fork)" 2 incomplete_snapshot interrupted_restore
repeat_tests 20 "$(test_bin p1_round2_regressions)" 3 missing_workspace_or_index snapshot_repair remote_snapshot_overwrite
repeat_tests 5 "$(test_bin p1_orch_regressions)" 3 background_session_writes stalled_session_stream pty_does_not_starve

live_s3_bin=$(test_bin live_s3)
release_bin_dir=$(jq -ers '
    [.[] | select(.reason == "compiler-artifact" and (.profile.test | not) and
        (.target.name == "rsandbox" or .target.name == "rsandboxd") and
        .target.kind == ["bin"]) | {name: .target.name, dir: (.executable | sub("/[^/]+$"; ""))}] |
    if ([.[].name] | unique | sort) == ["rsandbox", "rsandboxd"] and ([.[].dir] | unique | length == 1)
    then .[0].dir else error("missing or ambiguous release bin dir") end
' "$tmp/targets.json")
bash "$(dirname "$0")/test-release-stores.sh" "$live_s3_bin" \
    "${PREVIOUS_BIN_DIR:?previous stable binaries required}" "$release_bin_dir"
