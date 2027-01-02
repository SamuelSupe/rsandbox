# rsandbox

**English** · [简体中文](README.zh-CN.md)

rsandbox is a rootless Linux execution sandbox for AI agents. Use the daemonless `rsandbox` CLI on one host, or run `rsandboxd` to manage sandboxes through a web console, REST API, or Model Context Protocol (MCP).

[Website](https://samuelsupe.github.io/rsandbox/) · [Getting started](https://samuelsupe.github.io/rsandbox/getting-started.html) · [Architecture](https://samuelsupe.github.io/rsandbox/architecture.en.html) · [Releases](https://github.com/SamuelSupe/rsandbox/releases) · [Python SDK](sdks/python/README.md) · [TypeScript SDK](sdks/typescript/README.md)

<p align="center">
  <a href="https://samuelsupe.github.io/rsandbox/assets/video/rsandbox-90s-en.mp4">
    <img src="docs/assets/video/rsandbox-cover-en.jpg" width="800" alt="rsandbox — Give AI room to run. A Linux sandbox for AI agents."><br>
    <strong>▶ Watch the film · 1:30</strong>
  </a>
</p>

## Architecture

![rsandbox architecture showing the daemonless CLI, Controller, Worker, Linux sandbox runtime, and persistent storage](docs/rsandbox-architecture.svg)

- **CLI.** The `rsandbox` binary manages images, sandboxes, files, snapshots, and execution directly on a Linux host. Structured JSON results and an agent-safe tool schema are available for programmatic use.
- **Controller.** The `rsandboxd` control plane serves the console, REST, and MCP. It manages profiles, scheduling, warm pools, and leases. It can persist state locally or use PostgreSQL for active-active deployments.
- **Worker.** Each worker executes commands inside Linux namespaces and manages local caches, sessions, background services, and checkpoints. Standalone mode runs the Controller and Worker in one process.
- **Storage.** The runtime uses a read-only root filesystem by default and a writable `/workspace`. An optional object store holds images, versioned checkpoints, snapshots, and volumes. A conditional manifest update commits a checkpoint. Existing sandboxes retain their pinned image digest if an alias changes.

## Install

Download the Linux archive for `amd64` (x86-64) or `arm64` (AArch64) and verify it against `SHA256SUMS` from the same release. Keep `rsandbox-default-rootfs.tar.gz` beside the installed `rsandbox` and `rsandboxd` binaries. That archive provides Alpine and Python 3.13 for new `default` sandboxes, including on offline hosts. The execution host requires glibc 2.39 or newer and unprivileged user namespaces. [Offline installation](docs/getting-started.md#install-the-linux-binaries) · [Latest release](https://github.com/SamuelSupe/rsandbox/releases/latest)

To build from source, use Linux, Rust 1.88 or newer, a C toolchain, and Node.js 20 or newer for the console.

```sh
git clone https://github.com/SamuelSupe/rsandbox.git
cd rsandbox
(cd ui && npm ci && npm run build)
cargo build --locked --release --workspace --bins
export PATH="$PWD/target/release:$PATH"
```

To assemble Linux release archives, build both Linux targets and pass their binary directories to `scripts/package-linux.sh <release> <amd64-bin-dir> <arm64-bin-dir> <output-dir>`. The script fetches the pinned Python image for each architecture from the registry and writes both packages and `SHA256SUMS`. Registry access is required when building the packages.

### Publish a Linux release

Update the `rsandbox` and `rsandbox-orch` Cargo versions, then push the matching tag to GitHub. The example below uses `v0.5.9` for the next patch release. The [Publish Linux Release workflow](.github/workflows/release-linux.yml) builds the console and both Linux targets with Rust 1.100.1, bundles the pinned Python images, and uploads both archives and `SHA256SUMS` to a GitHub Release draft.

Check `git remote -v` first. The example assumes `origin` points to GitHub. If your GitHub remote has a different name, use that name in `git push`.

```sh
tag=v0.5.9
git tag -a "$tag" -m "rsandbox $tag"
git push origin "$tag"
```

The draft must pass [eight release checks](docs/E2E_TEST_CHECKLIST.md#release-stability). Two AMD64 jobs test the tagged workspace in debug and release mode, including the console, PostgreSQL, kernel limits, storage and upgrades. Each native Linux architecture adds three jobs using the verified draft archive.

- Install from scratch with only loopback available and run a Python script through MCP. Then run the TypeScript and Python SDK suites against the installed binaries.
- Exercise concurrent writes, snapshots, persistent Shell and Python sessions, and a sustained mixed workload.
- Interrupt restores, fill an isolated filesystem and restart the service 30 times. Verify files, SQLite and Keychain after recovery.

Publication requires every job's latest result to be successful. A failed, missing, skipped or cancelled check leaves the release in draft. The workflow rechecks the tag and assets before adding versioned download links, architecture-aware installation commands, both native acceptance logs and the stability run to the release notes.

If GitHub takes time to list a new draft, the workflow retries the lookup with up to 63 seconds of backoff. If the lookup still fails, rerun the failed jobs to reuse the original build. To rebuild the packages, rerun all jobs for the tag.

For an existing draft or public release, run `gh workflow run release-linux.yml --ref main -f tag="$tag" -f publish=false` to run the same checks and preview the notes. The workflow uses the gate from the default branch and the source, SDKs and archives for the specified tag. Set `publish=true` only to publish an existing draft after all checks pass.

## Run a sandbox

```sh
export RSANDBOX_HOME="$(mktemp -d)"
rsandbox --json create --name hello --quota-mb 256
rsandbox --json exec hello --timeout-ms 10000 -- /bin/sh -c 'echo hello rsandbox'
rsandbox --json fs write hello /workspace/task.txt --content "hello sandbox"
rsandbox --json snapshot create hello first-checkpoint
rsandbox --json tool-schema --format openai --agent-safe
```

With local storage, the CLI imports the bundled image on first create if `default` is missing. When using an object store, publish the default image explicitly with `rsandbox image bootstrap default`. Source builds without the bundle use that command to download Alpine. You can also import a local archive or pull an OCI image directly from a registry.

```sh
rsandbox --json image pull docker.io/library/python:3.12-slim --as python
rsandbox --json create --name python-agent --image python
```

Use `--platform` to select an image architecture and `--force` to update an existing alias. For a private registry, set `RSANDBOX_OCI_USERNAME` and pass the password through `--password-stdin`.

## Single-node and multi-node orchestration

Start a standalone Controller and Worker with one data directory. Generate an admin token and set `RSANDBOXD_API_TOKEN` in both terminals.

```sh
data_dir="$(mktemp -d)"
rsandboxd standalone --listen 127.0.0.1:8080 --data-dir "$data_dir"
```

The standalone Worker seeds a missing `default` from the bundle when no object store is configured. For a source build or earlier release, prepare the Worker image with `rsandbox --home "$data_dir/worker" image bootstrap default` before starting the daemon.

In a second terminal, register a profile and start a sandbox.

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
rsandboxd ctl sandbox up --profile default --name agent-01
rsandboxd ctl sandbox exec agent-01 --stream -- /bin/sh -c 'echo ready'
```

Open `http://127.0.0.1:8080/ui/` and sign in with the admin token. The workbench supports files, SQLite, snapshots, interactive terminals, persistent sessions, and background services. The default SQLite database is `/workspace/data.db`. Sessions preserve their working directory and environment between calls. A fork starts with the chosen workspace or snapshot and can be modified independently. Keychain entries are excluded by default.

In [v0.5.6](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.6), the Worker waits for the interactive terminal (PTY) to release its startup lock before reporting it ready. This fixes an intermittent “sandbox is busy” error on the first file write. You can read and write files, run commands and take checkpoints while the terminal stays open. Upgrade the Worker binaries, or restart standalone mode with the new binaries, to pick up the fix.

In [v0.5.7](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.7), runtime isolation, storage durability, orchestration security, and query performance are hardened end-to-end: Seccomp-BPF blocks TTY injection (`TIOCSTI`/`TIOCLINUX`) and non-netns socket families, `CliBound` proxy verification closes half-closed `SHUT_WR` FD reclamation and locks non-standard `PATH`/CLI ancestor trees under `--writable-rootfs`, encrypted/plaintext filesystem and SQLite paths eliminate symlink TOCTOU and keep temporary SQLite storage in memory with catalog filtering, object-backed RW volumes enforce storage-level CAS fencing (`_volumes/`), OIDC tracks revoked session IDs on logout while the secret redactor folds line-wrapped Base64 and JSON numbers, SDK/UI clients enforce single-segment URL validation and scoped 403 direct fallback, PostgreSQL audit filtering gains composite indexes (up to 437× faster on 100k rows), and all 44 documented invariants are verified with Z3 `QF_BV` Seccomp proofs and deterministic property tests.

In [v0.5.8](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.8), a full-repository deep review resolves 48 security, stability, and generalization findings (plus 2 independent verification catches) across the runtime, storage, orchestrator, SDKs, console, and release scripts: Stage 1 overlay packing is strictly `dirfd`-anchored against live `upper` symlink swaps (`RT-01`), OCI and bootstrap HTTP requests unify on a single-resolution `PublicOnlyResolver` with RFC 6890 SSRF blocking (`RT-02`), a shared confined I/O module (`src/storage/confined.rs`) eliminates symlink/FIFO TOCTOU while enforcing per-file `cipher_sha256` rollback protection, POSIX `sync_dir` crash barriers, and `LocalBucketStore` CAS linearizability, SQLite closes `AS window` catalog-rewrite bypasses and installs pre-allocation heap limits, `rsandboxd` makes Vault/file token refresh and OIDC revocation fail-closed and blocks direct-worker Vault keychain writes/reads, interactive PTY WebSockets replace `?ticket=` query parameters with first-frame JSON authentication (`{"type":"auth","ticket":"..."}`, `SU-05`), direct-worker pre-exec fallback prioritizes the structured `X-Rsandbox-Fallback-Safe: pre-exec` header (`SU-13`), and all 415 OrbStack Linux tests pass with zero warnings.

For multi-node deployments, run `rsandboxd controller` and `rsandboxd worker` separately. Configure the same private cluster token and object store on the Controller and Workers. An externally bound Controller requires an API token or OIDC, and its MCP endpoints require a separate MCP token. To use a browser terminal, make each Worker's advertised address reachable from the browser. Serve the Worker over HTTPS when the console uses HTTPS so the terminal can connect over WSS.

For Controller HA, run replicas against a shared PostgreSQL database and the same object store. A reconcile leader handles lifecycle recovery, and the database coordinates ownership and global capacity. Workers and command-line clients can use a load balancer URL or a comma-separated list of Controller URLs. Use `rsandboxd migrate-state` to import existing file-based Controller state. [Getting started](https://samuelsupe.github.io/rsandbox/getting-started.html)

### Console OIDC and RBAC

The console supports OIDC Authorization Code with PKCE, encrypted session cookies, and audit records with an `actor` field. Configure an issuer, client ID, callback URL, and role mappings. An `admin` can manage sandboxes and use the MCP playground. A `viewer` can inspect state, with execution, credential access, and state changes restricted. Use `--oidc-disable-token-login=true` to hide the token form while retaining configured API bearer authentication. [OIDC configuration example](https://samuelsupe.github.io/rsandbox/getting-started.html#enable-oidc-and-role-based-access)

### Rolling upgrades and recovery

Upgrade the Controller first, keeping its state and encryption keys. Start a new Worker, then migrate sandboxes or drain each old Worker before replacing its binaries. The Controller checks target capabilities before moving a sandbox that uses versioned objects. An old Worker that lacks the required fencing protocol must reconnect and confirm shutdown before the Controller can evacuate its sandbox.

With object storage configured, a replacement Worker can restore the latest committed checkpoint. A standalone restart can also recover pending writes from a valid local cache. A request may return `OUTCOME_UNKNOWN` if the Controller cannot confirm whether a Worker completed a command or write. Check the result before retrying it. For reproducible upgrade scenarios and backend requirements, see the [E2E checklist](docs/E2E_TEST_CHECKLIST.md).

When periodic checkpoints are enabled, open sessions remain eligible even between commands because background jobs can still write to disk. Keep consuming session output while a command runs. If the client stalls until the execution deadline, the session can fail and must be reopened. If concurrent CLI writers receive `SANDBOX_BUSY`, retry with backoff and jitter.

If a workspace or its encrypted index disappears, even a forced push fails. A running command can also fail during writeback if its encrypted workspace or mounted volume lost data. Keep the local cache and recovery files together. Restore missing files before retrying recovery. If you choose to replace local changes with the last remote revision, back up the cache first and run `rsandbox sync pull <sandbox> --force`.

Starting in [v0.5.5](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.5), restore and fork verify a SHA-256 digest of new local snapshots, including the writable layer and Keychain when present. A damaged remote cache can be downloaded again. If refreshing it could discard the only copy of a writable layer, preserve the snapshot directory and repair the missing files first. Older local snapshots retain their file count and byte checks. Create a new snapshot from known good data for protection against same-size changes.

## Native MCP server and SDKs

Create a `SandboxType` to expose a scoped tool catalog. The global Streamable HTTP endpoint at `/mcp` lists registered tools. The pinned endpoint at `/mcp/sandboxes/{id}` exposes the selected sandbox's tools. Stateful tools can wake hibernated sandboxes, and ephemeral tools provision a sandbox for the call. Lifecycle management stays on the Controller API.

```sh
rsandboxd ctl type init-standard --name workspace --profile default --db /workspace/data.db
rsandboxd ctl sandbox up --type workspace --name session-01
rsandboxd mcp-stdio --url http://127.0.0.1:8080 --sandbox session-01 --token "$RSANDBOXD_API_TOKEN"
```

The standard tool catalog exposes workspace files and SQLite. Use `--read-only` to omit writes or `--no-sqlite` for files only. The SDKs support files, streamed execution, sessions, services, snapshots, and forks. Download the v0.5.2 SDK distributions from GitHub Releases. [SDK downloads](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.2) · [Python SDK](sdks/python/README.md) · [TypeScript SDK](sdks/typescript/README.md)

For offline Python scripts, create a sandbox using the **Coding Agent** preset and the `default` profile. On the sandbox MCP endpoint, use `fs_write` to add `task.py` and call `shell_exec` with `{"code":"python3 /workspace/task.py"}`. The **Data Analyst** preset exposes `python_exec` for a persistent Python session.

## Isolation, networking, and secrets

- **Runtime.** Linux namespaces isolate processes, mounts, and networking. The runtime applies Landlock and seccomp restrictions, and can enforce CPU, memory, and process limits with a delegated cgroup v2 subtree. Use `--cgroup-mode required` when those limits must be enforced.
- **Network.** A new sandbox has no default external route. Bind network access to a trusted executable with `rsandbox cli bind-net` or `rsandbox cli install`. Domain allowlists validate HTTP Host or TLS SNI. Explicit `tcp://` and CIDR rules enable approved raw TCP traffic.
- **Encrypted workspaces.** Use `--encrypted` with a configured key-encryption key. Plaintext workspace data is available to sandbox processes through a private `tmpfs`. Host and object-store workspace files are encrypted. `rsandbox key-rotate` rewraps the data key.
- **Data volumes.** Mount datasets and writable object-backed volumes under `/data/<name>`. Use a dedicated prefix for each writable volume. Lease fencing coordinates writers, and checkpoint manifests record committed data.
- **Keychain and Vault.** The sandbox Keychain encrypts values and can resolve `vault://` references at execution time. Keychain reads are restricted to authorized management paths. Vault and OpenBao can also supply Controller, Worker, and storage credentials and use a projected Kubernetes ServiceAccount token. [Vault configuration example](https://samuelsupe.github.io/rsandbox/getting-started.html#configure-vault-or-openbao)

See the [runtime and storage invariants](docs/INVARIANTS_AND_PROOFS.md) for the conditions behind these guarantees.

## Test

Build the console before testing the embedded UI. Run the workspace suite on Linux to exercise the runtime.

```sh
(cd ui && npm ci && npm run typecheck && npm test && npm run build)
cargo test --locked --workspace --all-targets --all-features --no-fail-fast
(cd sdks/typescript && npm ci && npm run test:unit)
(cd sdks/python && uv run --extra dev python -m pytest tests/test_unit.py)
```

Set `RSANDBOXD_TEST_POSTGRES_URL` to a PostgreSQL instance that permits temporary database creation for HA testing. Set `RSANDBOXD_TEST_DATABASE_URL` to a separate empty database for audit pagination tests. For hard cgroup limits, use a delegated subtree with the CPU, memory, and PID controllers. The [E2E checklist](docs/E2E_TEST_CHECKLIST.md) covers live object storage, rolling upgrades, browser checks, performance, and SDK tests against a running daemon.
