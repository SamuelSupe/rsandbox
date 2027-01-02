# `rsandbox` 全功能端到端（E2E）测试清单

> **适用范围**：覆盖 `rsandbox` CLI/核心引擎、`rsandboxd` 编排控制面与 Worker、HashiCorp Vault / OpenBao 密钥托管、Linux 内核隔离与 Cgroups v2、零明文 AEAD 加密与 S3 同步、SQLite & Keychain、持久化会话/服务/PTY、原生 MCP 网关、PostgreSQL Active-Active HA、滚动升级、可观测性、Web UI、以及 TypeScript / Python SDK 与 Agent 框架适配器。
>
> **状态标签说明**：
> - `AUTO-ALL`：跨平台（macOS / Linux）全自动通过 `cargo test` / `npm test` / `pytest` 验证。
> - `AUTO-LINUX`：自动化用例已完备，需在启用 UserNS / Seccomp / Cgroups v2 的 **Linux** 宿主机执行。
> - `LIVE-INFRA`：需连接真实外部基础设施（真实 Kubernetes 集群 + Vault/OpenBao + S3/MinIO + PostgreSQL 15+ + 浏览器）的集成/预发验收项。

---

## 0. 测试环境矩阵与一键回归命令

### 0.1 环境分层

| 层级 | 目标环境 | 覆盖能力 |
| --- | --- | --- |
| **L1 本地/CI 跨平台全自动** | macOS / Linux（无特权） | CLI 契约、文件系统、AEAD 加密、OCI 拉取、Mock S3、Mock Vault + 真实 `rustls` HTTPS/mTLS、SQLite/Keychain、Controller+Worker、MCP、UI API、属性测试、TS/Py SDK、Web UI |
| **L2 Linux 内核隔离** | Linux（Kernel >= 5.15，开启 `unprivileged_userns_clone`、Cgroups v2 delegation） | User/Mount/PID/Net/IPC/UTS/Cgroup NS、只读根与 Landlock、Seccomp-BPF、Per-CLI L4/L7 网关、Stage 1 tmpfs、`--keychain-fd 5` (`memfd_create`)、持久化 Session/Service、WebSocket PTY、滚动升级 |
| **L3 预发/生产全栈实机** | K8s Pod（ServiceAccount JWT 挂载）+ Vault/OpenBao + S3/MinIO + PostgreSQL 15+ + Chrome/Playwright | 真实 K8s Projected SA JWT 续期/轮换、真实 S3 条件写/删、多副本 PG HA 断网/杀进程容灾、浏览器 Web UI 全交互、SDK 实机流式与框架集成 |

### 0.2 一键执行入口

```bash
# L1。先构建 UI，再编译嵌入静态资源的 daemon。
(cd ui && npm ci && npm test && npm run build)
(cd sdks/typescript && npm ci && npm run build && node --test tests/unit.test.mjs)
(cd sdks/python && uv run --extra dev python -m pytest tests/test_unit.py)
cargo build --workspace --locked
cargo test --workspace --locked --no-fail-fast -- --nocapture

# L2。同 Worker 协议使用 --same-protocol；跨 v1/v2 时省略此参数。
python3 tests/rolling_upgrade.py "$OLD_BIN_DIR" "$NEW_BIN_DIR" --same-protocol
python3 tests/rolling_upgrade.py "$OLD_BIN_DIR" "$NEW_BIN_DIR" --same-protocol --encrypted

# L3。使用可丢弃的独立前缀、AWS 测试凭据和实际 S3 端点。
# 对已知忽略条件 DELETE 的后端设置 RSANDBOX_TEST_UNSUPPORTED_DELETE=1；
# 对支持条件 DELETE 的后端取消设置，验证 stale ETag 被拒、当前 ETag 能删除。
RSANDBOX_TEST_S3_URL=s3://test-bucket/test-prefix cargo test --test live_s3 -- --ignored --nocapture
export RSANDBOX_E2E_URL=http://127.0.0.1:8080
export RSANDBOX_E2E_PROFILE=default
# Controller 中须已有上述 Profile 及可启动 /bin/sh 的镜像。需要鉴权时设置 RSANDBOX_E2E_TOKEN。
node --test sdks/typescript/tests/e2e.test.mjs
(cd sdks/python && uv run --extra dev python -m pytest tests/test_e2e.py)

# release 性能用例应依次运行
cargo test --release --test vault_perf_benchmark -- --ignored --nocapture
cargo test --release --test perf_benchmark -- --ignored --nocapture
cargo test --release -p rsandbox-orch --test perf_benchmark -- --ignored --nocapture
cargo test --release -p rsandbox-orch --lib bench_secret_redactor -- --ignored --nocapture
```

PostgreSQL HA 测试可通过 `RSANDBOXD_TEST_POSTGRES_URL` 连接有建库权限的测试实例。审计分页另需 `RSANDBOXD_TEST_DATABASE_URL` 指向独立的空测试数据库。内核硬限额测试要求当前进程位于实际委派的 cgroup 子树，并可在其下创建含 cpu、memory、pids 控制器的子组。检查测试输出中的 `skipping` / `SKIP`，以及 SDK 报告的跳过数。

<a id="release-stability"></a>

### 0.3 标签发布的稳定性门禁

[Publish Linux Release](../.github/workflows/release-linux.yml) 在推送新版本标签后构建两个架构并上传草稿。候选包确定后，以下 8 个作业并行执行。各项使用独立运行器，单项失败后保留其余测试输出，禁止公开发布。

| 作业 | 环境和输入 | 必须通过的检查 |
| --- | --- | --- |
| Full regression (debug) | AMD64，标签源码，Rust 1.100.1，全特性 | 工作区所有目标、文档测试、Clippy、控制台类型检查与单测、PostgreSQL 17 高可用和独立空库审计、委派 cgroup v2 硬限制、发布门禁模拟。 |
| Full regression (release) | AMD64，标签源码，默认特性优化构建 | 工作区所有目标、文档测试、控制台、PostgreSQL 和内核验证。另跑 4 项基准、5 项存储回归各 20 轮、3 项会话与 PTY 回归各 5 轮。RustFS 和 MinIO 各执行 20 轮真实条件操作。校验上一个稳定版的包摘要后，验证两版 CLI 双向快照兼容性，以及文件桶、RustFS、MinIO 上明文及加密滚动升级。 |
| Native … offline Python through MCP × 2 | 原生 AMD64 和 ARM64，各自的候选包 | 从空目录断网安装，检查并发首次启动、保留已有默认镜像和 MCP 脚本执行。另用标签中的 SDK 跑 TypeScript 和 Python 单测及实机测试，跳过用例也会失败。 |
| Native … concurrent workload × 2 | 同上，每个架构独立完成全部负载 | 明文和加密各 600 次唯一追加、12 次并发快照。6 和 4 个客户端共轮换 570 个持久会话、31,140 次普通和流式执行。6 个沙箱再连续完成 11,520 轮混合操作，最后强制重启并回读。 |
| Native … fault recovery × 2 | 同上，独立挂载命名空间 | 快照提交标记切换前后各强制终止 20 次，验证回滚或完成提交。48 MiB 临时文件系统内验证 6 次空间不足及重试。8 个沙箱完成 24,000 轮混合操作，含 6,000 次快照恢复、4,800 次 MCP 脚本执行。交替 `SIGKILL` 和 `SIGTERM` 共重启 30 次，逐次核对文件、SQLite 和 Keychain。 |

三类原生作业按准备阶段记录的附件 ID 下载，交叉校验 GitHub 摘要与 `SHA256SUMS`。安装、并发及故障测试在仅有回环接口的网络命名空间内降权运行。SDK 依赖安装和服务端到端验证单独执行。并发追加和快照创建仅在 `SANDBOX_BUSY` 明确表示尚未开始时退避重试。生产 Kubernetes、真实 AWS S3 和生产 Vault 配置仍需按 L3 单独验收。

发布作业同时检查两组矩阵的结论和本次运行中每个必需作业的最新结果。部分重跑可以复用已通过的作业。缺失、失败、超时、跳过或取消均阻断发布。发布前再次核验标签对象和附件，防止验收后被替换。使用 `gh workflow run release-linux.yml --ref main -f tag=v0.5.8 -f publish=false` 可在不改动 Release 的情况下复验已有附件和标签源码。

在与目标架构一致的 OrbStack Linux 中，从仓库根目录运行下列命令可复测候选包。先按发行说明校验摘要。脚本要求 Bash、GNU 工具、iproute2、Python 3、C 编译器、允许非特权用户命名空间和可使用 `sudo -n` 的测试环境。仅恢复测试会在独立挂载命名空间内填充临时文件系统。

```bash
set -euo pipefail
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) exit 1 ;;
esac
tag=v0.5.8
archive="dist/$tag/rsandbox-$tag-linux-$arch.tar.gz"
for suite in offline concurrency recovery; do
    bash scripts/test-release-package.sh "$suite" "$archive"
done
```

源码回归由 `scripts/test-release-regression.sh debug` 与 `scripts/test-release-regression.sh release` 执行。先构建控制台并预取锁定的 Cargo 依赖，按 0.2 节为两轮分别设置测试库。使用 systemd 的 `Delegate=yes` 与 `DelegateSubgroup=supervisor` 让父组能向下委派 CPU、内存及进程数限制。优化构建另需设置 `PREVIOUS_BIN_DIR` 指向解压的上一个稳定版，使用 Docker 启动按摘要固定的临时 RustFS 和 MinIO 实例。PostgreSQL、内核硬限制或对象存储验证缺失时失败。

---

本轮第一列记录 2026-12-08 的结果。「回归通过」指该行映射的仓库套件在本轮通过，「实机通过」还包括第 14 节记录的实际环境验证。复合用例的证据以实际执行的断言为准。

## 1. 镜像管理与 OCI Registry（`E2E-IMG`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-IMG-01** | 本地镜像引导与导入：`rsandbox image bootstrap default`、`rsandbox image import custom --from <dir>`、`image list`、`image rm` | 成功生成 `manifest.json` 与 `rootfs/`；`--force` 可覆盖；删除不存在镜像返回结构化 `IMAGE_NOT_FOUND` 错误。 | `AUTO-ALL` · `tests/storage_and_fs.rs` |
| 回归通过 | **E2E-IMG-02** | 无 Docker Daemon 拉取 OCI 镜像：`rsandbox image pull oci://... --as <name> --platform linux/amd64`（多架构 manifest list + gzip / zstd / multi-gzip 层） | 正确解析多架构镜像、处理 `usrmerge`、正确应用 OCI whiteout (`.wh.*` / `.wh..wh..opq`)、支持本地层缓存与 `--no-cache`。 | `AUTO-ALL` · `tests/oci_image_pull.rs` |
| 回归通过 | **E2E-IMG-03** | OCI 私有仓库鉴权与重定向凭据隔离：Basic / Bearer Token Challenge / `--auth-file` / `--password-stdin` / 跨域 302 Blob 下载 | 跨域重定向下载 Blob 时 **绝不泄露** `Authorization` 头；拒绝反斜杠/userinfo 畸形 authority（不变量 **I-11**）。 | `AUTO-ALL` · `tests/oci_image_pull.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-IMG-04** | OCI 安全 Fail-Closed：校验 Digest 篡改、默认拒绝明文 `http://`（除非显式 `--insecure-http`）、错误平台匹配、软链逃逸、解压炸弹 (`--max-unpacked-mb`)、自硬链 tar 项 | 任一恶意包均 fail-closed 终止且不污染本地镜像库；自硬链不误删目标文件（不变量 **I-15**）。 | `AUTO-ALL` · `tests/oci_image_pull.rs` · `tests/property_tests.rs` |
| 实机通过 | **E2E-IMG-05** | 编排层镜像拉取与对象存储分发：`POST /v1/images/pull`、`POST /v1/images/pull/stream`（NDJSON 进度）、`DELETE /v1/images/{name}`、S3 分发到远端 Worker | Controller 拉取后自动上传对象存储；流式接口持续推送阶段进度；Worker 节点按需从 S3 拉取镜像并校验摘要。 | `AUTO-ALL` · `crates/rsandbox-orch/tests/orchestrator_e2e.rs` · `ui_api_e2e.rs` |
| 实机通过 | **E2E-IMG-06** | 真实公网/私网 OCI Registry（Docker Hub / GHCR / Harbor）端到端拉取并启动沙箱执行命令 | 拉取 `alpine:3.20` 或 `python:3.12-slim` 后创建沙箱运行 `/bin/sh -c 'uname -a && python3 --version'` 成功。 | `LIVE-INFRA` |
| 发布门禁 | **E2E-IMG-07** | 在原生 AMD64、ARM64 运行器分别下载并校验同一草稿中对应的安装包，在仅有回环接口的 Linux 命名空间里从空目录安装。 | CLI 首次创建自动初始化 Python 默认镜像并保留已有默认镜像。新启动的单机 Worker 自动初始化默认镜像，MCP `fs_write` 与 `shell_exec` 写入并执行 Python 文件。两种架构的离线验收及 0.3 节中的其余检查全部通过后，才可复核并公开草稿。 | [GitHub Actions 发布工作流](../.github/workflows/release-linux.yml) · `tests/offline_release.py <archive>` |

---

## 2. 沙箱生命周期、文件系统、快照与 Fork（`E2E-FS`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-FS-01** | 沙箱基础生命周期：`create` / `inspect` / `list`（含 `--remote`） / `reset` / `destroy`（默认清理远端 vs `--keep-remote`） | JSON 输出契约稳定；`reset` 清空工作区但保留元数据；`destroy --keep-remote` 仅删本地缓存保留对象存储。 | `AUTO-ALL` · `tests/storage_and_fs.rs` · `cli_contract.rs` |
| 回归通过 | **E2E-FS-02** | 全套文件系统操作：`ls` / `stat` / `mkdir` / `read`（`--start-line`/`--end-line`/`--max-bytes` 上限）/ `write`（文本、`--base64`、`--append`、`--mode`、`--mkdirs`）/ `rm -r` / `cp-in` / `cp-out` | 二进制文件正确识别 MIME 并以 base64 往返无损；超过 `MAX_FS_READ_BYTES` 被截断或拒绝。 | `AUTO-ALL` · `tests/fs_and_fork.rs` · `agent_platform_e2e.rs` |
| 回归通过 | **E2E-FS-03** | 精准补丁与代码检索：`fs patch`（`--old`/`--new`/`--replace-all`、统一 diff `--diff`、EOF 换行保持、`--dry-run`）、`fs glob`、`fs grep`（`-F`/`-i`/`-A`/`-B`/`--glob`/大文件与二进制跳过） | `patch` 冲突返回结构化错误不破坏原文件；`dry-run` 无副作用；SIMD `grep` 与朴素匹配 100% 等价（不变量 **I-14**）。 | `AUTO-ALL` · `tests/fs_and_fork.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-FS-04** | 路径穿越、链式软链逃逸与沙箱内软链保留：构造 `../../etc/passwd`、多级软链指向宿主机、`cp-in` 含软链目录、对沙箱内合法软链执行 `fs write`/`patch` | 所有逃逸宿主机尝试均返回 `PATH_ESCAPE_DENIED`；沙箱内合法相对软链在 `write`/`patch` 后不被破坏覆盖（不变量 **I-12, I-13**）。 | `AUTO-ALL` · `tests/storage_and_fs.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-FS-05** | 磁盘配额强制限制：创建 `--quota-mb 1` 沙箱并尝试写入超出配额的大文件 | 写操作被拒绝且不会导致已有文件损坏。 | `AUTO-ALL` · `tests/storage_and_fs.rs` |
| 回归通过 | **E2E-FS-06** | 快照与点时恢复：`snapshot create s1` -> 修改/删除文件 -> `snapshot list` -> `snapshot restore s1` -> `snapshot delete s1` | 工作区精确回滚到 `s1` 时刻状态；控制面 REST `/v1/sandboxes/{id}/snapshots/*` 同步生效。 | `AUTO-ALL` · `tests/storage_and_fs.rs` · `ui_api_e2e.rs` |
| 回归通过 | **E2E-FS-07** | 沙箱 Fork 全场景：`fork` 明文/加密沙箱、`--from-snapshot s1`（验证不泄露快照之后的 `vfs_rootfs` 改动）、`--copy-keychain=false/true`、控制面 Fork 继承 Profile 与并发单飞 | Fork 副本与源沙箱完全写时隔离；快照 Fork 不泄露快照后写入（不变量 **I-17**）；默认不拷贝 Keychain。 | `AUTO-ALL` · `tests/fs_and_fork.rs` · `tests/property_tests.rs` · `agent_platform_e2e.rs` |
| 回归通过 | **E2E-FS-08** | 移走快照工作区、单个文件或加密索引，或替换等长密文。中断恢复后模拟日志损坏、回滚目录暂不可用。 | 恢复和 Fork 拒绝损坏的快照，当前数据保持原样。恢复未完成时保留日志和备份，补齐后可重试。 | `AUTO-ALL` · `tests/fs_and_fork.rs` |

---

## 3. 零明文加密存储与密钥轮换（`E2E-ENC`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-ENC-01** | 零明文落盘验证：创建 `--encrypted` 沙箱，写入含唯一哨兵字符串的源码、二进制、`.rsbx_special` 文件及 SQLite 数据，全盘扫描宿主机沙箱目录与对象存储桶 | 宿主机磁盘与对象存储中 **0 字节明文哨兵**；`.rsbx_*` 前缀文件同步与恢复不丢失（不变量 **I-06**）。 | `AUTO-ALL` · `tests/encrypted_storage.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-ENC-02** | AEAD 完整性与防移植攻击：对加密文件进行截断、追加尾字节、调换分块顺序、跨文件互换密文、跨沙箱移植密文、试图以非加密模式降级打开加密沙箱 | 所有篡改与降级均 100% 鉴权失败（不变量 **I-01, I-02, I-05**）。 | `AUTO-ALL` · `tests/encrypted_storage.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-ENC-03** | 增量 Delta Flush 与崩溃恢复：在加密工作区进行多轮增删改并模拟在 `.encrypted_index.json.pending` 重命名前/后崩溃 | 恢复后文件树、权限与软链与全量加密结果逐字节一致，无数据丢失或孤儿索引损坏（不变量 **I-04**）。 | `AUTO-ALL` · `tests/property_tests.rs` |
| 回归通过 | **E2E-ENC-04** | 主密钥 KEK 轮换与跨节点 Hydration：`rsandbox key-rotate <sbx> --new-key-file` / `--new-key-ref vault://...` -> 清理本地缓存 -> 用新密钥在另一节点恢复 | 旧 KEK 立即无法解密；新 KEK 完整恢复所有工作区文件、快照与 Keychain，无需全量重新加密工作区 DEK。 | `AUTO-ALL` · `tests/encrypted_storage.rs` · `tests/vault_integration.rs` |
| 部分 | **E2E-ENC-05** | Linux Stage 1 内存 tmpfs 与零密钥泄露：在加密沙箱内运行进程读取 `/proc/self/environ`、`mount`、`/workspace`，并并发尝试在 `SYNC_IN`/`FLUSH_NOW` 时进行目录软链替换 | 沙箱进程不可见 KEK/DEK；工作区挂载为纯内存 `tmpfs`；并发软链替换无法逃逸出 `tmpfs`（不变量 **I-03**）。 | `AUTO-LINUX` · `tests/linux_isolation.rs` |

---

## 4. Linux 内核隔离、资源限制与网络策略（`E2E-LIN`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-LIN-01** | 命名空间与只读根隔离：执行 `exec` 验证 PID=1 隔离、无法写入 `/etc`、只读根不可篡改、`--writable-rootfs` 下 Landlock 约束、超时强杀 (`--timeout-ms`) | 宿主机进程与文件系统不可见；超时后子进程组彻底清理无残留孤儿。 | `AUTO-LINUX` · `tests/linux_isolation.rs` |
| 回归通过 | **E2E-LIN-02** | 命令白名单与 Seccomp-BPF 防绕过：配置 `--allow-cmds`, 尝试通过绝对路径/符号链接/相对路径绕过；尝试调用被禁系统调用及 `prctl(PR_SET_DUMPABLE, 1)` 64-bit 高位绕过 | 白名单外命令全部拒绝；`prctl` 高 32 位非零与非合法参数被 Seccomp 拦截（不变量 **I-07**）。 | `AUTO-LINUX` · `tests/linux_isolation.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-LIN-03** | Per-CLI 网络绑定（`CliBound`）与反劫持：`rsandbox cli install` / `bind-net` / `revoke-net`；验证绑定 CLI 可访问白名单目标，未绑定 CLI 拒绝，并尝试 `LD_PRELOAD`、`OPENSSL_CONF`、替换可执行映射劫持 | 仅 SHA-256 校验通过的封存可执行文件可获放行；`LD_PRELOAD`/可写映射/`OPENSSL_CONF` 注入全部被阻断（不变量 **I-08**）。 | `AUTO-LINUX` · `tests/linux_isolation.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-LIN-04** | L7 HTTP/HTTPS 域名白名单与反走私/SSRF 攻击：测试允许域名、分片 TLS ClientHello、HTTP Host 走私、重复 SNI、ECH/ESNI、私网 IP & `169.254.169.254` 元数据地址、超出 `--max-net-mb` 限额 | 合法请求放行并在 `/net-events` 记录审计事件；走私/ECH/SSRF/超额全部实时阻断（不变量 **I-10**）。 | `AUTO-LINUX` · `tests/linux_isolation.rs` · `tests/cli_contract.rs` · `ui_api_e2e.rs` |
| 实机通过 | **E2E-LIN-05** | Cgroups v2 硬资源配额：`--memory-mb` 触发 OOM Kill、`--cpu-cores` 限速、`--pids-max` 阻断 fork bomb、CgroupNS 隔离、`--cgroup-mode required` 无委派时 Fail-Closed vs `auto` 优雅降级 | 内存/CPU/PID 硬限额在内核侧真实生效；`required` 模式无 cgroup 权限时拒绝启动不静默降级。 | `AUTO-LINUX` · `tests/linux_isolation.rs` · `orchestrator_e2e.rs` |
| 回归通过 | **E2E-LIN-06** | 数据卷挂载安全：RO 只读卷、`noexec` 卷、加密数据卷（经 `--key-fd` 传递密钥）、`HostPath` 受控根目录白名单校验、严格 `enc=` 前缀解析 | RO 卷写失败；`noexec` 卷执行二进制返回 `EACCES`；越权 HostPath 被拒（不变量 **I-20**）。 | `AUTO-LINUX` · `tests/lease_fencing_and_mounts.rs` · `tests/property_tests.rs` |

---

## 5. 内置 SQLite 与 Keychain 密钥库（`E2E-DB`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-DB-01** | SQLite CRUD 与 Schema 查询（明文 & 加密沙箱）：`db exec` 建表/插入（带 JSON 参数绑定）-> `db query`（验证 `--max-rows`、超时）-> `db schema` | 加密沙箱下 SQLite DB 在宿主机仍为零明文；参数绑定安全防注入。 | `AUTO-ALL` · `src/storage/sqlite.rs` (unit) · `mcp_e2e.rs` |
| 回归通过 | **E2E-DB-02** | SQLite 沙箱安全 Authorizer：在 SQL 中尝试 `ATTACH DATABASE`、危险 `PRAGMA`（含 `trusted_schema`）、`VACUUM INTO`、创建表视图/触发器窥探隐藏 `_rsandbox_keychain` 表、读 FIFO、耗尽 `TEMP` 配额 | 全部越权 SQL 在 SQLite Authorizer 层拒绝；隐藏 Keychain 表对普通 SQL 100% 不可见（不变量 **I-18**）。 | `AUTO-ALL` · `src/storage/sqlite.rs` · `tests/property_tests.rs` |
| 回归通过 | **E2E-DB-03** | Keychain 本地密钥 (`RSBKC1`) 与动态 Vault 引用 (`RSBKV1`) 域分离：写入本地值与 `--vault-ref`，篡改密文魔数字节 `RSBKC1 <-> RSBKV1` 或跨沙箱移植 SQLite 行 | 魔数或跨沙箱/跨键移植 100% 触发 AES-256-GCM 鉴权失败（不变量 **I-37**）；`keychain list` 不泄露明文值。 | `AUTO-ALL` · `tests/vault_integration.rs` |
| 实机通过 | **E2E-DB-04** | Keychain 沙箱内只读 HTTP 服务与 Linux `memfd_create` 无落盘注入：启用 `keychain_srv` 验证 Bearer 鉴权与只读限制；在 Linux `rsandbox exec` 中验证通过 `--keychain-fd 5` 读取动态 Vault Keychain | 未授权访问返回 `401`；写请求拒绝；`--keychain-fd 5` 仅存在于匿名内存 FD，不落盘、不出现在 `/proc/<pid>/cmdline` argv 中。 | `AUTO-ALL` + `AUTO-LINUX` · `src/runtime/keychain_srv.rs` · `mcp_e2e.rs` |

---

## 6. 对象存储 1:1 同步与 S3 分布式一致性（`E2E-SYNC`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 实机通过 | **E2E-SYNC-01** | 1:1 对象映射与跨节点恢复：`sync push` -> 删除本地目录 -> 节点 B `sync pull`（明文、加密、含 Keychain） | 工作区文件、SQLite、Keychain 完整还原；默认仅同步 workspace + sqlite（除非显式 `--sync-rootfs-upper`/`--sync-sealed-bins`）。 | `AUTO-ALL` · `tests/object_store_sync.rs` |
| 回归通过 | **E2E-SYNC-02** | 租约纪元（`lease_epoch`）Fencing 与删除防复活：旧纪元节点在租约易主或沙箱销毁后尝试 `sync push` / 覆盖写入 / 过期删除 | 旧纪元写操作被 Fencing 拦截；过期删除绝不误删新对象；已销毁沙箱不会因旧节点回刷而“复活”（不变量 **I-21**）。 | `AUTO-ALL` · `tests/lease_fencing_and_mounts.rs` · `tests/object_store_sync.rs` · `tests/property_tests.rs` |
| 实机通过 | **E2E-SYNC-03** | 跨沙箱 `ObjectStoreRw` 卷前缀互斥：同时启动两个挂载重叠前缀（如 `s3://b/app` 与 `s3://b/app/sub`）的 RW 卷沙箱 | 第二个沙箱在 Local 与 PG 后端均被 `409 Conflict` 拒绝，防止双写损坏（不变量 **I-22**）。 | `AUTO-ALL` · `crates/rsandbox-orch/tests/property_tests.rs` |
| 回归通过 | **E2E-SYNC-04** | S3 兼容性与动态凭据缓存：直接条件删除的能力探测与拒绝，以及卷发布在持有 manifest 预约时的普通删除回退；S3 XML 带命名空间前缀解析；动态 Vault S3 凭据 30s 缓存、首次 HTTP 403 重新调用签名凭据提供方并重试一次（Vault KV 缓存适用 C7）、Vault 故障 15s 退避保活 | 兼容非 AWS 私有 S3 网关；单次 S3 签名零冗余 Vault 调用；Vault 宕机不拖垮千文件同步（不变量 **I-38**）。 | `AUTO-ALL` · `tests/object_store_sync.rs` · `tests/vault_property_tests.rs` |
| 实机通过 | **E2E-SYNC-05** | 真实 S3 / MinIO 条件写与条件删端到端验证：`cargo test --test live_s3 -- --ignored` | 在真实对象存储上验证 `If-None-Match` / `If-Match` 原子 CAS 与大文件并发同步。 | `LIVE-INFRA` · `tests/live_s3.rs` |
| 回归通过 | **E2E-SYNC-06** | 移走工作区或加密索引，执行推送并从第二节点拉取。访问本地文件后模拟强制拉取中断，再次推送。另在远端版本不变时删除本地快照文件。 | 普通和强制推送均拒绝不完整的工作区。第二节点仍能读到最后提交的内容。重新拉取可以修复本地副本，损坏的快照缓存会从远端重新取回。 | `AUTO-ALL` · `tests/p1_round2_regressions.rs` |

---

## 7. 持久化会话（Session）、后台服务（Service）与 WebSocket PTY（`E2E-SESS`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 实机通过 | **E2E-SESS-01** | 持久化 Shell / Python 会话：`POST /sessions` -> 多次 `sessions/{sid}/exec`（验证环境变量、工作目录、内存状态跨调用保持）-> 流式 `exec/stream` -> `interrupt` (SIGINT) -> `DELETE /sessions/{sid}` | 上下文持续保留；加密沙箱自动在每次 eval 前后执行 `SYNC_IN`/`FLUSH_NOW`；中断长时间命令后会话可恢复。 | `AUTO-LINUX` · `crates/rsandbox-orch/tests/agent_platform_e2e.rs` |
| 回归通过 | **E2E-SESS-02** | 会话取消防卡死（`Busy -> Failed`）：在持久化会话 `eval` 执行中途取消请求 Future / 断开客户端 | `BusyCancelGuard` 确保会话状态从 `Busy` 恢复为 `Failed`，永不永久锁死（不变量 **I-28**）。 | `AUTO-ALL` · `crates/rsandbox-orch/tests/property_tests.rs` |
| 实机通过 | **E2E-SESS-03** | 后台托管服务：`POST /services` 启动长驻进程 -> `GET /services` -> `GET /services/{name}/logs?since_seq=&tail=`（环形日志缓冲游标分页）-> `DELETE /services/{name}` | 日志游标不重不漏（与朴素过滤等价）；停服后进程彻底退出；沙箱休眠/销毁时自动收敛后台服务。 | `AUTO-LINUX` + `AUTO-ALL` · `agent_platform_e2e.rs` · `property_tests.rs` |
| 实机通过 | **E2E-SESS-04** | WebSocket PTY 交互终端：`POST /pty/ticket` 签发短期票据 -> 连接 `GET /v1/sandboxes/{id}/pty`（或 `/worker/v1/sandboxes/{id}/pty`，携带 `?ticket=` 查询参数须返回 `400 Bad Request`）-> 建连后发送首帧 JSON 鉴权 `{"type":"auth","ticket":"..."}`（`<= 8 KiB`、5 秒超时、单次 `jti`）-> 交互输入命令、发送窗口 resize 控制帧、校验回显与断开清理。PTY 启动先等待子进程释放启动锁，再验证终端保持打开时可立即写入、执行和创建检查点。 | `PtyTicket` 与 `LeaseTicket` 严格 HMAC 域分离不可混用（不变量 **I-24**，`SU-05`）；查询串 `?ticket=` 返回 400，非法/重放/跨源/过期/超时首帧在启动 PTY 前即拒绝关闭。 | `AUTO-LINUX` + `AUTO-ALL` · `ui_api_e2e.rs` · `p1_orch_regressions.rs` · `review_orch_regressions.rs` · `property_tests.rs` |
| 回归通过 | **E2E-SESS-05** | 停止消费会话输出直至队列满，或让进程停止读取标准输入。另在首次检查点之后让持久 Shell 的后台任务再次写文件。 | 输入和输出阻塞受执行时限约束，检查点可继续执行。没有后续 API 写入时，下一轮周期检查点也能同步后台写入。 | `AUTO-LINUX` · `crates/rsandbox-orch/src/session_mgr.rs` · `crates/rsandbox-orch/tests/p1_orch_regressions.rs` |

---

## 8. HashiCorp Vault / OpenBao 全栈密钥托管（`E2E-VAULT`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-VAULT-01** | Kubernetes 原生 ServiceAccount JWT 直连认证（无 Agent Injector）：读取投影 SA JWT -> 登录自定义/嵌套 auth mount (`auth/k8s/prod/login`) -> 自动续期 `renew-self`（含响应省略 `client_token`）-> `max_ttl` 衰减主动重登 -> 并发 `403` 单飞重登 | Token 仅驻留内存 `Arc<Zeroizing<String>>`，绝不落盘；所有并发 403 仅触发 1 次重登；过期静态 Token 显式报错不伪装永久有效（不变量 **I-33, I-34**）。 | `AUTO-ALL` · `tests/vault_integration.rs` · `tests/vault_property_tests.rs` |
| 回归通过 | **E2E-VAULT-02** | AppRole 与 TokenFile 认证及凭证轮换：从文件读取 `role_id`/`secret_id` 或 `token_file`，轮换文件内容后在过期/403 时自动加载新凭据；瞬时 503 后自动重试恢复 | 无需重启进程完成轮换；TokenFile 瞬时故障不会永久禁用后续续期。 | `AUTO-ALL` · `tests/vault_integration.rs` · `tests/vault_property_tests.rs` |
| 实机通过 | **E2E-VAULT-03** | 多站点网络与 TLS 传输兼容：测试站明文 HTTP + 生产站 HTTPS（`VAULT_CACERT`、`VAULT_CAPATH` 目录、mTLS `CLIENT_CERT`+`CLIENT_KEY`、SNI 覆盖 `VAULT_TLS_SERVER_NAME`、`VAULT_SKIP_VERIFY`、`VAULT_NAMESPACE`、Base Path、环境变量代理） | 拒绝 HTTP 3xx 重定向（`.redirects(0)`）；拒绝 `VAULT_ADDR` 中 `@` userinfo、`\`、空 host、端口 `0`、`..` 穿越，正确支持 IPv6 `[::1]:8200`（不变量 **I-31**）。 | `AUTO-ALL` · `tests/vault_integration.rs` · `tests/vault_property_tests.rs` |
| 回归通过 | **E2E-VAULT-04** | KV v2 / v1 / `auto` 读取、缓存单飞与非悬崖淘汰：读取 `?version=N`、`?encoding=base64`、JSON Pointer `#/a/b`；验证 `secret/a` 与 `secret/data/a` 命中同一缓存；64/128 并发冷查询仅 1 次 HTTP；写满 512+ 条目保留热 KEK | KV v1 不与 KV v2 混用缓存；512 上限仅淘汰最旧 25%，不触发全清悬崖（不变量 **I-35**）。 | `AUTO-ALL` · `tests/vault_integration.rs` · `tests/vault_property_tests.rs` |
| 回归通过 | **E2E-VAULT-05** | Fail-Closed 前缀白名单与 KV v1 防绕过：校验 Keychain / KMS / OCI 三个独立白名单；测试 `vault+kv1://secret/data/admin` 对抗 `["secret/admin"]`、末尾带 `/data/` 前缀、兄弟路径 `secret/app2`、`file://` 拒绝 | KV v1 绝不剥离 `/data/`；空允许列表默认拒绝一切；`CompiledVaultAllowlist` 与原始匹配 100% 等价（不变量 **I-32**）。 | `AUTO-ALL` · `tests/vault_property_tests.rs` · `vault_orch_e2e.rs` |
| 回归通过 | **E2E-VAULT-06** | 本地文件单 FD 防 TOCTOU 与 K8s 软链原子轮换：`file:///path#field` 与 `--vault-secret-file`（JSON & Dotenv 含单双引号/转义/内部 `#`/CRLF）；连续原子 `rename` 切换软链目标 | 0ms 立即感知软链切换无脏读；拒绝超过 64 KiB 文件；单 FD `open -> fstat -> read` 消除 TOCTOU（不变量 **I-36**）。 | `AUTO-ALL` · `tests/vault_property_tests.rs` |
| 回归通过 | **E2E-VAULT-07** | 编排层 Vault 全链路集成：`VaultKeyProvider` + `CompositeKeyProvider`（含 `stale_grace` 宕机兜底）、`PgDsnProvider` 动态密码注入与错误脱敏、`LiveAuthTokens` `api_token`/`mcp_token` 无重启热轮换（含 listener 安全校验回滚）、Keychain `has_vault_keychain` 增改删/自定义 DB 精确状态机、直连 Worker 拒写 `vault_ref` (403)、Worker 子进程环境变量全清洗 | 旧 `api_token` 轮换后立即 401、新 Token 立即 200；删光 Vault Keychain 或明文覆写后 `has_vault_keychain` 精确归 `false` 且不泄露内部字段；子进程环境无任何 `VAULT_*`/`RSANDBOX_VAULT_*`（不变量 **I-33, I-37**）。 | `AUTO-ALL` · `vault_orch_e2e.rs` · `crates/rsandbox-orch/tests/property_tests.rs` · `worker.rs` |
| 实机通过 | **E2E-VAULT-08** | 真实 Kubernetes 集群 + 真实 Vault/OpenBao 集成验收：部署 Pod 挂载 projected ServiceAccount Token（`expirationSeconds: 3600`），直连真实 Vault 执行 KEK 加解密、Keychain 动态注入 Linux `rsandbox exec`、触发 Vault 短租约续期与 `max_ttl` 自动重登、测试站 HTTP 与预发 HTTPS mTLS 切换 | 全程无 Vault Agent Sidecar，Pod 文件系统无任何持久化 Vault Token；租约跨 `max_ttl` 连续运行 >15 分钟零报错。 | `LIVE-INFRA` |

---

## 9. 编排控制面、多节点集群、PostgreSQL HA 与滚动升级（`E2E-ORCH`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-ORCH-01** | Standalone 与分布式 Cluster（1 Controller + 2 Worker）：节点注册 `/internal/v2/nodes/register`、心跳、Warm Pool 预热与镜像摘要变化自动淘汰、标签 `node_selector` 调度、并发创建/唤醒 Singleflight、`Idempotency-Key` 重试幂等 | 并发创建同一幂等键仅建 1 个沙箱；镜像更新后不分配旧摘要 Warm Slot（不变量 **I-23**）。 | `AUTO-ALL` · `orchestrator_e2e.rs` · `crates/rsandbox-orch/tests/property_tests.rs` |
| 回归通过 | **E2E-ORCH-02** | 1-Hop Worker 直连数据面与 Fencing：签发 `/lease-ticket` -> 直连 `/worker/v1/sandboxes/{id}/exec`、`/fs/*`、`/exec/stream` -> 迁移或休眠导致租约变更 -> 旧票据访问直连端点 | 正常直连绕过 Controller 转发；租约变更后直连立返 `409 LEASE_FENCED`；非法/伪造票据返回 `401`。 | `AUTO-ALL` · `orchestrator_e2e.rs` |
| 回归通过 | **E2E-ORCH-03** | 运维调度与容灾：节点 `drain` -> 沙箱优雅迁移 `migrate --to-node` -> `uncordon`（验证离线节点 uncordon 不误标在线）；`max_running_sandboxes` 限流返回 `429`（不计已休眠沙箱）；空闲自动休眠 `idle_ttl_secs` 与按需自动唤醒；Worker 心跳失联自隔离（Self-Fence）与优雅退出摘流 | 迁移后工作区与状态完整延续；`Terminating` 状态不误续租约；优雅关闭前完成在途 Checkpoint（不变量 **I-23**）。 | `AUTO-ALL` · `orchestrator_e2e.rs` · `crates/rsandbox-orch/tests/property_tests.rs` |
| 实机通过 | **E2E-ORCH-04** | PostgreSQL Active-Active HA 多副本：双 Controller 并发冷启动、Active-Active 跨副本 429 计数与单飞互斥、故障转移、主副本非正常崩溃 (`SIGKILL`) 后租约过期与孤儿沙箱自动回收 | 并发启动不死锁、不损坏 Schema；任意副本宕机后剩余副本无缝接管全部读写与 MCP SSE；`orch_cluster_kv` 在 Vault 托管模式下仅持久化 `default_keychain_kek_sha256` 指纹且拒绝不一致副本。 | `AUTO-ALL`（内置 Mock/本地 PG）+ `LIVE-INFRA`（真实 PG 15+）· `pg_ha_e2e.rs` |
| 实机通过 | **E2E-ORCH-05** | 状态迁移 `rsandboxd migrate-state`：将本地 `state.json` + `.keychain_master.key` 迁移至 PostgreSQL（含本地与 Vault KEK 模式）并反向验证所有 Profile/Type/Sandbox/Keychain 完整性 | 迁移幂等且完整保留 Keychain KEK；对未初始化目录拒迁不覆盖（不变量 **I-23**）。 | `AUTO-ALL` · `pg_ha_e2e.rs` |
| 实机通过 | **E2E-ORCH-06** | 进程级零停机滚动升级：运行 `tests/rolling_upgrade.py`（分别测试明文与加密沙箱），先升级 Controller 再逐台 Drain/升级 Worker | 升级前后运行中与休眠中沙箱数据无损、协议向后兼容、旧版本 Worker 升级提示清晰。 | `AUTO-LINUX` · `tests/rolling_upgrade.py` |

---

## 10. 原生 MCP 协议与 AI Agent 安全网关（`E2E-MCP`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-MCP-01** | 传输层与预设目录：连接全局 `/mcp`、沙箱绑定 `/mcp/sandboxes/{id}`（HTTP POST + SSE 推送）以及 `rsandboxd mcp-stdio` 桥接；通过 `ctl type init-standard` / `init-sqlite` 生成业务工具集 | `initialize`、`tools/list`、`tools/call`、`resources/list`、`resources/read` 严格遵循 MCP JSON-RPC 2.0 协议；`Ephemeral` 与 `Stateful` 模式正确管理生命周期，休眠沙箱自动唤醒。 | `AUTO-ALL` · `crates/rsandbox-orch/tests/mcp_e2e.rs` |
| 回归通过 | **E2E-MCP-02** | MCP 凭据隔离、Keychain 注入与多形态脱敏：业务工具通过 `ArgSpec::Keychain` / `keychain_env` 注入本地或 Vault Keychain 密钥，刻意在命令 stdout/stderr 中以原文、JSON 转义、URL 编码、标准/URL-safe Base64、偏移 Base64 (`Basic user:<secret>`) 形式回显密钥 | 响应与 `display_command` 中全部密钥变体均被 `SecretRedactor` 脱敏且无 `[REDACTED:[REDACTED:` 自破坏；`keychain_isolated` 沙箱禁止任意 shell 读取 Keychain，大小写不敏感封禁危险 env 键（不变量 **I-25, I-26**）。 | `AUTO-ALL` · `mcp_e2e.rs` · `vault_orch_e2e.rs` · `crates/rsandbox-orch/tests/property_tests.rs` |
| 回归通过 | **E2E-MCP-03** | MCP 协议安全与并发控制：畸形 JSON-RPC、Notification 带 `id`、跨源 `Origin` / DNS-Rebinding（HTTP/1.0 无 `Host` 与非 loopback `Host`）、错误 `Content-Type`、大请求体认证前置、并发工具调用取消 | 非法 Origin / DNS-Rebinding 返回 `403`；未认证请求在读取大 Body 前即返回 `401`；`FsRead` 资源严格受限于子路径白名单与 `max_bytes`（不变量 **I-26, I-27**）。 | `AUTO-ALL` · `mcp_e2e.rs` · `orchestrator_e2e.rs` · `crates/rsandbox-orch/tests/property_tests.rs` |
| 回归通过 | **E2E-MCP-04** | CLI Agent-Safe Tool Schema：`rsandbox tool-schema --format openai` / `--format mcp`（默认 `--agent-safe=true` vs `--include-admin`） | 默认模式屏蔽管理员高危命令，Schema 可被 OpenAI / MCP 客户端无错误加载。 | `AUTO-ALL` · `tests/cli_contract.rs` |

---

## 11. 可观测性、审计日志与安全头（`E2E-OBS`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-OBS-01** | 健康检查与指标导出：请求 `/v1/healthz`、`/v1/readyz`、`/v1/metrics` (JSON) 与 `/metrics` (Prometheus，验证开关关闭时 404，开启时含 Vault/HTTP 参数化路由指标) | 未鉴权访问 `/v1/metrics` 或 `/metrics` 返回 `401`（非 loopback）；Prometheus 指标标签格式合法无非法转义。 | `AUTO-ALL` · `observability_e2e.rs` |
| 实机通过 | **E2E-OBS-02** | 链路追踪与 OTLP 导出：携带 `X-Request-Id` 与 W3C `traceparent` 调用 Controller -> Worker，开启 `--otlp-enabled`（Header 含 `Bearer vault://...` 动态解析）导出到本地 Collector | 全链路日志与响应头保留 `request_id` 与同一 `trace_id`；OTLP Collector 真实收到 span 与已解析的认证 Header。 | `AUTO-ALL` · `observability_e2e.rs` · `src/telemetry.rs` |
| 实机通过 | **E2E-OBS-03** | 审计日志查询与索引过滤：在 Local 与 PG HA 模式下执行增删改/鉴权失败/OIDC 登录登出操作，调用 `GET /v1/audit` 按 `action`（兼容 `kind`）、`actor`、`sandbox_id`、`outcome`、`since_ts`（含）、`before_ts`（不含）和 `limit` 过滤 | BMH/索引快路径（含 PG Migration v4 局部索引 `idx_orch_audit_events_actor_ts`）与全量朴素过滤结果 100% 一致（不变量 **I-29**）；审计记录准确归因 `actor` 且永不包含明文密码/Token。 | `AUTO-ALL` · `ui_api_e2e.rs` · `oidc_e2e.rs` · `crates/rsandbox-orch/tests/property_tests.rs` |

---

## 12. Web UI、运维 CLI（`rsandboxd ctl`）与多语言 SDK（`E2E-CLIENT`）

| 勾选 | 用例 ID | 场景与步骤 | 核心预期与安全断言 | 标签 / 自动化映射 |
| :---: | --- | --- | --- | --- |
| 实机通过 | **E2E-CLI-01** | `rsandboxd ctl` 全指令集与高可用切换：配置逗号分隔双 Controller URL (`--url u1,u2`)，模拟 `u1` 不可达；执行 `ready`、`metrics`、`image`、`profile apply --key-ref`、`type`、`sandbox up/start/exec(--stream)/fs/db/keychain-set(--vault-ref)/keychain-get(--raw-ref)/checkpoint/lease-ticket/shutdown/migrate/rm`、`node ls/drain/uncordon` | 幂等/带 `Idempotency-Key` 请求自动故障转移至 `u2`；非幂等写请求仅在预连接错误时安全重试；CLI 凭证可从 Vault 解析。 | `AUTO-ALL` · `orchestrator_e2e.rs` · `pg_ha_e2e.rs` |
| 回归通过 | **E2E-UI-01** | Web UI 静态托管与安全头：请求 `/ui/`、SPA 子路由回退、ETag 304 缓存、检查 CSP / `X-Frame-Options` / `X-Content-Type-Options`、验证 `--ui-enabled=false` 时关闭 UI；运行 `ui/tests/unit.test.mjs` | 参数化路由 Prometheus 文本正确解析（不变量 **I-30**）；Keychain 键名前导 `/` 自动归一化；UI 客户端支持 `vault_ref`/`raw_ref=true`、OIDC CSRF 头、`credentials: 'same-origin'` 与 `authMe`/`logout`。 | `AUTO-ALL` · `ui_api_e2e.rs` · `ui/tests/unit.test.mjs` |
| 回归通过 | **E2E-UI-03** | 控制台 OIDC BFF 登录、无状态 HA、RBAC 与安全加固：验证授权码 + PKCE（EdDSA/ES256/ES384/RS256/PS256）、JWKS 密钥轮换与 30s 冷却防放大、2 副本无状态 HA 跨副本会话接管、UserInfo 补全与 `sub`/跨邮箱 `email_verified` 防伪造、`admin`/`viewer` 全路由 Fail-Closed 策略（含禁 `auto_wake`/Keychain/MCP）、严格同源（拦回环与 HTTP 降级）/ `Sec-Fetch-Site: same-site` CSRF / 畸形与重复 `Authorization` 头防回退、32 并发请求、审计 `actor` 与 RP-Initiated Logout 及 CLI 负向启动校验 | 不变量 **I-39**、**I-40** 全部成立；纯 OIDC（无 `--api-token`）与 OIDC + Token 共存模式均通过验证。 | `AUTO-ALL` · `oidc_e2e.rs` · `oidc::tests::*` · `ui/tests/unit.test.mjs` |
| 实机通过 | **E2E-UI-02** | 浏览器实机 Web UI 全页面验收：依次操作 **Overview**、**Nodes**（Drain/Uncordon）、**Images**（流式拉取/删除）、**Profiles**（含 KMS `key_ref`）、**Types**、**Sandboxes** 列表与详情全 9 Tab（Overview / Exec Console 流式+Kill 与交互 PTY / Files 读写+Patch+Grep / Sessions & Services / Snapshots / SQLite / Keychain Local+Vault 创建与轮换回填 / Network / Access & MCP）以及 **Audit & Metrics** | 所有页面零控制台报错、鉴权弹窗正确切换 Token、Keychain Tab 区分 `Local`/`Vault` 徽章且轮换时自动回填 `raw_ref`、PTY 终端可交互输入输出。 | `LIVE-INFRA`（浏览器/Playwright） |
| 实机通过 | **E2E-SDK-TS** | TypeScript SDK（ESM + CJS）：验证 1-Hop Worker 直连与 `409 LEASE_FENCED` / `X-Rsandbox-Fallback-Safe: pre-exec` 优先回退（`SU-13`）、非幂等操作仅限 6 种预连接错误回退、`redirect: "manual"` + `worker_direct_url` / `ticket.sandbox_id` 校验（`SU-03`）、NDJSON `execStream` + `AbortSignal` 触发 `killExec`、`keychainSet(vault_ref)` 强制经 Controller、`keychainGet` 遇未解析 Vault 自动回退 Controller、以及 **OpenAI / Anthropic / Vercel AI** 适配器 | `npm run build`（ESM & CJS）及单测 + 实机 `e2e.test.mjs` 全通过（不变量 **I-30, I-44**）。 | `AUTO-ALL` + `LIVE-INFRA` · `sdks/typescript/tests/unit.test.mjs` · `e2e.test.mjs` |
| 实机通过 | **E2E-SDK-PY** | Python SDK（Sync + Async）：验证 1-Hop 直连与单调失效代数防陈旧票据覆写（`SU-07`）、`X-Rsandbox-Fallback-Safe: pre-exec` 优先回退（`SU-13`）、`worker_direct_url` / `ticket.sandbox_id` 校验（`SU-03`）、Keychain 路径归一化与 `vault_ref`/`raw_ref`、文件/SQLite/Session/Service/Snapshot API、以及 **OpenAI Agents / Anthropic / LangGraph** 适配器 | `pytest tests/test_unit.py` 及实机 `tests/test_e2e.py` 全通过（不变量 **I-30, I-44**）。 | `AUTO-ALL` + `LIVE-INFRA` · `sdks/python/tests/test_unit.py` · `test_e2e.py` |

---

## 13. 属性回归、形式化不变量与性能门禁（`E2E-GATE`）

| 勾选 | 用例 ID | 门禁项 | 放行标准 | 对应命令 / 资产 |
| :---: | --- | --- | --- | --- |
| 回归通过 | **E2E-GATE-01** | 确定性属性测试与形式化证明门禁全绿（覆盖 **I-01 .. I-44** 与 **V-BUG-1 .. V-BUG-8**，39/39 属性测试 + 23/23 Z3 `QF_BV` 验证） | 0 失败，所有种子化随机用例与符号证明全部通过。 | `cargo test --test property_tests --test vault_property_tests && cargo test -p rsandbox-orch --test property_tests` |
| 实机通过 | **E2E-GATE-02** | Vault 热路径性能不退化（`--release`） | `resolve_str_arc` < `50 ns/op`；`CompiledVaultAllowlist` < `100 ns/op`；128 线程冷风暴 Vault HTTP 命中 `= 1`；`S3ObjectStore::snapshot_auth_for_date` < `60 ns/op`。 | `cargo test --release --test vault_perf_benchmark -- --ignored --nocapture` |
| 实机通过 | **E2E-GATE-03** | 核心存储与编排性能基准不退化（`--release`） | Delta Flush、SIMD Grep、Wu-Manber Redactor、Audit 索引过滤无数量级回退。 | `cargo test --release --test perf_benchmark -- --ignored --nocapture` · `cargo test --release -p rsandbox-orch --test perf_benchmark -- --ignored --nocapture` |
| 未签核 | **E2E-GATE-04** | 已知架构边界（**C1 .. C7**）发布前合规确认 | 确认生产部署已按 [INVARIANTS_AND_PROOFS.md](./INVARIANTS_AND_PROOFS.md) 配置：`PR_SET_DUMPABLE=0` / 禁 swap（C6）、合理的 `--vault-cache-ttl-secs` 与 `stale_grace`（C7）、非 loopback 强制配置独立强 `cluster_token` / `api_token` / `mcp_token`、PG HA 启用 Vault 托管 `default_keychain_kek_sha256`。 | 人工运维核验 |
| 发布门禁 | **E2E-GATE-05** | 推送标签或人工复验版本 | 八个必需作业均成功，标签和附件未变化才允许公开草稿。预览不写入 Release。 | [0.3 节](#release-stability) · `python3 tests/release_draft.py` · `python3 tests/release_gate.py` |

---

## 14. 发布签核记录（Release Sign-off）

2026-12-08，基准提交 `3a20866` 加当前工作区改动。项目构建、测试和运行在 OrbStack Linux ARM64 完成，浏览器使用 macOS 上的 Chrome。67 项中，65 项通过对应套件或实机验证，1 项部分验证，1 项待生产运维签核。

| 层级 | 本轮结果 | 证据 |
| --- | --- | --- |
| L1 工作区回归 | Linux 通过 | Rust workspace 180 通过，0 失败。默认忽略的 5 个用例已分别执行。UI 6 个单测和生产构建通过。TypeScript 的 ESM/CJS 构建、7 个单测和 1 个 live 用例通过。Python 8 个单测和 2 个 live 用例通过。两个 SDK 的 live 用例均零跳过。 |
| L2 内核与升级 | 内核回归和 v0.3.3 升级通过 | 在委派的 cgroup v2 子树执行内存、CPU、PID 和 CgroupNS 断言。在真实 RustFS 上分别升级明文和加密工作区，读回运行中与升级前已休眠沙箱的数据。双控制器滚动过程中持续读同一工作区，58 次逻辑读取成功，旧、新控制器分别返回 22 和 36 次。 |
| L3 外部设施 | 测试环境实机通过 | PostgreSQL 17 多副本并发启动、故障接管及迁移。Vault 1.21.2、Kubernetes 投影 JWT、HTTP 代理、HTTPS 双向 TLS、真实 S3 协议、Docker Hub 和 Chrome 均已执行。 |
| 属性与性能 | 测试门禁通过 | 确定性属性集通过。Vault 三次 release 测量及 v0.3.3 对照见下表。生产签核单列于 GATE-04。 |

### 实机证据与范围

- Kubernetes 中的控制器使用 3600 秒投影 JWT 登录 Vault。Vault 角色 TTL 为 60 秒，最大 TTL 为 140 秒。连续 905.5 秒的 182 次业务读取全部成功。另一个 Pod 的 600 秒投影在观测第 450 秒实际更换，继续到第 605 秒，累计 122 次鉴权请求成功。Vault 审计中可见续租和重新登录，也有一次被拒的续租请求；业务探针没有失败。
- 普通 Pod 可以执行加密文件读写，但其内核策略拒绝嵌套挂载 `/proc`。Pod 内 Controller 与独立 OrbStack Linux Worker 的组合跑通了远端镜像分发、加密工作区和沙箱内 Vault Keychain 注入。受测产品状态目录的 191 个普通文件未发现 Vault 服务 Token 标记。OTLP 接收端收到携带预期 trace ID 的 span，并验证了从 Vault 解析的 Bearer Header。
- RustFS 的 8 个并发条件写仅有一个成功，过期 ETag 的删除被拒，当前 ETag 的删除成功。受测 MinIO 版本忽略 DELETE 的 `If-Match`，直接条件删除的探测与拒绝分支保住了业务对象。两条独立同步链路并发上传各 16 MiB，另一工作目录拉取后的 SHA-256 全部相符。Local 和 PostgreSQL 两种模式均拒绝重叠 RW 前缀，并允许不重叠前缀。
- Chrome 走完 7 个主页面和沙箱的 9 个标签页，实际验证 PTY 输入回显、流式 exec 终止、文件修改与检索、会话与服务、快照、SQLite、两种 Keychain 来源、KMS Profile 保存与重新登录。正常流程未出现控制台错误，故意输入错误凭据时得到预期 401，随后能在 PostgreSQL 审计中查到 `auth.denied`。Python REPL 实际跨两次调用保留变量、环境和工作目录。
- SDK 通过真实沙箱回读验证了 Anthropic、OpenAI、Vercel AI 工具接口、OpenAI Agents 的 `FunctionTool` 以及 LangGraph 适配器返回的 LangChain `StructuredTool`。Vercel AI SDK 6.0.343 的 TypeScript 调用签名通过严格类型检查。这些用例在工具边界执行，没有调用计费模型。
- **ENC-05 部分验证**。内核实测覆盖 tmpfs、密钥隔离和加密根层。现有映射用例没有在 `SYNC_IN` / `FLUSH_NOW` 两个时点强制调度目录替换，无法据此签署该竞争条件。
- **ORCH-06 版本范围**。真实旧版本为 v0.3.3，与工作区同为 Worker 协议 2。另用保存为协议 1 能力的节点记录启动当前控制器，通过真实 HTTP 调用验证 scoped exec 和直连票据均返回 409，并提示升级 Worker。此兼容分支使用测试状态；没有运行协议 1 的历史 Worker 二进制。
- **GATE-04 待生产签核**。受测虚拟机启用了 zram 和磁盘 swap。生产机器的 swap、三种 Token、Vault 缓存和 KMS 宽限期配置未提供。本轮没有更改共享主机策略。

### 修复与复测

| 问题 | 修复后的验证 |
| --- | --- |
| MinIO 在 412 后关闭连接，后继合法条件 PUT 偶发连接重置 | 条件 PUT 改用独立连接，避免重放结果不明的写入。真实 MinIO 同一场景连续通过 50 次。 |
| 流式文件 PUT 等操作收到 403 后没有刷新动态签名凭据 | 回归用例在修复前返回 403。修复后重新取凭据、从文件开头上传，验证实际字节并继续拒绝冲突写。Vault KV 缓存遵循 C7。 |
| PostgreSQL 接受与源目录不同的 Keychain KEK，也允许副本混用密钥管理模式 | 实际 Vault 测试验证错误源密钥和混用模式均被拒绝，匹配密钥重复迁移成功。PG 中只保存托管 KEK 指纹，新控制器读回原加密文件和原 Keychain。 |
| 审计缺少结果、时间下界和鉴权失败事件 | Local 与 PG 均实测 `action`、`outcome` 和时间边界。旧记录为 `unknown`。401/403 记录方法、路由模板及状态码，回归验证不保存测试密码、路径实参或查询串。 |
| Vercel AI 拒绝适配器生成的 Schema | 修复前真实 `asSchema` 抛出 TypeError。修复后框架识别内置 Schema，类型化入口也支持框架的原生工厂；实机工具读回文件。 |
| `rsandboxd ctl` 输出管道被提前关闭时 panic | 使用关闭读端的真实进程管道复测，CLI 成功退出。 |
| 六个编排套件按旧 Cargo 目录结构定位二进制，文档命令也可能静默跳过 SDK 实机用例 | 改用 Cargo 提供的二进制路径，补齐休眠升级断言，纠正 SDK、滚动脚本与 Vault 部署示例。最终 workspace 及 SDK 回归通过。 |

### 性能门禁

同机、同一 release 工作负载各测三次，下表为中位数。数值仅适用于本次 OrbStack ARM64 环境。

| 工作负载 | v0.3.3 | 当前工作区 |
| --- | ---: | ---: |
| 2000 个文件中修改 1 个，Delta Flush | 6.798 ms/op | 7.652 ms/op |
| 明文 10 MB Grep | 1.516 ms/op | 1.666 ms/op |
| 加密 5 MB Grep | 0.901 ms/op | 0.981 ms/op |
| 200 个密钥的约 2 MiB 输出脱敏 | 0.557 ms/scan | 0.424 ms/scan |
| 1.5 万条审计记录过滤 | 0.111 ms/op | 0.130 ms/op |

Vault 单独三轮中，缓存读取为 16.7–20.4 ns/op，编译后的前缀匹配为 59.2–64.5 ns/op，SigV4 签名键快照为 26.3–32.1 ns/op。每轮 128 个线程同时冷读均仅发起 1 次 Vault HTTP 请求。

---

### v0.5.0 增量签核记录（控制台 OIDC 登录、RBAC 与审计溯源）

2026-12-09，基于 `v0.4.0`（`e32ddcc`）叠加控制台 OIDC SSO、RBAC、无状态 HA Cookie、审计 `actor`（含 PostgreSQL Migration v4 及局部索引 `idx_orch_audit_events_actor_ts`）与第二轮安全/性能加固提交。全部构建、静态检查与测试在 OrbStack Ubuntu Linux 中完成：

- **Rust `rsandbox-orch` 全量回归**：`--lib` 40/40（含 7 项 OIDC 核心单测，1 ignored）、`oidc_e2e` 4/4、`ui_api_e2e` 5/5（含真实 PostgreSQL Migration v4 与局部索引核验）、`pg_ha_e2e` 5/5（真实 PostgreSQL 实跑）、`mcp_e2e` 9/9、`property_tests` 12/12（含 `actor` 审计过滤快慢路径等价）、`vault_orch_e2e` 3/3、`observability_e2e` 1/1、`agent_platform_e2e` 2/2、`orchestrator_e2e` 11/11，全部通过；`rsandbox-orch` Clippy 0 warning。
- **Web UI 与多语言 SDK**：Web UI `tsc --noEmit`、`unit.test.mjs`（7/7）与生产构建通过；双架构 Linux 发布二进制（`amd64` / `arm64`）、Python wheel 与 TypeScript tarball 完成构建、SHA-256 核对与启动冒烟验证。

---

### v0.5.1 增量签核记录（4 轮 46 项 P1 数据一致性、崩溃恢复、滚动升级与会话隔离修复）

2026-12-09，基于 `v0.5.0`（`f23865f`）完成 4 轮深度审计与回归修复（累计关闭 **46 项 P1**：第 1 轮 15 项、第 2 轮 12 项、第 3 轮 9 项、第 4 轮 10 项）。全部构建、静态检查与测试在 OrbStack Ubuntu Linux 中完成：

- **存储、同步与崩溃恢复（`tests/p1_audit_regressions.rs`、`p1_round2_regressions.rs`、`p1_round3_regressions.rs`、`p1_round4_regressions.rs`）**：覆盖 SQLite 热日志受控回滚、加密 delta 回滚遇 `EIO` 保留备份、单事务日志原子提交（`workspace`/`upper`/`work`/`vfs_rootfs`/加密索引/`config.json`/`.sync_state.json`）、版本化内容对象防并发 GC 误删、快照分代隔离与并发删除/覆写/fork 读写锁升级、远端已删快照拒绝恢复、OverlayFS whiteout 与 `user.overlay.opaque` Fail-Closed、仅改权限拉取不污染原 inode、远端名称条件占用防抢占、禁止普通 `push` 复活已销毁沙箱、`push --force` 完整重建可浏览路径、`.rsbx_` 用户文件与 258 层深目录保护，全部通过。
- **控制面、滚动升级、会话与控制台（`crates/rsandbox-orch/tests/p1_orch_regressions.rs` 13/13、`pg_ha_e2e.rs` 7/7）**：覆盖真实 PostgreSQL 17 上 `fork`（含 `start=true` 与 `start=false`）控制器崩溃幂等恢复、多加密后台服务工作区与可写根层合并、持续写入周期自动检查点、自然退出服务不阻断检查点、新旧 Worker 双向迁移预检与混部 `fork` 能力调度、快照恢复失效旧会话并防止加密 tmpfs 覆盖、Python/Node 持久会话超时进程组隔离与 `RSBX_EOT` 原始管道排空屏障、控制台原子新建（`create_new` + 混部兼容）与完整大文件流式下载（`/fs/download`），全部通过。
- **全工作区与产物验收**：Rust workspace 全量测试 **237 通过、0 失败、5 忽略**（含真实 PostgreSQL 17 HA 测试 7/7）；Web UI `tsc -b`、`vite build` 与 `unit.test.mjs`（9/9）通过；TypeScript SDK 与 Python SDK 单测通过；双架构 Linux 发布二进制（`arm64` / `amd64`）、Python wheel 与 TypeScript tarball 完成构建与 SHA-256 核对。

### v0.5.2 增量验证（2026-12-10）

本轮在 OrbStack Ubuntu ARM64 上验证了第 5 至第 7 轮稳定性修复，基线为 `v0.5.1`。新增回归覆盖加密工作区与 SQLite 恢复、镜像和快照一致性、只读路径与文件元数据、对象卷交接、会话与 PTY 生命周期，以及 PostgreSQL 幂等和租约状态更新。

| 范围 | 本轮结果 |
| --- | --- |
| Rust 工作区 | `cargo test --locked --workspace --all-targets --all-features --no-fail-fast` 报告 271 项通过、0 项失败、5 项默认忽略。使用实际 PostgreSQL 16 运行 HA 9 项及审计分页测试。修复两处测试类型推断后，Rust 1.88 的工作区全目标检查及 Vault 属性测试 6 项通过。 |
| Linux 与持久层 | 在委派 cgroup v2 子树中补跑内存、CPU、PIDs 和 cgroup namespace 测试。RustFS 通过条件写删验证。从 `v0.5.1` 升级的明文和加密场景在文件桶和 RustFS 上各验证一次，共 4 项通过。 |
| 控制台与 SDK | Web UI 类型检查、9 项单测及生产构建通过。Chrome 验证执行期间锁定输入、取消提示及再次运行。TypeScript SDK 7 项单测及 1 项实机测试通过。Python SDK 9 项单测及 2 项实机测试通过。 |
| Release 性能 | 补跑 4 项默认忽略的基准。Vault 缓存读取 15.9 ns/op，编译后的前缀匹配 55.6 ns/op，SigV4 签名快照 28.0 ns/op。128 线程冷启动只访问 Vault 测试端点 1 次。与 `v0.5.1` 的同环境微基准对照符合 GATE-03，3,000 文件工作区中普通写入的三次轮测中位数从 39 增至 52 µs/op。 |
| 发布包 | ARM64 运行 CLI 创建及执行沙箱。AMD64 在 OrbStack 模拟的 Ubuntu 24.04 上验证 glibc 2.39、两个程序启动、控制面就绪和内嵌 UI。Python wheel 安装后可导入，TypeScript tarball 的 ESM 与 CJS 入口均可加载。 |

本轮覆盖 OrbStack、PostgreSQL 16 和 RustFS。生产 Kubernetes、真实 AWS S3 和原生 AMD64 硬件未在本轮复验。Vault 回归覆盖本地测试服务及 TLS/mTLS，生产 Vault/OpenBao 部署仍按 GATE-04 独立验收。

## 15. v0.5.5 稳定性回归

2026-12-12 在 OrbStack 原生 ARM64 Linux 上使用 Rust 1.100.1 验证。基线为 `158d61a`，历史兼容性使用 v0.5.4 发行包。故障注入使用临时工作区、独立 PostgreSQL 17 数据库和测试桶。

在仓库根目录执行以下测试。配置 0.2 节的 PostgreSQL 测试变量，并为两轮审计测试分别指定空数据库。S3 条件操作及基准测试单独在优化构建下运行。

```sh
cargo +1.100.1 test --offline --locked --workspace --all-targets --all-features --no-fail-fast
cargo +1.100.1 test --offline --locked --workspace --all-targets --release --no-fail-fast
```

全特性调试构建和默认特性优化构建各通过 280 项，均无失败。两轮都在 PostgreSQL 17 上执行了 9 项高可用测试及审计分页测试。默认跳过的 1 项 S3 条件操作测试和 4 项基准测试按 0.2 节单独运行，全部通过。另在委派的 cgroup v2 子树中验证了内存、CPU、进程数硬限制和 cgroup 命名空间。

| 风险 | 修复前复现 | 修复后验证 |
| --- | --- | --- |
| P0 远端数据丢失 | 移走本地工作区后推送，第二节点拉取后找不到原文件。强制拉取中断也曾留下可推送的空目录。 | 普通和强制推送都拒绝损坏的副本，第二节点可读到原文件。另模拟下载中断，再次推送仍被拒绝，补齐远端文件后可成功恢复。 |
| P0 快照覆盖有效数据 | 快照工作区缺失、文件改名、明文等长损坏或 Keychain 缺失时，恢复仍可能返回成功。缓存损坏后整目录替换也会丢失仅在本机保留的可写层。 | 恢复与派生先校验新快照摘要。可重建的远端缓存按当前代次重新拉取，无法确认可写层有其他副本时保留现场。旧版本地快照仍按文件数和字节数检查，无法识别所有等长损坏。 |
| P0 加密写回丢失已提交文件 | 命令启动后移走加密工作区或挂载卷的索引。命令写入新文件并以成功退出，旧文件变得不可读。 | 命令执行中分别移走工作区目录、卷数据目录及各自的索引。四种情形写回均失败且未重建缺失路径，补回后旧文件均可读。已挂载的卷和新挂载也拒绝把现存密文当成空卷。 |
| P1 中断恢复丢失日志 | 恢复曾清除损坏的事务日志。加密增量清单截断后，读取会清掉待提交标记并留下未提交文件。 | 分别模拟提交前缺少备份和提交后缺少目标目录，连续重试 3 次都保留恢复依据。补齐后能回滚或完成提交。损坏的增量清单及缺少原工作区的部分备份均保留，修复后可重试。 |
| P1 流式会话阻塞 | 客户端停止读取，执行时限设为 500 毫秒，6 秒后检查点仍拿不到锁。 | 填满输出队列后检查点正常完成，消费者继续读取时收到错误终态。另验证子进程不读标准输入时写入也能超时。 |
| P1 后台写入漏同步 | Shell 后台任务在检查点后把文件从 A 改成 B，下一轮检查点后远端仍为 A。 | 保持会话打开，无后续 API 写入，下一轮检查点后远端为 B。 |
| P1 后续 HTTP 请求断开 | 客户端分开发送请求头和 `{}` 时，检查点或快照恢复可能先回复成功再关闭连接，复用连接的下一次操作得不到响应。 | 通过 `Expect: 100-continue` 确定性复现并检查同一连接上的两次响应。另用空请求体、`{}` 和带字段的 JSON，分别连续发送和分开发送，60 组请求均能复用连接。 |

### 并发与故障恢复

- 五项存储回归各执行 20 轮，两项会话回归各执行 5 轮。另在快照恢复的日志写入和提交标记切换时进行 40 轮进程中断演练。实际中断 39 次，其中 17 次回滚、22 次完成提交，另 1 次进程已正常退出。每轮均由独立进程两次回读文件及 Keychain，两者始终属于同一版本。
- 分别用 6 个和 4 个并发客户端在单个服务上轮换 210 个和 360 个 Shell 与 Python 会话，覆盖明文和加密沙箱。合计 16,140 次普通执行、15,000 次流式执行及 3,570 次检查点均通过，逐次校验命令计数、流式终态和会话回收，重启后再次核对落盘内容。
- 8 个沙箱各运行 3,000 轮，合计 230,565 次 API 调用。共执行 6,000 次快照创建及恢复、4,800 次 MCP Python 脚本、8,160 次显式检查点和 1,408 次休眠唤醒。每 100 轮完成检查点后重启服务，交替发送 `SIGKILL` 和 `SIGTERM`，各 15 次。每次重启均逐个核对文件、SQLite 和 Keychain 中的值，30 次均与最后一次写入一致。
- 另用 6 个沙箱在同一服务进程上连续运行 24 批，最后强制重启并回读。共完成 110,774 次调用，含 2,880 次快照恢复。每批结束时采样，文件描述符为 13～16 个，常驻内存约 33～37 MiB。
- 对同一工作区使用 6 个并发客户端各追加 100 个唯一标识，同时创建 12 个快照。明文、加密两组均无丢失和重复，按创建次序恢复的快照均为最终文件的完整行前缀。仅在收到 `SANDBOX_BUSY` 后退避重试，其他错误立即终止。遇到 `OUTCOME_UNKNOWN` 应先核实操作结果。
- 在独立挂载命名空间中将 48 MiB 的临时文件系统填充至仅余 128 KiB。明文和加密工作区分别尝试写入 1 MiB、覆盖同名快照、恢复快照。六次操作均返回空间不足，原文件可读，释放空间后旧快照可恢复，重试写入和覆盖成功。
- RustFS 和 MinIO 各通过 20 轮并发条件操作。RustFS 按 ETag 条件删除，受测 MinIO 不支持该能力，客户端拒绝删除并保留对象。仅给后者设置 `RSANDBOX_TEST_UNSUPPORTED_DELETE=1`。

### 安装与升级

- 用默认特性的优化构建和 v0.5.4 随包的同一默认 Python 根文件系统组装本地 ARM64 测试包。仅保留回环网络，从全新目录安装，验证 CLI 并发首次启动、已有默认镜像保留和 MCP 执行 `task.py`。控制台构建及类型检查、控制台和两个 SDK 的 25 项单元测试、两个 SDK 的 3 项真实服务端到端测试均通过。
- 使用 v0.5.4 与 v0.5.5 两版 CLI 交叉创建明文和加密快照，在本地和跨节点双向验证恢复、派生与独立写入。另用新版本读取等长损坏的缓存，确认重新拉取正确内容，并验证远端同名覆盖或删除后不再使用旧副本。文件桶、RustFS 和 MinIO 各验证明文及加密工作区，从 v0.5.4 迁移、替换 Worker 并重启 Controller，6 种组合均通过。
- [AMD64 原生验收](https://github.com/SamuelSupe/rsandbox/actions/runs/48912811267/job/150435894254)和 [ARM64 原生验收](https://github.com/SamuelSupe/rsandbox/actions/runs/48912811267/job/150435894179)均从草稿下载对应安装包并核对摘要，断网后完成全新安装与 MCP Python 脚本执行。生产 Kubernetes 和 AWS S3 不在本轮实测范围内。
- 公开发布后从 [v0.5.5 Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.5) 下载全部三项附件，逐一核对草稿和正式附件的 ID、字节数与 SHA-256。两种架构的 CLI、守护进程和 Python 均与包名相符。在 OrbStack 断网执行发布页原始命令，使用正式 ARM64 包验证 Python 3.13.17、MCP、64 个持久会话及 4 次重启。

### 发布草稿的延迟可见性

[首次准备草稿](https://github.com/SamuelSupe/rsandbox/actions/runs/48912811267/job/150435330593)时，创建成功后的立即查询未能确认草稿，流水线在上传前停止。随后[重跑失败作业](https://github.com/SamuelSupe/rsandbox/actions/runs/48912811267/job/150435830104)，复用同一次构建上传并通过验收。后续版本会在新草稿尚未出现在列表中时重试读取，累计退避最多 63 秒。

在安装了 Bash、jq、GNU sha256sum 和 PyYAML 的 Linux 环境，从仓库根目录执行 `python3 tests/release_draft.py`。该测试直接运行工作流中的候选包准备步骤，模拟 GitHub 返回结果。延迟可见时只创建、上传各一次，持续不可见时停止上传。另验证已有草稿可复用、已发布版本或预发布类型不符时拒绝覆盖、附件摘要不符时不向验收作业传递候选包。

## 16. v0.5.6 终端启动与发布验收

打开交互终端后立即写文件时，旧版 Worker 可能在子进程仍持有沙箱共享锁时就报告就绪，第一次写入因锁冲突返回“沙箱忙”。[修复](https://github.com/SamuelSupe/rsandbox/commit/ebce021)让 Worker 等待子进程确认已完成启动同步，再放行后续写入。交互终端的整个生命周期无需持有操作锁。

在 OrbStack 原生 ARM64 Linux 上，旧实现独立运行 25 轮出现 1 次写入冲突。回归用例主动持有沙箱锁，让子进程停在启动阶段，确认旧实现过早返回。释放锁后，测试要求终端保持打开，同时在 8 秒内完成写文件、读回、执行命令和创建检查点。修复后的优化构建连续 25 轮通过。

```sh
cargo +1.100.1 build --locked --workspace --bins
cargo +1.100.1 test --locked -p rsandbox-orch --test p1_orch_regressions \
  r7_orch_pty_does_not_starve_concurrent_ops -- --exact
```

[八项发布门禁](#release-stability)使用标签源码和草稿中的实际安装包。优化构建还会在后台会话写入、流式输出阻塞与 PTY 启动三项回归上各重复 5 轮。跨版本快照与滚动升级基线为 [v0.5.5](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.5)。

### 正式发布与复核

2026-12-12，推送标签 [v0.5.6](https://github.com/SamuelSupe/rsandbox/tree/v0.5.6)（[79e91b5](https://github.com/SamuelSupe/rsandbox/commit/79e91b5cc8fcf16bb7214660e4da8c3e19dfb817)）触发[发布工作流](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107)。八项门禁首轮全部通过后，GitHub Actions [自动公开了草稿](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150466823518)。

| 环境 | 验收日志 | 实测结果 |
| --- | --- | --- |
| AMD64 标签源码 | [调试构建](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650789) · [优化构建](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650741) | 两次全量回归各通过 280 项，含单独运行的 cgroup v2 硬限制测试。优化构建另通过 5 轮 PTY 回归和 6 种滚动升级组合。 |
| 原生 ARM64 Linux | [断网安装与 MCP](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650810) · [并发压测](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650864) · [故障恢复](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650833) | 通过 3 项门禁。用随包 Python 运行 `task.py`，完成 31,140 次会话执行和 30 次重启后的数据核对。 |
| 原生 AMD64 Linux | [断网安装与 MCP](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650812) · [并发压测](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650908) · [故障恢复](https://github.com/SamuelSupe/rsandbox/actions/runs/48921135107/job/150463650836) | 通过相同的 3 项门禁，独立完成同等负载和全部重启核对。 |

从 [GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.6) 的三个直链重新下载两个安装包和 [SHA256SUMS](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.6/SHA256SUMS)。附件 ID、字节数和 SHA-256 均与验收前的草稿一致，包内 CLI、守护进程和 Python 的 ELF 架构均与包名相符。

在 OrbStack 原生 ARM64 和模拟 AMD64 Linux 上，仅保留回环网络，从空目录执行发布页原始安装命令。两个架构均自动选对安装包，安装的三个文件与包内文件逐字节一致，`rsandbox` 和 `rsandboxd` 均报告 `0.5.6`。另在 ARM64 上确认缺失或错误的摘要会在解压前阻止安装。

ARM64 正式包通过 MCP 使用内置 Python 3.13.17 执行 `task.py`，得到 `120`。再通过 WebSocket 连续打开 25 次交互终端。每次连接后立即写文件、读回、执行命令、创建检查点，并在仍打开的终端内读回本轮写入的内容，25 轮全部通过。

## 17. v0.5.7 深度安全审计、形式化验证与性能回归

2026-12-26 在 OrbStack 原生 ARM64 Linux（`ubuntu`，Linux 7.2.12，Rust 1.100.1）完成全仓深度审计、形式化不变量证明、性能优化与全量 E2E 门禁复测，基线为 `v0.5.6`（`ca05b1f`）。跨版本快照与滚动升级基线为 [v0.5.6](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.6)。

### 安全隔离、存储一致性与控制面加固范围

- **Linux 内核与网络隔离**：Seccomp-BPF 新增 `ioctl(TIOCSTI/TIOCLINUX)` 与 `socket`/`socketpair` 地址族白名单防护；`CallerVerifier` 与网络代理补齐 `SHUT_WR` 半关闭响应侧复验、connect 前后双点复验及 `/proc/<pid>/smaps` COW 代码页检测；`--writable-rootfs` 下自定义 `PATH` 与非 `/usr` sealed CLI 顶层父目录递归只读锁树并从 Landlock `full_rw` 排除；Vault `Auto` 回退 KV v1 时按真实请求路径复验白名单并阻断静态 Token `lease_duration == 0` 永生。
- **加密/明文存储与 SQLite 加固**：修复明文/加密文件操作与 SQLite 路径软链 TOCTOU，增量加密写回补齐 `sync_data`/`sync_dir` POSIX 持久化屏障与双崩溃幂等恢复；`sync_push_with_fence` 强制要求远端围栏阻断销毁后复活；新增对象存储卷级 CAS Fencing（`_volumes/{sha256}/fence.json`）及严格祖先/后代交接协议；SQLite 启用 `PRAGMA temp_store = MEMORY`、私有 `0700` 暂存与符号链接 WAL 侧车解析，并通过括号作用域状态机过滤单引号及 schema 限定目录表引用，防止隐藏 `__rsandbox_*` 表泄露。
- **控制面、OIDC、脱敏与多端协议**：`OidcManager` 新增登出会话 `sid` 吊销表防重放；`SecretRedactor` 改为跨行 Base64 折叠偏移映射（`scan_wrapped_b64`）与 JSON 数值脱敏，并增加 `<=4` needle 线性快路径；`NodeRecord.cordoned` 跨 `Offline` 持久化（含 PostgreSQL Migration v5/v6）；持久会话取消/退出与后台服务启动锁互斥（**I-43**）；TypeScript SDK、Python SDK、Web UI 与 `rsandboxd ctl` 统一单段 URL 路径参数校验与限定范围 403 直连回退（**I-44**）。

### 本地 OrbStack 全量门禁与形式化验证结果

| 检查项 | 执行范围与命令 | 实测结果 |
| --- | --- | --- |
| 形式化验证 | [docs/INVARIANTS_AND_PROOFS.md](./INVARIANTS_AND_PROOFS.md) 全量 44 条不变量（`I-01 .. I-44`） | Z3 4.13.3 `QF_BV` Seccomp-BPF 符号证明 **23/23 `unsat`**（`x86_64` 12 项 + `aarch64` 11 项）；确定性属性测试 **39/39 PASS**（`tests/property_tests` 20/20、`tests/vault_property_tests` 7/7、`rsandbox-orch/tests/property_tests` 12/12）。 |
| Clippy 静态检查 | `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` 及 `--all-features` | **0 warnings / 0 errors**（修复前 12 warnings 全部清零）。 |
| Rust 全量工作区回归 | `RSANDBOX_REQUIRE_REAL_PG=1 cargo test --offline --locked --workspace --no-fail-fast`（真实 PostgreSQL 17） | **312 passed / 0 failed / 5 ignored**（`rsandbox` 179/179、`rsandbox-orch` 133/133，含 `pg_ha_e2e` 10/10、`ui_api_e2e` 5/5、`p1_orch_regressions` 29/29）。 |
| Delegated Cgroups v2 | `systemd-run Delegate=yes` + `RSANDBOX_REQUIRE_CGROUP_V2=1` 运行 `test_linux_cgroups_v2_hard_memory_oom_cpu_quota_pids_max_and_cgroupns` | **1/1 PASS**（零跳过）。 |
| Web UI / SDKs / 发布脚本 | UI `typecheck` + `npm test` + `vite build`；TS SDK `typecheck` + `build` + `unit.test.mjs`；Python SDK `pytest tests/test_unit.py`；`release_draft.py` & `release_gate.py` | UI **14/14 PASS**（主包 `286.09 kB`，最大 chunk `xterm` `334.21 kB`，0 条 `>500 kB` 告警）；TS SDK **12/12 PASS**；Python SDK **16/16 PASS**；发布门禁脚本全部通过。 |

### 修复前后性能对比（OrbStack Linux ARM64，`--release` 与 PostgreSQL 17）

| 工作负载 | 修复前基线 | v0.5.7 实测 | 提升 / 门禁结论 |
| --- | ---: | ---: | --- |
| PostgreSQL 10 万行 `orch_audit_events` 稀疏 `sandbox_id` 查询（Migration v5/v6） | 13.131 ms | **0.030 ms** | **437.7× 提速**（`idx_orch_audit_events_sandbox_ts`，0 filtered，23 buffers） |
| PostgreSQL 10 万行无过滤排序 `ORDER BY ts DESC, id DESC LIMIT 51` | Incremental Sort | **0.014 ms** | 零排序（`idx_orch_audit_events_ts_id`，3 buffers） |
| `enc_ws_flush_1_of_2000_files`（增量加密写回） | 16.976 ms/op | **5.869 ms/op** | **2.89× 提速**（PASS） |
| `plain_fs_write_with_3000_files` | 0.174 ms/op | **0.036 ms/op** | **4.83× 提速**（PASS） |
| `plain_fs_grep_10MB_200files` / `enc_fs_grep_5MB_100files` | 3.625 / 3.995 ms/op | **1.912 / 1.781 ms/op** | **1.90× / 2.24× 提速**（PASS） |
| `force_remove_dir_all_3000_files` | 49.655 ms/op | **4.140 ms/op** | **12.0× 提速**（PASS） |
| `state_store_list_audit_15k_filtered` | 0.341 ms/op | **0.181 ms/op** | **1.88× 提速**（写入增量更新缓存，不再全清） |
| Vault `resolve_str_arc` / `CompiledVaultAllowlist` / `CachedS3Auth` | 31.8 / 78.7 / 64.6 ns | **18.5 / 70.5 / 31.3 ns** | 全部满足 GATE-02（`<50 / <100 / <60 ns`，128 线程冷风暴严格 `1` 次 HTTP 请求） |
| `secret_redactor_200keys_2MB`（含跨行 Base64 折叠扫查） | compile 1.647 ms, scan 0.748 ms | **compile 0.89–1.41 ms, scan 2.18 ms** | 编译提速 14%–46%；新增 64/76 列跨行 Base64 防绕过后吞吐仍达 ~918 MB/s |

## 18. v0.5.8 全仓深度评审、安全加固、通用化改造与 OrbStack Linux 验证

2027-01-02 在 OrbStack 原生 ARM64 Linux（`ubuntu`，`Linux 7.2.12-orbstack aarch64`，Rust `1.100.1`，Python `3.13.7`，Node `v20.19.4`）完成全仓深度审计、48 项问题（**1 P0**、**28 P1**、**19 P2**）及独立终验额外发现的 2 项问题闭环修复与全量验证，基线为 `v0.5.7`（`377238f` / `bb0bee0`）。跨版本快照与滚动升级基线为 [v0.5.7](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.7)。

### 安全加固、稳定性修复与通用化范围

- **核心运行时、镜像、网络网关与加密（`RT-01`..`RT-10`，新增 `tests/review_runtime_regressions.rs`）**：Linux Stage 1 `append_dir_deterministic` 改为严格 `dirfd` 锚定（`openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` / `fstatat` / `st_dev == root_dev`），根除活体 `upper` tmpfs 软链调包宿主机文件泄露（P0 `RT-01`）；删除 `oci.rs` 不完整副本并统一使用扩展后的 `is_private_or_special_ip`（补齐 RFC 5737 与 6to4 `192.88.99.0/24`）及拨号期单次解析 `PublicOnlyResolver` 覆盖初始 URL、Bearer Realm 与重定向（`RT-02`）；`AllowedL7::AnyTcp` `CONNECT`/`SOCKS5` 隧道补齐连接前后双点 `reverify_active_caller`（`RT-03`），强化多点 SOCKS5 主机名拒绝、`udp`+`udp6` 精确五元组优先匹配与 16 MiB 有界 `/proc/{pid}/smaps` 读取（`RT-04`）；修复 `--stream-stdio` `AsyncMirror` 背压唤醒丢失（`RT-05`）、`--allow-cmds` 受信任目录仅取创建期 `PATH`（`RT-06`）、`storage_quota_bytes == 0` 加密 tmpfs 误缩容至 1 MiB（`RT-07`）、跨发行版/架构统一 `cli_bound` 锁定规范与 `GLIBC_TUNABLES`/`OPENSSL_CONF_INCLUDE` 拦截（`RT-08`）、原始 FD 去重与 `F_GETFD` 校验及 `ZeroizingKeychainMap`（`RT-09`）、以及多端口 DNS 动态监听原子规划（`RT-10`）。
- **存储、SQLite、加密工作区、对象存储与遥测（`ST-01`..`ST-12`，新增 `src/storage/confined.rs` 与 `tests/review_storage_regressions.rs`）**：修复 SQLite `AS window` / `t.window` / `CREATE TABLE ... AS` 目录改写绕过并在 `sqlite3_malloc64` 前安装 `ensure_sqlite_heap_limits()`（`ST-01`）；全链路加密工作区与加密卷解密改用零额外 I/O `VerifyingCipherReader` / `decrypt_stream_verified` 校验 `.encrypted_index.json` 中逐文件 `cipher_sha256`，阻断单文件密文回滚（`ST-02`）；抽取 `src/storage/confined.rs` 合并受限 I/O 与相对软链展开逻辑（`ST-11`），关闭 `sync push` 暂存及共享锁 `fs_ls`/`fs_stat`/`fs_cp_out`/`fs_patch` 的软链/FIFO TOCTOU（`ST-03`）；强化 S3 `bucket`/`region`/`endpoint` 权威校验（`ST-04`）；OTLP 客户端禁用 3xx 重定向并脱敏/零化凭据（`ST-05`）；补齐 `swap_dir_atomic`/`commit_sandbox_state_atomic`/`recover_restore_txn_v2` 的 `sync_dir` 持久化屏障（`ST-06`）；消除深层目录与 `0555`/`0000` 权限树的 `EMFILE` 及栈溢出风险（`ST-07`）；为 `LocalBucketStore` 引入 `.rsandbox-cas.lock` + `sync_data`/`sync_dir` 保证 CAS 线性一致性（`ST-08`）；修正用量缓存 `cached_at_ms` 与硬链覆盖计量（`ST-09`）、受限 `snapshot/upper/` 并发 fork 锁升级与二阶段 fenced 清理及精确键围栏前缀（`ST-10`）；全局统一 `storage_quota_bytes == 0` 无限语义与资源下限（`ST-12`）。
- **编排控制面 `rsandbox-orch`（`OR-01`..`OR-12` + `SU-05` / `SU-13` 服务端，新增 `crates/rsandbox-orch/tests/review_orch_regressions.rs`）**：15s Vault/文件令牌热刷新 Fail-Closed，绝不降级回无鉴权 `local-dev` Admin 或静默丢失 `mcp_token`（`OR-01`）；OIDC 会话吊销查库遇 PG 错误 Fail-Closed，命中即回填本地缓存，并通过 `PgBusEvent::ListenReconnected` 在 `LISTEN` 重连与 `Lagged` 时重载吊销表（`OR-02`）；阻断直连 Worker 对 Vault Keychain 的写/读并返回 `403` + `X-Rsandbox-Fallback-Safe: pre-exec`（`OR-03`）；`snapshot_restore` 同步 `_has_vault_refs` 标志（`OR-04`）；跨节点 `fork_sandbox` `sync_pull` 强制覆盖陈旧本地脏缓存（`OR-05`）；`RedactorCache` 增加按沙箱失效与 120s 空闲裁剪（`OR-06`）；`ctl` / `mcp-stdio` 禁用 3xx 重定向并校验 `--sandbox` 路径段（`OR-07`）；MCP SSE `progress`/`cancelled` 严格绑定会话 ID（`OR-08`）；加固 `eval_shell` 抵抗 `printf`/`cat` 遮蔽、空 `PATH` 与 `set -e` 提前退出（`OR-09`）；统一 `build_ureq_agent`、`Fs*Request -> WorkerFsRpcRequest` 校验转换与路径/MIME 公共表（`OR-10`..`OR-12`）；PTY WebSocket 废弃 `?ticket=`（返回 `400`）改用首帧 JSON 鉴权（`SU-05`）；Worker 仅在严格 pre-exec 错误输出 `X-Rsandbox-Fallback-Safe: pre-exec` 并在 `service_start` / `session_create` 启动子进程后清除该标记（`SU-13`）。
- **Python / TypeScript SDK、Web UI 与发布脚本（`SU-01`..`SU-14`，新增 `ui/src/utils/uiHelpers.ts` 与 `scripts/test_render_release_notes.py`）**：修复 TS SDK 适配器未捕获 `.finally()` 异常（`SU-01`）；Web UI 沙箱切换引入 `key={sandbox.id}`、标签级 `<ErrorBoundary>`、`AbortSignal` 与轮换明文淘汰防跨沙箱状态/密钥泄露（`SU-02`）；TS SDK 启用 `redirect: "manual"` + `assertNoRedirect()`，双端 SDK 校验 `worker_direct_url` 与 `ticket.sandbox_id`（`SU-03`）；UI 图像预览统一安全光栅 MIME 白名单拦截 SVG `data:` URL（`SU-04`）；`PtyTerminalPane` 迁移至首帧 JSON 鉴权（`SU-05`）；TS `parseNdjsonStream` 正确抛出 `AbortError` 并透传超时信号（`SU-06`）；Python & TS `LeaseTicketCache` 引入单调失效代数防陈旧刷新覆写，加固 Python 流式错误体与 `fs_download` 超时（`SU-07`）；UI 区分网络不可达与 4xx/500 业务错误防离线横幅抖动（`SU-08`）；补齐根级 `<ErrorBoundary>`、JSON 普通对象校验、审计分页轮询保留、会话 `create`/`close` 并发回收、大写错误码匹配与自定义 Shell 选项（`SU-09`..`SU-12`）；双端 SDK 优先识别 `X-Rsandbox-Fallback-Safe: pre-exec` 并合并工具集基类（`SU-13`）；发布脚本消除硬编码 `nogroup`、校验 semver 标签与 `https://` URL、补齐清理 `trap`（`SU-14`）。

### OrbStack Linux 全量验证矩阵（`orb -m ubuntu`，`aarch64`）

全部编译、静态检查、单元、集成、压力与端到端测试均在 OrbStack Linux（`CARGO_TARGET_DIR="$HOME/.cache/rsandbox-target-verify"`）执行：

| 测试套件 / 检查项 | 实测结果 |
| --- | --- |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS**（0 warnings, 0 errors） |
| `cargo build --workspace --bins` | **PASS** |
| `rsandbox` 单元与二进制测试（`--lib` + `--bin rsandbox`） | **55 / 55 passed** |
| `rsandbox` 新增深度评审套件（`review_runtime_regressions`、`review_storage_regressions` + 20/20 `st10` 压力轮测） | **18 / 18 passed**（+ 20/20 压测） |
| `rsandbox` 核心集成套件（`cli_contract`、`encrypted_storage`、`fs_and_fork`、`lease_fencing_and_mounts`、`linux_isolation`、`object_store_sync`、`oci_image_pull`、`property_tests`、`storage_and_fs`、`vault_integration`、`vault_property_tests`） | **82 / 82 passed** |
| `rsandbox` P1 稳定性与回归套件（`p1_audit_regressions`、`p1_round2`..`p1_round7`） | **54 / 54 passed** |
| `rsandbox-orch` 全量套件（`--lib`、`--bin`、`review_orch_regressions`、`ui_api_e2e`、`mcp_e2e`、`oidc_e2e`、`observability_e2e`、`property_tests`、`orchestrator_e2e`、`agent_platform_e2e`、`vault_orch_e2e`、`pg_ha_e2e`、`p1_orch_regressions`） | **149 / 149 passed**（1 ignored bench） |
| Python SDK（`pytest tests/test_unit.py` + 针对新版 `rsandboxd` 的实机 `tests/test_e2e.py`） | **20 / 20 passed**（18 unit + 2 E2E） |
| TypeScript SDK（`npm run typecheck` + `tests/unit.test.mjs` + 针对新版 `rsandboxd` 的实机 `tests/e2e.test.mjs`） | **16 / 16 passed**（15 unit + 1 E2E） |
| Web UI（`npm run typecheck` + `npm test` + `npm run build` + 内嵌 `/ui/` 一致性校验） | **18 / 18 passed**（0 TS errors） |
| 发布脚本（`bash -n scripts/*.sh` + `scripts/test_render_release_notes.py`） | **3 / 3 passed**（语法与单测全绿） |
| **总计** | **415 / 415 passed，0 failed** |
