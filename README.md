# `rsandbox`

`rsandbox` 是面向 AI Agent 的 Linux 原生执行沙箱。`rsandbox` CLI 以非特权用户运行，无需守护进程。`rsandboxd` 提供单机和集群控制面、Web 工作台、REST API 和 MCP 服务。

[文档站](https://samuelsupe.github.io/rsandbox/) · [安装与快速上手](https://samuelsupe.github.io/rsandbox/getting-started.html) · [项目架构图](https://samuelsupe.github.io/rsandbox/architecture.html) · [E2E 测试清单](docs/E2E_TEST_CHECKLIST.md) · [不变量与形式化证明](docs/INVARIANTS_AND_PROOFS.md) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

它聚焦于解决 AI Agent 代码/命令执行场景中的四大核心诉求：

1. **独立的存储 + 1:1 对象存储直映（Isolated Storage Mapped 1:1 to Object Storage）**：
   - 本地执行层：每个沙箱拥有独立的本地 POSIX 缓存层（Rootless OverlayFS `userxattr` + 独立 `/workspace` 数据卷 + `vfs` 自动降级驱动），执行期享受原生磁盘 I/O 与完整 POSIX 语义。
   - 远端持久层同时维护可浏览的 1:1 路径与按世代版本化的内容寻址恢复对象（`_objects/{category}/{sha256}.r{rev}_{rand}`）。工作区、SQLite 热日志受控回滚/WAL 检查点、配置和选配的可写根层（OverlayFS 与 VFS 差异提取）准备完成后，通过 ETag 条件写提交 `_meta/workspace_manifest.json`；拉取与快照恢复以单事务日志原子切换全部目录、加密索引、VFS 缓存与本地同步修订号，并按严格世代隔离回收无引用对象。可写根层的 OverlayFS whiteout 与 `user.overlay.opaque` 扩展属性在目标文件系统不支持时 Fail-Closed 拒绝提交。S3 兼容后端须支持 ETag、条件 PUT 和可写数据卷使用的条件 DELETE。
   - 新沙箱在配置中记录镜像归档的 SHA-256。重新导入同名镜像会影响后续创建的实例，已有实例继续使用固定版本。旧配置在首次迁移时固定当时可获得的版本。
2. **独立的命令（Independent Sealed Command Layer）**：
   - 通过 `pivot_root(".", ".")` + `MNT_DETACH` 彻底剥离宿主机根文件系统，宿主机 `/bin`、`/usr` 对沙箱完全不可见。
   - 支持一键引导 Alpine minirootfs、导入自定义工具归档、安装独立 ELF 工具（`cli install`）以及通过 `--allow-cmds` 物理裁剪沙箱内可见命令白名单。
3. **与沙箱内部具体 CLI 强绑定的受限白名单网络（Per-CLI Kernel-Verified Network Firewall）**：
   - 沙箱始终运行在独立的 `CLONE_NEWNET` 中（无外网路由，直连任意外部 IP 触发 `ENETUNREACH`）。
   - 网络权限**精确绑定到只读命令层中的具体受信任 ELF 二进制**（Inode + 固化 `SHA-256` + `argv[0]` + `/proc/<pid>/maps` 动态库完整性校验）。即使在 `sh -c "gh ... | grep ... && ./untrusted"` 混合脚本中执行，只有被授权的特定 CLI 能访问其专属域名/泛域名/CIDR/端口与流量配额，沙箱内其他命令（如 `sh`、`nc`、`python` 或 `/workspace` 下的程序）及 `LD_PRELOAD` 劫持尝试均被内核网关实时阻断。
4. **仅向外部 Agent 暴露精简结构化 CLI（Agent-First CLI Boundary）**：
   - 无常驻守护进程或开放监听端口，全部子命令支持 `--json` 确定性响应信封、单调时钟超时强杀、输出字节截断以及 `tool-schema --agent-safe` 工具定义导出。

---

## 快速上手（Linux 环境）

### 1. 安装

从 [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases/latest) 下载与主机架构匹配的 Linux 压缩包（`amd64` 对应 `x86_64`，`arm64` 对应 `aarch64`），并用同一版本的 `SHA256SUMS` 核对。压缩包要求 glibc 2.39 或以上，包含 `rsandbox` 和带有内嵌工作台的 `rsandboxd`。解压后将两个程序放到 `PATH` 下，例如 `~/.local/bin`，再运行 `rsandbox --version` 和 `rsandboxd --version`。

从源码编译 CLI 需要 Linux、Rust 1.88+ 和 C 工具链。构建含完整工作台的 `rsandboxd` 请参阅下方的集群编排章节。

```bash
git clone https://github.com/SamuelSupe/rsandbox.git
cd rsandbox
cargo build --locked --release -p rsandbox --bin rsandbox
export PATH="$PWD/target/release:$PATH"
```

### 2. 初始化独立基础命令层并创建沙箱

```bash
export RSANDBOX_HOME=/var/tmp/rsandbox-home
# 可选：映射至 S3 / MinIO / OSS 或本地 file:// 存储桶
export RSANDBOX_STORE_URL=s3://my-agent-bucket/prod
export RSANDBOX_S3_ENDPOINT=http://127.0.0.1:9000
export RSANDBOX_S3_ACCESS_KEY=minioadmin
export RSANDBOX_S3_SECRET_KEY=minioadmin

# 拉取官方 Alpine minirootfs (~3MB) 作为独立基础命令层
rsandbox --json image bootstrap default

# 创建默认只读 '/' + 持久可写 '/workspace' 的隔离沙箱
rsandbox --json create --name agent-01 --quota-mb 256
```

也可以从 OCI 或 Docker Registry 拉取 Linux 镜像，宿主机无需启动 Docker 服务。

```bash
rsandbox --json image pull docker.io/library/python:3.12-slim --as python
rsandbox --json create --name python-agent --image python
```

默认选择宿主机对应的 Linux 架构，可用 `--platform` 显式指定。只有受信任的测试或内网 Registry 才应使用 `--insecure-http`。私有 Registry 凭据可通过 `RSANDBOX_OCI_USERNAME` 和 `--password-stdin` 提供。

更新已有镜像名需要 `--force`。镜像层或 OCI 配置变化后，新建和新预热的沙箱使用新版本，已有沙箱保留创建时的镜像与环境。配置对象存储时，Worker 从共享存储拉取固定摘要对应的镜像。

### 3. 安装/绑定受信任 CLI 的专属网络白名单

```bash
# 方式 A：为沙箱内已有的 /usr/bin/wget 绑定专属域名与流量上限（自动物化独立只读 Inode 并固化 SHA-256）
rsandbox --json cli bind-net agent-01 /usr/bin/wget \
  --allow "dl-cdn.alpinelinux.org:80,443" \
  --max-net-mb 16

# 方式 B：将宿主机编译好的业务 ELF 工具注入沙箱只读命令层并绑定 API 白名单
rsandbox --json cli install agent-01 ./my-crm-cli \
  --as /usr/local/bin/crm-cli \
  --allow-net "api.crm.example.com:443" \
  --max-net-mb 10
```

### 4. 供外部 AI Agent 调用的安全 CLI 集合

```bash
# 导出仅包含执行期安全操作的 OpenAI / MCP Tool Schema（不含绑定网络等管理命令）
rsandbox --json tool-schema --format openai --agent-safe

# 查看沙箱内可用命令及各自网络绑定状态
rsandbox --json cli list agent-01

# 免 Shell 转义风险直接读写 /workspace（Linux 内核 openat2 RESOLVE_BENEATH 防软链逃逸）
rsandbox --json fs mkdir agent-01 /workspace/logs
rsandbox --json fs write agent-01 /workspace/task.txt --content "hello sandbox"
rsandbox --json fs stat  agent-01 /workspace/task.txt
rsandbox --json fs read  agent-01 /workspace/task.txt --start-line 1 --end-line 20
rsandbox --json fs ls    agent-01 /workspace

# 在多命名空间 + Landlock + Seccomp-BPF 沙箱内执行命令（附带超时与网络审计输出）
rsandbox --json exec agent-01 --timeout-ms 10000 -- sh -c "
  wget -qO /workspace/mirrors.txt http://dl-cdn.alpinelinux.org/alpine/MIRRORS.txt
  head -n 3 /workspace/mirrors.txt
"

# 快照、回滚与重置
rsandbox --json snapshot create  agent-01 step-1
rsandbox --json snapshot restore agent-01 step-1
rsandbox --json reset            agent-01

# 无状态计算节点回收本地 POSIX 缓存（下次在任意节点调用时自动从对象存储恢复）
rsandbox --json sync evict agent-01
```

### 5. 端到端全密文存储 + 沙箱私有 `tmpfs` 内存态解密（`--encrypted`）

开启 `--encrypted` 后，对象存储与宿主机本地磁盘中均只保存 **AES-256-GCM (`RSBXENC1`)** 密文（且绑定路径 AAD 防 1:1 密文调包），明文仅在沙箱隔离挂载命名空间的匿名 `tmpfs` 内存中存在，执行完即由内核销毁，且沙箱内部进程完全接触不到加密密钥：

```bash
# 生成主密钥 KEK（也可通过环境变量 RSANDBOX_MASTER_KEY 传入）
head -c 32 /dev/urandom | base64 > /var/tmp/master.key

# 创建端到端加密沙箱（为该沙箱生成独立 256-bit DEK 并信封加密保存在 config.json）
rsandbox --key-file /var/tmp/master.key --json create --name vault-01 --encrypted

# 沙箱内 /workspace 为隔离内存盘 tmpfs，外部对象存储与宿主机磁盘全程 0 明文
rsandbox --key-file /var/tmp/master.key --json exec vault-01 -- \
  sh -c "grep ' /workspace tmpfs ' /proc/mounts && echo CLASSIFIED > /workspace/secret.txt"

# 宿主机侧 fs 命令凭主密钥纯内存流式加解密（仍不落盘任何明文）
rsandbox --key-file /var/tmp/master.key --json fs read vault-01 /workspace/secret.txt

# 毫秒级在线轮换主密钥（无需重加密对象存储中的海量文件）
head -c 32 /dev/urandom | base64 > /var/tmp/master-v2.key
rsandbox --key-file /var/tmp/master.key --json key-rotate vault-01 --new-key-file /var/tmp/master-v2.key
```

---

## 纵深防御安全矩阵

| 安全维度 | 内核 / 运行时机制 |
| :--- | :--- |
| **文件系统与命令隔离** | `CLONE_NEWNS` (`MS_REC\|MS_PRIVATE`) + OverlayFS/VFS + `pivot_root(".", ".")` + `MNT_DETACH`；系统根 `/` 默认只读，受信任 CLI 单独 `MS_RDONLY` 绑定挂载锁定 |
| **宿主机路径防逃逸** | 宿主机 `fs` 子命令采用 Linux `SYS_openat2` (`RESOLVE_BENEATH`) + 词法边界前置校验，阻断相对/绝对恶意软链逃逸及宿主机文件存在性探测 |
| **进程与权限隔离** | Rootless `CLONE_NEWUSER` (`setgroups=deny`, 单 UID 映射) + 双阶段 `fork` `CLONE_NEWPID` (PID 1 退出内核自动清理全部后台孤儿进程) + `PR_SET_NO_NEW_PRIVS` + 环境变量全量清洗 |
| **CLI 级网络防火墙** | 独立 `CLONE_NEWNET` + `SCM_RIGHTS` 套接字桥接；每次 DNS (`127.0.0.53:53`) 与 TCP (`127.88.x.y` / Proxy) 均经 `/proc/<ns>/net/{tcp,udp}` 反查发起进程 `(st_dev, st_ino)`、固化 `SHA-256`、`argv[0]` 与 `/proc/<pid>/maps`（拦截 `LD_PRELOAD` 可写区动态库注入），内置私网/IMDS SSRF 默认拦截 |
| **内核系统调用收敛** | Landlock LSM 自适应路径最小权限 + 纯 Rust Seccomp-BPF（同时支持 `aarch64` 与 `x86_64`）封禁 `mount`、`unshare`、`setns`、`pivot_root`、`bpf`、`io_uring_*`、`perf_event_open`、`kexec_load`、`ptrace`、`process_vm_writev` 等 26 项高危系统调用 |

---

## 运行测试

```bash
# CLI、Linux 内核隔离、对象存储、Controller、Worker 和 MCP
cargo test --locked --workspace --all-targets -- --nocapture

# 管理界面类型检查与客户端测试
(cd ui && npm ci && npm run typecheck && npm test)
```

需要实际验证 PostgreSQL HA 时，设置 `RSANDBOXD_TEST_POSTGRES_URL` 指向允许创建临时数据库的测试实例。未配置该变量时，测试会尝试使用 Docker 启动 PostgreSQL。验证 cgroup 硬限制时，在拥有 `cpu`、`memory` 和 `pids` 控制器的委派子树中运行测试，并将 `RSANDBOX_CGROUP_ROOT` 指向该子树。环境不足时，相关测试会输出跳过原因。

## Agent 工作台和 SDK

在沙箱工作台的 **Files** 页可预览或应用文件补丁，并用 Glob 和 Grep 查找工作区内容。统一差异补丁要求上下文准确匹配，应用失败时保留原文件。**Sessions & Services** 页可创建持久会话、执行命令和管理后台服务。会话在多次执行之间保留当前目录和环境，关闭沙箱会结束会话和服务。会话执行的 `max_output_bytes` 分别限制 stdout 和 stderr 的 UTF-8 字节数，超限时截断输出，流式调用仍会返回命令结束状态。

可从沙箱当前工作区或指定快照创建分叉。子沙箱的文件改动独立于父沙箱，默认不复制 Keychain。通过 Controller REST API 调用 `POST /v1/sandboxes/{id}/fork`，或使用 [TypeScript SDK](sdks/typescript/README.md) 和 [Python SDK](sdks/python/README.md) 的 `fork` 方法。

开启 `auto_attach_images` 时，会话结果会附带新生成或内容变化的工作区图像，包括大小保持不变的更新。

两套 SDK 各自提供测试。运行真实服务测试时，将 `RSANDBOX_E2E_URL` 和 `RSANDBOX_E2E_TOKEN` 指向测试用 `rsandboxd`，并通过 `RSANDBOX_E2E_PROFILE` 选择包含 `/bin/sh` 的镜像配置（默认 `default`）。

Python wheel 和 TypeScript npm tarball 随 [GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/latest) 一起提供。安装命令与客户端示例见 [Python SDK](sdks/python/README.md) 和 [TypeScript SDK](sdks/typescript/README.md)。


## 6. On-Demand Data Volume Mounting & Storage Fencing (`rsandbox`)

Mount external read-only datasets or encrypted read-write volumes under `/data/<name>` with kernel-enforced `MS_NOEXEC | MS_NOSUID | MS_NODEV` (and `MS_RDONLY` for `:ro`), inject KEKs via anonymous pipe `--key-fd`, and protect object storage writes with `--lease-epoch`:

```bash
# Mount a read-only dataset + an encrypted read-write volume (decrypted only in Stage 1 RAM tmpfs)
rsandbox --key-fd 3 exec my-agent \
  --mount /srv/datasets/wiki:/data/wiki:ro \
  --mount /var/lib/vols/job1:/data/out:rw,enc=job1 \
  -- /bin/sh -c 'cat /data/wiki/doc.txt && echo secret > /data/out/res.txt'

# The manifest records the current owner epoch for conditional publication.
rsandbox sync push my-agent --lease-epoch 2
```

## 7. Single-Node & Multi-Node Cluster Orchestration (`rsandboxd`)

先在 Linux 构建 Web 资产，再编译工作区。这样会将控制台嵌入 `rsandboxd`，部署时可直接使用二进制。

```bash
(cd ui && npm ci && npm run build)
cargo build --locked --workspace --release
```

### Single-Node All-in-One Mode (`standalone`)

```bash
export RSANDBOX_MASTER_KEY="replace-with-strong-32-byte-secret"
export RSANDBOX_STORE_URL="file:///var/lib/rsandbox-bucket" # or s3://bucket/prefix

rsandboxd standalone \
  --listen 127.0.0.1:8080 \
  --data-dir /var/lib/rsandboxd \
  --max-sandboxes 32 \
  --max-running-sandboxes 32 \
  --max-cache-mb 4096
```

使用同一个数据目录重启 `standalone` 时，服务会在接收请求前恢复本地节点上运行中和预热的沙箱，并沿用现有租约。已有本地缓存且租约仍有效时，待写回的工作区和已挂载可写卷可继续使用。正常退出会尝试提交待写数据。主机或本地数据目录丢失后，从对象存储恢复到最近一次成功提交的检查点。

控制台默认位于 `/ui/`。配置管理 API 令牌后，使用该令牌登录；也支持通过 **OIDC（授权码 + PKCE）** 登录控制台并按角色划分权限（`admin` 读写 / `viewer` 只读）。首次部署时，按[快速上手](https://samuelsupe.github.io/rsandbox/getting-started.html)准备 Worker 的基础镜像和 `default` 配置。可用 `--ui-enabled=false` 关闭页面，或用 `--ui-dir` 指定外部静态资源目录。工作台支持文件（含原子防覆盖新建 `create_new` 与完整流式下载 `/fs/download`）、SQLite、快照（恢复时自动失效旧持久化会话与后台服务，避免视图错代）和交互式终端。新建或重置沙箱会初始化默认数据库 `/workspace/data.db`。唤醒旧沙箱时，Worker 会在工作区配额允许且默认数据库缺失时补建它。

#### 控制台 OIDC 登录与基础 RBAC

控制台 OIDC 采用 BFF（Backend-for-Frontend）授权码 + PKCE（S256）流程与无状态 AES-256-GCM 加密 `HttpOnly` Cookie，天然兼容 **Active-Active PG HA** 多副本（无需粘性会话与额外数据库会话表），并内置 CSRF 校验（`SameSite=Lax` + `Origin` / `Sec-Fetch-Site` + `X-Rsandbox-Csrf`）与审计 `actor` 记录：

```bash
RSANDBOXD_CLUSTER_TOKEN="$CLUSTER_TOKEN" \
RSANDBOXD_API_TOKEN="$ADMIN_TOKEN" \
RSANDBOXD_OIDC_ISSUER_URL="https://idp.example.com/realms/prod" \
RSANDBOXD_OIDC_CLIENT_ID="rsandbox-console" \
RSANDBOXD_OIDC_CLIENT_SECRET="vault://secret/rsandbox/oidc#client_secret" \
RSANDBOXD_OIDC_REDIRECT_URL="https://sandbox.example.com/v1/auth/oidc/callback" \
RSANDBOXD_OIDC_DISPLAY_NAME="Keycloak" \
RSANDBOXD_OIDC_GROUPS_CLAIM="realm_access.roles" \
RSANDBOXD_OIDC_ADMIN_GROUPS="rsandbox-admin" \
RSANDBOXD_OIDC_VIEWER_GROUPS="rsandbox-viewer" \
rsandboxd controller --listen 0.0.0.0:8080 --state-dir /var/lib/rsandboxd-ctrl
```

- **登录共存与纯 OIDC 模式**：同时配置 `--api-token` 与 OIDC 时，控制台默认以 OIDC 为主按钮，并提供可折叠的管理员 API Token 备用登录（设置 `--oidc-disable-token-login=true` 可隐藏 UI Token 表单，CLI/SDK 仍可继续使用 Bearer Token）；未配置 `--api-token` 时也可单独使用 OIDC 保护控制台与非回环监听。
- **角色与权限（Fail-Closed）**：支持通过 `--oidc-admin-groups` / `--oidc-viewer-groups`（`--oidc-groups-claim` 支持嵌套路径如 `realm_access.roles`）、`--oidc-admin-emails` / `--oidc-viewer-emails`、`--oidc-admin-subjects` / `--oidc-viewer-subjects` 与 `--oidc-allowed-email-domains` 映射角色；未配置任何映射规则且 `--oidc-default-role` 为默认 `deny` 时启动直接失败（本地测试可显式设置 `--oidc-default-role=admin|viewer`）。`viewer` 仅允许只读查看，拦截所有变更、执行、PTY、Keychain、MCP 调用及自动唤醒休眠沙箱；`admin` OIDC 会话可直接调试控制台内已开放的 MCP Playground。
- **密钥、私有 CA 与登出**：`--oidc-client-secret` 与 `--oidc-session-secret` 均支持 `vault://` / `file://` 与 Vault 集中密钥包（`oidc_client_secret` 支持后台热刷新，显式传入纯空白密钥会在启动阶段 Fail-Closed 拒绝）；未显式配置 `--oidc-session-secret` 时从私有 `cluster_token` 通过 HKDF 派生。内部自签 IdP 可通过 `--oidc-ca-cert` 指定 PEM CA 证书。登出时清除会话 Cookie，并在 IdP 声明 `end_session_endpoint` 时支持 RP-Initiated Logout（可通过 `--oidc-end-session-logout=false` 关闭）。
- **审计溯源**：本地 `events.jsonl` 与 PostgreSQL `orch_audit_events`（Migration v4，含局部索引 `idx_orch_audit_events_actor_ts`）均记录 `actor`（如 `oidc:alice@example.com`、`api-token`、`mcp-token`），支持在控制台与 `GET /v1/audit?actor=...` 按操作人检索，包含 `auth.oidc.login`、`auth.oidc.denied`、`auth.oidc.logout` 与 `auth.denied`。

| OIDC 参数 | 环境变量 | 默认值 / 说明 |
| --- | --- | --- |
| `--oidc-issuer-url` | `RSANDBOXD_OIDC_ISSUER_URL` | IdP Issuer URL（配置后启用 OIDC；非回环必须 HTTPS，开发测试可加 `--oidc-allow-insecure-http`） |
| `--oidc-client-id` / `--oidc-client-secret` | `RSANDBOXD_OIDC_CLIENT_ID` / `_SECRET` | OIDC Client ID 与可选 Client Secret（支持 Public PKCE 或 Confidential Client；支持 `vault://`/`file://`） |
| `--oidc-redirect-url` | `RSANDBOXD_OIDC_REDIRECT_URL` | 回调地址（非回环监听必填，形如 `https://<host>/v1/auth/oidc/callback`） |
| `--oidc-session-secret` / `--oidc-session-ttl-secs` | `RSANDBOXD_OIDC_SESSION_SECRET` / `_TTL_SECS` | Cookie 加密主密钥（默认从私有 `cluster_token` 派生）与会话有效期（默认 `28800` 秒） |
| `--oidc-groups-claim` | `RSANDBOXD_OIDC_GROUPS_CLAIM` | 组/角色 Claim 路径，默认 `groups`，支持嵌套路径如 `realm_access.roles` |
| `--oidc-admin-groups` / `--oidc-viewer-groups` | `RSANDBOXD_OIDC_ADMIN_GROUPS` / `_VIEWER_GROUPS` | 逗号分隔的 `admin` / `viewer` 组名（同样支持 `*-emails`、`*-subjects` 与 `--oidc-allowed-email-domains`） |
| `--oidc-default-role` / `--oidc-require-email-verified` | `RSANDBOXD_OIDC_DEFAULT_ROLE` / `_REQUIRE_EMAIL_VERIFIED` | 未命中显式规则时的默认角色（默认 `deny`）与是否强制要求 `email_verified=true` |
| `--oidc-disable-token-login` / `--oidc-ca-cert` | `RSANDBOXD_OIDC_DISABLE_TOKEN_LOGIN` / `_CA_CERT` | 是否隐藏控制台 API Token 登录表单；私有 IdP PEM CA 证书路径 |

在控制台删除镜像别名后，已有沙箱仍可从共享存储读取其固定摘要对应的镜像版本。

### Multi-Node Cluster Mode (`controller` + N `worker` nodes)

```bash
# Control plane with persistent state and a storage-backed owner epoch
RSANDBOXD_API_TOKEN="$ADMIN_TOKEN" \
RSANDBOXD_MCP_TOKEN="$TOOL_TOKEN" \
RSANDBOXD_CLUSTER_TOKEN="$CLUSTER_TOKEN" \
RSANDBOX_MASTER_KEY="cluster-kek" \
rsandboxd controller \
  --listen 0.0.0.0:8080 \
  --state-dir /var/lib/rsandboxd-ctrl \
  --max-running-sandboxes 100 \
  --store-url s3://my-bucket/rsandbox

# Worker Nodes (run on each Linux execution host)
RSANDBOXD_CLUSTER_TOKEN="$CLUSTER_TOKEN" \
rsandboxd worker \
  --node-id worker-1 \
  --listen 0.0.0.0:8081 \
  --advertise-url http://10.0.0.11:8081 \
  --controller-url http://10.0.0.10:8080 \
  --store-url s3://my-bucket/rsandbox \
  --max-sandboxes 64 \
  --max-cache-mb 8192
```

Controller 和 Worker 默认只监听回环地址。对外提供服务时须设置私有集群令牌，Controller 和 standalone 还需要配置管理 API 令牌（`--api-token`）或 OIDC 登录（`--oidc-issuer-url`）。非回环监听仅在配置独立的 `RSANDBOXD_MCP_TOKEN` 后开放 MCP 端点，工具令牌仅可访问 MCP。仅监听回环地址的旧部署仍可用管理令牌连接 MCP。

集群控制台的交互式终端通过 WebSocket 直连目标 Worker。浏览器需要能够访问该 Worker 的公布地址。控制台通过 HTTPS 提供时，Worker 的公布地址也应使用 HTTPS，以便浏览器建立 WSS 连接。

可写对象卷需要独立前缀，系统保留 `sandboxes/` 和 `images/`。Worker 将待写批次登记在租约清单上，接手节点会先完成遗留批次。对象存储持续不可写时，交接会返回错误，修复存储后可重试。

创建请求的幂等键绑定请求内容。更改内容后重用同一键会返回冲突。执行命令或写操作遇到无法确定结果的 Worker 回复时，Controller 返回 `OUTCOME_UNKNOWN`。调用方应先核对业务结果。关停操作的方式及 `keep_remote` 会保存到控制面状态，重启后重试未确认的操作。

### 滚动升级与对象存储验收

使用共享对象存储的集群应先升级 Controller，保留原状态目录与主密钥，然后启动至少一个新版 Worker。升级前仍在旧节点上的实例可以继续读写。新建、唤醒、迁移以及分叉（`fork`）均自动识别版本化对象能力（`versioned_object_blobs`）与 Worker 协议 2：将已写入新版版本化对象的沙箱迁回旧节点会在源实例停服前返回 `409 Conflict`，混部 `fork` 也会自动跳过不支持版本化对象的旧节点并调度到兼容的新节点；针对控制台原子新建文件（`create_new`），控制器通过独立能力/操作路由避免旧 Worker 静默覆盖已有文件。旧节点不能执行带 Keychain 范围的命令，也不能领取新的直连票据。

从旧节点逐个迁移实例，或执行节点 drain 并确认成功后再替换该节点的一对 `rsandboxd` 和 `rsandbox`，然后 uncordon。旧节点失联期间需恢复其连接，完成休眠确认后才能交接。升级期间运行中的 Controller 必须唯一。此流程支持从旧版向新版迁移；回滚控制面应使用升级前一致的状态与存储备份。

S3 验收需要测试前缀的读、写和删除权限。客户端首次执行条件删除时，在配置前缀的 `_rsandbox_checks/` 下创建随机对象，校验过期 ETag 不能删除它，并清理测试对象。若服务忽略条件，直接条件删除会报错并保留业务对象。可写卷发布和工作区镜像清理支持在各自的预约或版本检查下回退到普通删除；这些前缀应由 rsandbox 独占写入。启用桶版本控制时，测试对象的历史版本遵循桶的生命周期规则。条件 PUT 使用独立连接，避免部分 MinIO 版本在 412 后关闭连接影响下一次提交。动态签名凭据首次收到 403 时会重新调用凭据提供方并重试一次；Vault KV 的可见性仍受 `--vault-cache-ttl-secs` 控制。

在 Linux 中可通过以下命令复验。S3 测试从 AWS 环境变量读取凭据，可通过 `RSANDBOX_S3_ENDPOINT` 指定兼容服务。滚动测试默认使用独立临时文件桶；设置 `RSANDBOX_ROLL_STORE_URL` 可切换到专用、可丢弃的测试桶，它会输出本次使用的唯一前缀。

```bash
RSANDBOX_TEST_S3_URL=s3://test-bucket/test-prefix cargo test --test live_s3 -- --ignored
python3 tests/rolling_upgrade.py /path/to/old/bin /path/to/new/bin
python3 tests/rolling_upgrade.py /path/to/old/bin /path/to/new/bin --encrypted
```

两个发布版本使用相同的 Worker 协议时，为滚动测试加上 `--same-protocol`。用 `--encrypted` 重跑可验证加密工作区。两种模式均检查迁移后文件、SQLite 和 Keychain 的回读，并在全部进程升级后唤醒升级前已休眠的沙箱核对文件。

### Dynamic Lifecycle Control via `rsandboxd ctl`

```bash
export RSANDBOXD_URL="http://127.0.0.1:8080"

# 1) Apply an encrypted Profile with Write-Back caching, Idle TTL auto-hibernate, and Warm Pool
rsandboxd ctl profile apply \
  --name agent-prod --image default --encrypted \
  --sync-strategy write-back --idle-ttl-secs 300 --min-warm-pool 2

# 2) Spawn & mount RO dataset + encrypted RW volume on demand
rsandboxd ctl sandbox up --profile agent-prod --name task-42 \
  --mount ro_store:wiki:datasets/wiki \
  --mount rw_store:out:volumes/task-42

# 3) Stream command output in real time (auto-wakes if hibernated; Singleflight coalesces bursts)
rsandboxd ctl sandbox exec task-42 --stream -- /bin/sh -c 'cat /data/wiki/info.txt'

# 4) Issue 1-hop direct Worker HMAC Lease Ticket or Checkpoint on demand
rsandboxd ctl sandbox lease-ticket task-42 --ttl-secs 60
rsandboxd ctl sandbox checkpoint task-42

# 5) Dynamically shutdown (hibernate / stop / destroy) or drain & migrate across nodes
rsandboxd ctl sandbox shutdown task-42 --mode hibernate
rsandboxd ctl node drain worker-1
rsandboxd ctl sandbox migrate task-42 --to-node worker-2
```

## Native MCP Server & `SandboxType` Tool Registry

`rsandboxd` exposes a native **Model Context Protocol (MCP)** server (`2025-03-26` + `2024-11-05` compatibility) directly on the Orchestrator (`standalone` and `controller`):

- **Strict Orchestration-Only Forwarding**: MCP never exposes sandbox lifecycle/admin controls (`up`, `shutdown`, `migrate`, `destroy`, raw `exec`) and never invokes `rsandbox` directly. Every `tools/call` routes through `ControllerEngine`, transparently inheriting Warm Pool claims, Singleflight `auto_wake`, Lease Epoch fencing, encrypted storage, and cross-node failover.
- **Declarative `SandboxType` Tool Catalogs**: Define typed sandboxes (`POST /v1/types` or `rsandboxd ctl type apply --file ...`) referencing a `SandboxProfile`, default mounts, `session_mode` (`stateful` | `ephemeral`), and injection-safe tool bindings (`exec_argv` with discrete `argv` array, `fs_read`, `fs_write`, `fs_list` confined under `base_dir` with `{{param}}` placeholders).
- **Dynamic Catalog Notifications**: Connected MCP clients on `GET /mcp` (SSE) receive real-time `notifications/tools/listChanged` events whenever `SandboxType` definitions are created, updated, or removed.

### MCP Endpoints & Transports

- **Global Streamable HTTP**: `POST / GET / DELETE /mcp`
  - Exposes tools as `<sandbox_type>__<tool_name>`.
  - `stateful` tools automatically inject required `sandbox_id` into `inputSchema` and enforce strict type matching; `ephemeral` tools omit `sandbox_id`, claim/create a sandbox on demand, and destroy it immediately after execution.
- **Pinned Sandbox Streamable HTTP**: `POST / GET / DELETE /mcp/sandboxes/{sandbox_id}`
  - Exposes only that sandbox's `SandboxType` tools with local `<tool_name>` and no `sandbox_id` parameter (session/tenant isolation).
- **Local `stdio` Protocol Bridge**:
  ```bash
  # Pure JSON-RPC stdio-to-HTTP forwarder (zero direct rsandbox calls)
  rsandboxd mcp-stdio --url http://127.0.0.1:8080 --sandbox task-42 --token "$RSANDBOXD_MCP_TOKEN"
  ```

### Example Workflow

```bash
# 1) Register a SandboxType and its business tools from JSON
rsandboxd ctl type apply --file doc_analyst_type.json
rsandboxd ctl type list

# 2) Spawn a typed stateful sandbox via the external control plane
rsandboxd ctl sandbox up --type doc_analyst --name session-42

# 3) Point your MCP host (Claude Desktop / Cursor / Antigravity) at:
#    - Streamable HTTP: http://127.0.0.1:8080/mcp/sandboxes/session-42
#    - Or stdio bridge: rsandboxd mcp-stdio --url http://127.0.0.1:8080 --sandbox session-42
```

### Standard Built-in `/workspace` Files + SQLite MCP

Every sandbox natively supports confined `/workspace` file operations and embedded SQLite 3 databases inside `/workspace/*.db` (powered by bundled `rusqlite` — zero external `sqlite3` binary dependency in guest images, full zero-plaintext RAM serialize/deserialize for `--encrypted` sandboxes, single-file `journal_mode=DELETE` for atomic Object Store sync & cross-node migration, strict SQLite Authorizer blocking `ATTACH`/`DETACH`/mutations in read-only queries, and watchdog interrupt timeouts):

```bash
# 1) Register the standard all-in-one /workspace + SQLite MCP SandboxType:
#    Exposes: fs_list, fs_read, fs_write, fs_delete + sqlite_schema, sqlite_query, sqlite_exec
#    (Pass `--no-sqlite` for files-only MCP, or `--read-only` to omit write/delete/exec tools.)
rsandboxd ctl type init-standard \
  --name standard_workspace \
  --profile agent-prod \
  --db /workspace/data.db

#    Or register a SQLite-only MCP SandboxType:
rsandboxd ctl type init-sqlite \
  --name sqlite_workspace \
  --profile agent-prod \
  --db /workspace/data.db

# 2) Spawn a typed sandbox (encrypted, auto-hibernating, cluster-roaming)
rsandboxd ctl sandbox up --type standard_workspace --name ws-session-1

# 3) Connect any MCP client (Streamable HTTP or stdio bridge):
#    - Streamable HTTP: http://127.0.0.1:8080/mcp/sandboxes/ws-session-1
#    - Local stdio bridge: rsandboxd mcp-stdio --url http://127.0.0.1:8080 --sandbox ws-session-1
#
#    Direct CLI/REST access is also available:
rsandboxd ctl sandbox db-exec ws-session-1 --sql "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"
rsandboxd ctl sandbox db-exec ws-session-1 --sql "INSERT INTO notes (body) VALUES (?1)" --params '["hello"]'
rsandboxd ctl sandbox db-query ws-session-1 --sql "SELECT * FROM notes"
rsandboxd ctl sandbox db-schema ws-session-1
```

## Sandbox Keychain (Zero-LLM-Exposure Secret Vault)

默认 Keychain 的 SQLite 数据随沙箱私有元数据提交和恢复。旧版工作区隐藏表中的密文会在首次访问时迁移。替换或删除 `/workspace/data.db` 只会改变业务库。显式指定其他 `--db` 路径时，密钥仍存入所选 SQLite 库的隐藏表。快照包含当时的默认 Keychain，`reset` 会清空它。

- **Invisible & Unreadable via Ordinary SQL**: The SQLite Authorizer blocks all `SELECT`/`INSERT`/`UPDATE`/`DELETE`/`DROP`/`PRAGMA` operations on any `__rsandbox_*` table, and `db schema` / `sqlite_master` catalog queries filter it out completely.
- **Mandatory Field-Level `AES-256-GCM` Encryption**: Every value is always encrypted (`RSBKC1` header + 12B nonce + ciphertext + 16B tag, AAD bound to `sandbox_id` + `key_name`) — even on non-`--encrypted` sandboxes — ensuring zero plaintext in `/workspace/data.db` or S3.
- **Strictly Non-MCP API**: Keychain CRUD is **never** registered on `/mcp` or `/mcp/sandboxes/{id}`, preventing LLM models from querying secrets via MCP.
  - Orchestrator REST API: `PUT /v1/sandboxes/{id}/keychain/{*key}`, `GET /v1/sandboxes/{id}/keychain/{*key}`, `GET /v1/sandboxes/{id}/keychain` (keys only), `DELETE /v1/sandboxes/{id}/keychain/{*key}`
  - Direct CLI: `rsandbox keychain {set|get|list|rm}` and `rsandboxd ctl sandbox keychain-{set|get|ls|rm}`
- **Declarative CLI Secret Injection & Output Redaction**: `SandboxType` `ExecArgv` tools can bind keychain secrets directly into `keychain_env` or `ArgSpec::Keychain` (`{"kind": "keychain", "key": "gitlab.password", "prefix": "--token="}`). The Orchestrator injects the secret right before execution without sending it to the LLM API and automatically redacts any accidental echo (`[REDACTED:keychain:<key>]`) in MCP tool outputs.
- MCP 工具内的 Keychain HTTP 端点仅提供该工具通过 `keychain_env` 或 `ArgSpec::Keychain` 声明的键。管理端 exec 可通过 `keychain_keys`（CLI 为 `--keychain-keys-json`）限定可见范围，空数组禁用全部键。
- **In-Sandbox Read-Only Local HTTP API (Linux)**: During `rsandbox exec`, the Host Supervisor serves a per-exec loopback HTTP server (`127.0.0.2:<port>`, passed into the sandbox `CLONE_NEWNET` via `SCM_RIGHTS`) and injects `RSANDBOX_KEYCHAIN_URL` + one-time CSPRNG `RSANDBOX_KEYCHAIN_TOKEN`. Guest apps work even in offline `--net isolated` sandboxes:
  ```bash
  # Inside the sandbox (strictly read-only GET; 401 without token, 405 on PUT/POST/DELETE):
  curl -fsS -H "Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN" \
    "$RSANDBOX_KEYCHAIN_URL/v1/keychain/gitlab.password?raw=1"
  ```

## Controller Active-Active High Availability (PostgreSQL) & Global Capacity Cap

By default `rsandboxd` stores cluster state in a local `state.json` file (zero external dependencies). To deploy multiple stateless **Active-Active Controller** replicas behind an L4/L7 Load Balancer (or direct multi-URL client failover), pass `--database-url` (`RSANDBOXD_DATABASE_URL`):

- **Zero-Downtime Active-Active Multi-Replica**: All Controller replicas simultaneously serve REST API, `/mcp` Streamable HTTP/SSE, and Worker registration/heartbeats with 0ms failover window.
- **Strong Atomic Scheduling & Global `429` Cap**: Warm Pool claims, `lease_epoch` fencing, and `--max-running-sandboxes` (`RSANDBOXD_MAX_RUNNING_SANDBOXES`, counting only `Running`/`Provisioning`/`Migrating` and excluding `Hibernated`/`Stopped`) are serialized in sub-millisecond PostgreSQL advisory-lock transactions (external S3/Worker RPCs never hold DB locks).
- **Cross-Replica Singleflight & MCP SSE Broadcast**: PostgreSQL `LISTEN / NOTIFY` (`rsandbox_events`) synchronizes cross-replica concurrent wake coalescing and real-time MCP `notifications/tools/listChanged` broadcasts across all replicas.
- **Singleton Reconciler Leader Lease**: Only the replica holding the `'reconciler'` row lease in `orch_leader_leases` executes dead-node sweeps, orphan transition recovery, Idle-TTL auto-hibernation, and Warm Pool replenishment; failover happens automatically on graceful shutdown or lease expiry.
- **Keychain migration**. When importing a local `.keychain_master.key` into a Vault-managed PostgreSQL cluster, the configured Vault secret must contain the same key bytes. PostgreSQL stores only the Keychain KEK fingerprint in this mode. Replicas must use the cluster’s established key-management mode. Startup rejects databases containing both KEK records and leaves them intact for reconciliation.
- **Audit log**. `GET /v1/audit` accepts `action` (alias of `kind`), `sandbox_id`, `node_id`, `outcome=success|failure|unknown`, inclusive `since_ts`, exclusive `before_ts` (RFC 3339) and `limit` (1–500). Local storage queries the trailing 4 MiB of its event log. PostgreSQL queries the retained audit table. Events written before outcome tracking report `unknown`. Controller HTTP 401 and 403 responses produce `auth.denied` with the normalized method, route template and status. Event delivery uses the existing bounded asynchronous audit queue.
- **Health & Readiness Probes**: `GET /v1/healthz` (liveness) and `GET /v1/readyz` (PostgreSQL connectivity + `ha_mode`, `controller_id`, `is_reconcile_leader`, `active_controllers`).
- **One-Command Migration & Multi-URL Failover**:
  ```bash
  # 1) Migrate existing single-node state.json into PostgreSQL
  rsandboxd migrate-state \
    --from-state-dir ~/.rsandbox/orch-controller \
    --database-url postgres://postgres:pass@pg-primary:5432/rsandbox \
    --cluster-token "$RSANDBOXD_CLUSTER_TOKEN"

  # 2) Launch multiple Active-Active Controller replicas
  rsandboxd controller --listen 0.0.0.0:8080 --controller-id ctrl-1 \
    --database-url postgres://postgres:pass@pg-primary:5432/rsandbox \
    --store-url s3://my-bucket/rsandbox --max-running-sandboxes 100 \
    --default-idle-ttl-secs 300 --cluster-token "$RSANDBOXD_CLUSTER_TOKEN" \
    --api-token "$RSANDBOXD_API_TOKEN" --mcp-token "$RSANDBOXD_MCP_TOKEN"

  # 3) Workers, `ctl`, and `mcp-stdio` accept comma-separated failover URLs (or an LB URL)
  rsandboxd worker --node-id worker-1 --listen 0.0.0.0:8081 \
    --controller-url http://ctrl-1:8080,http://ctrl-2:8080 \
    --store-url s3://my-bucket/rsandbox --cluster-token "$RSANDBOXD_CLUSTER_TOKEN"
  rsandboxd ctl --url http://ctrl-1:8080,http://ctrl-2:8080 ready
  ```

## Idle Auto-Hibernation & Transparent Agent MCP Auto-Activation

Sandboxes automatically hibernate (flushing `/workspace`, SQLite, and Keychain to Object Storage and releasing Worker RAM/CPU) when inactive, and wake transparently the moment an Agent invokes the sandbox's MCP tools:

- **Three-Level Auto-Hibernation Configuration** (`0` disables auto-hibernation):
  1. **Controller Global Default**: `--default-idle-ttl-secs <SECS>` (`RSANDBOXD_DEFAULT_IDLE_TTL_SECS`) applies automatically to any Profile omitting `idle_ttl_secs` (default `300s`).
  2. **Profile Level**: `idle_ttl_secs` in `POST /v1/profiles` or `rsandboxd ctl profile apply --name py --idle-ttl-secs 180`.
  3. **Per-Sandbox Create & Runtime Update**: `idle_ttl_secs` in `POST /v1/sandboxes` (`ctl sandbox up --idle-ttl-secs 60`) or dynamically updated at runtime via `PATCH /v1/sandboxes/{id}` / `rsandboxd ctl sandbox update <id> --idle-ttl-secs 60` (set `0` to disable).
- **Agent MCP Auto-Activation**:
  - Calling `tools/call` on `/mcp/sandboxes/{id}` or global `/mcp` against a `Hibernated`, `Stopped`, or `Created` sandbox transparently wakes it (`Running`) with Singleflight coalescing (and smoothly awaits completion if a hibernation transition is mid-flight).
  - Sending `initialize` to a pinned `/mcp/sandboxes/{id}` triggers a non-blocking background pre-warm, and `ping` / tool calls / Worker direct traffic continuously refresh `last_active_at` across all HA Controller replicas.

## Per-CLI Layer-7 HTTP & HTTPS Domain Allowlists

When binding network access to a sandbox CLI (`--bind-cli-net`, `rsandbox cli install --allow-net`, `rsandbox cli bind-net --allow`, or Orchestrator `SandboxProfile.bind_cli_net`), **domain rules enforce strict Layer-7 HTTP & HTTPS protocol inspection by default** across all egress paths (transparent synthetic-IP DNS, HTTP Proxy `:3128`, `CONNECT`, and SOCKS5 `:1080`) BEFORE any upstream TCP connection is dialed:

- **`www.google.com`** / **`*.google.com`** (`http+https` default, ports `80,443`): Allows ONLY valid HTTP/1.x (verified `Host` header, forced `Connection: close`, blocking duplicate `Host`, pipelining, and `Upgrade` smuggling) and valid HTTPS (parsed TLS 1.2/1.3 `ClientHello` with verified SNI matching the allowed domain). Non-HTTP/HTTPS protocols (SSH, SMTP, raw TCP) and Host/SNI domain-fronting spoofing are rejected before dialing upstream.
- **`https://www.google.com`** / **`https://*.google.com:8443`**: Strictly HTTPS (TLS SNI) only (default port `443`; blocks plain HTTP & raw TCP).
- **`http://api.example.com`** / **`http://api.example.com:8080`**: Strictly plain HTTP only (default port `80`; blocks HTTPS/TLS & raw TCP).
- **`tcp://db.internal:5432`** or CIDR **`10.20.0.0/16:5432`**: Explicit Layer-4 raw TCP opt-in for non-HTTP protocols.

```bash
# Allow /usr/bin/curl ONLY HTTP/HTTPS to www.google.com and HTTPS-only to *.github.com:
rsandbox cli bind-net my-box /usr/bin/curl \
  --allow www.google.com \
  --allow https://*.github.com
```

---

## HashiCorp Vault / OpenBao 密钥配置管理（Kubernetes 原生直连）

`rsandbox` CLI 与 `rsandboxd`（`standalone` / `controller` / `worker` / `ctl` / `mcp-stdio` / `migrate-state`）原生内置 Vault / OpenBao 密钥解析与认证库（`src/secret/`），在完全兼容原有明文参数、环境变量和密钥文件的前提下，支持全部三类敏感凭据的统一托管：

1. **基础设施与启动凭据**：`api_token`、`mcp_token`、`cluster_token`、`oidc_client_secret`、`oidc_session_secret`、PostgreSQL `database_url` / `--database-password`、S3 `access_key` / `secret_key` / `session_token`、OCI Registry `username` / `password` / `registry_token`、OTLP `Authorization` Header。
2. **主加密密钥（KEK）与 Profile KMS**：`RSANDBOX_MASTER_KEY`、`--key-ref`、`rsandbox key-rotate --new-key-ref`、`SandboxProfile.key_ref` 以及 PG HA 集群可选的 Vault 托管 `default_keychain_kek`（数据库仅落盘 SHA-256 指纹校验值 `default_keychain_kek_sha256`）。
3. **沙箱 Keychain 动态引用（`RSBKV1`）**：在沙箱隐藏 SQLite 表中仅加密存放 `vault://...` 引用（绝不落盘真实密钥），由控制面或 CLI 按需向 Vault 解析，经 Linux `memfd_create`（`--keychain-fd 5`）传入沙箱并在 MCP 输出中自动脱敏。

### 1. Kubernetes 原生 ServiceAccount JWT 直连认证（不依赖 Vault Agent Injector）

在 Kubernetes 生产环境中，业务 Pod 直接使用原生挂载的 Projected ServiceAccount JWT（默认 `/var/run/secrets/kubernetes.io/serviceaccount/token`，可通过 `--vault-k8s-jwt-path` 覆盖），由进程内接入库直接调用 Vault Kubernetes Auth（`POST /v1/auth/<mount>/login`）：

- **Vault Token 仅存进程内存**：`client_token` 使用 `Zeroizing<String>` 驻留内存，绝不写入本地磁盘、PostgreSQL、日志或子进程环境变量。
- **自动续期与重登**：后台按 `2/3 lease_duration` 周期自动调用 `POST /v1/auth/token/renew-self` 续期；触及 `max_ttl` 租约衰减时自动重读最新轮换的 SA JWT 重新登录；遇到 `403` 令牌失效时单飞（Single-Flight）触发重登并重试 1 次。
- **无痛热轮换**：Controller 后台维护协程定时刷新内存中的 `api_token` / `mcp_token` / `oidc_client_secret`（通过安全校验后原子替换）与动态 S3/PG 凭据，无需重启服务。

### 2. 多站点 SRE 地址与传输层配置矩阵

接入库原生兼容测试环境明文 **HTTP** 与各生产站点 SRE 下发的 **HTTPS / 私有 CA / mTLS / SNI / Namespace / 代理**配置，业务代码零改动，仅通过环境变量或 CLI 参数切换（且始终禁用 HTTP 3xx 自动重定向以防止 `X-Vault-Token` 泄露）：

| 配置项 | CLI 参数 | 环境变量（兼容标准 Vault Env） | 说明 |
| --- | --- | --- | --- |
| Vault 地址 | `--vault-addr` | `RSANDBOX_VAULT_ADDR` / `VAULT_ADDR` | 支持 `http://`（测试站）与 `https://`（生产站），保留路径前缀 |
| Namespace | `--vault-namespace` | `RSANDBOX_VAULT_NAMESPACE` / `VAULT_NAMESPACE` | 透传 `X-Vault-Namespace` 请求头 |
| 认证模式 | `--vault-auth-method` | `RSANDBOX_VAULT_AUTH_METHOD` | `auto`（默认）/ `kubernetes` / `token` / `approle`，从文件取 Token 使用 `--vault-token-file` |
| K8s Auth 角色 / 挂载 | `--vault-k8s-role`, `--vault-k8s-mount` | `RSANDBOX_VAULT_K8S_ROLE`, `RSANDBOX_VAULT_K8S_MOUNT` | 默认挂载 `kubernetes`，支持嵌套路径如 `k8s/site-a` |
| K8s JWT 路径 | `--vault-k8s-jwt-path` | `RSANDBOX_VAULT_K8S_JWT_PATH` | 默认 `/var/run/secrets/kubernetes.io/serviceaccount/token` |
| 自定义 CA / 目录 | `--vault-cacert`, `--vault-capath` | `RSANDBOX_VAULT_CACERT` / `VAULT_CACERT`, `VAULT_CAPATH` | 企业私有 CA 证书或证书目录 |
| 双向 TLS (mTLS) | `--vault-client-cert`, `--vault-client-key` | `VAULT_CLIENT_CERT`, `VAULT_CLIENT_KEY` | 站点要求客户端证书认证时配置 |
| SNI 覆盖 | `--vault-tls-server-name` | `VAULT_TLS_SERVER_NAME` | 经内网 VIP/IP 访问时覆盖 TLS SNI |
| 跳过校验（仅排障） | `--vault-tls-skip-verify` | `VAULT_SKIP_VERIFY` | 默认 `false`，仅用于受控调试 |
| 集中密钥包 | `--vault-secret-path` | `RSANDBOX_VAULT_SECRET_PATH` | 一次拉取同路径下 `api_token`、`s3_secret_key` 等字段 |
| 凭据前缀白名单 | `--vault-keychain-allowed-prefix` / `--vault-kms-allowed-prefix` / `--vault-oci-allowed-prefix` | `RSANDBOX_VAULT_*_ALLOWED_PREFIXES` | **默认 Fail-Closed**：按路径段前缀限制 Keychain / KMS / OCI 可访问范围 |

### 3. `vault://` 引用语法与部署示例

所有密码/Token 参数与环境变量均支持无主机名 URI（强制锚定 SRE 下发的 `VAULT_ADDR`，防止 SSRF）：

- `vault://<mount>/<path>#<field>`（自动探测 KV v2/v1；支持 `?version=3`、`?encoding=base64` 以及 RFC 6901 JSON Pointer 如 `#/nested/password`）
- `vault+kv2://<mount>/<path>#<field>` / `vault+kv1://<mount>/<path>#<field>`（显式指定 KV 版本）
- `file:///path/to/secret[#field]`（仅限宿主机 CLI 与启动配置；HTTP API 与沙箱 Keychain 严格禁止）

```bash
# Controller Pod（测试站 HTTP 示例；生产站仅需将 VAULT_ADDR 换为 https:// 并下发 VAULT_CACERT 等变量）
export VAULT_ADDR="http://vault-test.internal:8200"
export RSANDBOX_VAULT_AUTH_METHOD="kubernetes"
export RSANDBOX_VAULT_K8S_ROLE="rsandbox-controller"
export RSANDBOX_VAULT_SECRET_PATH="secret/rsandbox/controller"
export RSANDBOX_VAULT_KEYCHAIN_ALLOWED_PREFIXES="secret/rsandbox/sandboxes/"
export RSANDBOX_VAULT_KMS_ALLOWED_PREFIXES="secret/rsandbox/kms/"
export RSANDBOX_VAULT_OCI_ALLOWED_PREFIXES="secret/rsandbox/oci/"

rsandboxd controller \
  --listen 0.0.0.0:8080 \
  --cluster-token "vault://secret/rsandbox/cluster#token" \
  --api-token "vault://secret/rsandbox/controller#api_token" \
  --database-url "postgres://rsandbox@pg-primary:5432/rsandbox" \
  --database-password "vault://secret/rsandbox/pg#password" \
  --store-url "s3://my-bucket/rsandbox" \
  --s3-access-key "vault://secret/rsandbox/s3#access_key" \
  --s3-secret-key "vault://secret/rsandbox/s3#secret_key" \
  --vault-default-key-ref "vault://secret/rsandbox/kms/default#kek?encoding=base64"

# Worker Pod（最小权限：Vault 角色仅读取 Worker 的集群与 S3 凭据；S3 账户需要对 Checkpoint 前缀有读写权限；子进程自动清洗全部 VAULT_* 变量）
export VAULT_ADDR="http://vault-test.internal:8200"
export RSANDBOX_VAULT_AUTH_METHOD="kubernetes"
export RSANDBOX_VAULT_K8S_ROLE="rsandbox-worker"

rsandboxd worker \
  --node-id worker-1 \
  --listen 0.0.0.0:8081 \
  --controller-url "http://rsandbox-ctrl:8080" \
  --cluster-token "vault://secret/rsandbox/cluster#token" \
  --store-url "s3://my-bucket/rsandbox" \
  --s3-access-key "vault://secret/rsandbox/s3#access_key" \
  --s3-secret-key "vault://secret/rsandbox/s3#secret_key"

# 为沙箱写入动态 Vault Keychain 引用（SQLite 仅保存 RSBKV1 加密引用，不落盘真实密钥）
rsandboxd ctl sandbox keychain-set agent-01 github/token \
  --vault-ref "vault://secret/rsandbox/sandboxes/agent-01#github_token"
# 查看原始引用 URI（不触发 Vault 解密）
rsandboxd ctl sandbox keychain-get agent-01 github/token --raw-ref
```

完整安全不变量证明（`I-01 .. I-42`）与架构边界说明请参阅 [docs/INVARIANTS_AND_PROOFS.md](docs/INVARIANTS_AND_PROOFS.md)，全功能端到端验收清单与实机证据请参阅 [docs/E2E_TEST_CHECKLIST.md](docs/E2E_TEST_CHECKLIST.md)。
