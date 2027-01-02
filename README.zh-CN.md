# `rsandbox`

[English](README.md) · **简体中文**

`rsandbox` 是面向 AI Agent 的 Linux 原生执行沙箱。`rsandbox` CLI 以非特权用户运行，无需守护进程。`rsandboxd` 提供单机和集群控制面、Web 工作台、REST API 和 MCP 服务。

[官网](https://samuelsupe.github.io/rsandbox/index.zh-CN.html) · [安装与快速上手](https://samuelsupe.github.io/rsandbox/getting-started.zh-CN.html) · [项目架构图](https://samuelsupe.github.io/rsandbox/architecture.html) · [E2E 测试清单](docs/E2E_TEST_CHECKLIST.md) · [不变量与形式化证明](docs/INVARIANTS_AND_PROOFS.md) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

<p align="center">
  <a href="https://samuelsupe.github.io/rsandbox/assets/video/rsandbox-90s-zh-CN.mp4">
    <img src="docs/assets/video/rsandbox-cover-zh-CN.jpg" width="800" alt="rsandbox · 给 AI 行动的空间，面向 AI 智能体的 Linux 沙箱"><br>
    <strong>▶ 观看宣传片 · 1:30</strong>
  </a>
</p>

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

## 架构总览

![rsandbox 架构图，展示本地 CLI、Controller、Worker 和持久层之间的关系](docs/rsandbox-architecture.svg)

`rsandbox` 可直接运行 Linux 沙箱。`rsandboxd standalone` 在同一进程内运行 Controller 和 Worker，集群模式可分开部署这两个角色。Controller 调度沙箱并管理租约，Worker 运行沙箱并提交工作区检查点。

## 快速上手（Linux 环境）

### 1. 安装

下载与主机架构匹配的 Linux 压缩包（`amd64` 对应 `x86_64`，`arm64` 对应 `aarch64`），并用同一版本的 `SHA256SUMS` 核对。将 `rsandbox`、`rsandboxd` 和随包提供的 `rsandbox-default-rootfs.tar.gz` 安装到同一目录。新建 `default` 沙箱可离线使用随包的 Alpine 和 Python 3.13。宿主机要求 glibc 2.39 或以上，并启用非特权用户命名空间。 [离线安装步骤](docs/getting-started.zh-CN.md#安装-linux-发行包) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases/latest)

从源码编译 CLI 需要 Linux、Rust 1.88+ 和 C 工具链。构建含完整工作台的 `rsandboxd` 请参阅下方的集群编排章节。

```bash
git clone https://github.com/SamuelSupe/rsandbox.git
cd rsandbox
cargo build --locked --release -p rsandbox --bin rsandbox
export PATH="$PWD/target/release:$PATH"
```

打包时先构建两个 Linux 架构的二进制，再运行 `scripts/package-linux.sh <release> <amd64-bin-dir> <arm64-bin-dir> <output-dir>`。脚本按固定镜像摘要获取两个架构的 Python 镜像，生成发行包和 `SHA256SUMS`。打包阶段需要访问镜像仓库。

#### 发布 Linux 发行包

先更新 `rsandbox` 和 `rsandbox-orch` 的 Cargo 版本，再向 GitHub 推送对应标签。以下示例使用下一个补丁版本 `v0.5.9`。[Publish Linux Release 工作流](.github/workflows/release-linux.yml) 会构建控制台，用 Rust 1.100.1 构建两个 Linux 架构的二进制，打包固定摘要的 Python 镜像，并将两个安装包和 `SHA256SUMS` 上传到 GitHub Release 草稿。

先用 `git remote -v` 确认 GitHub 远端名称。以下示例假定 `origin` 指向 GitHub。如果使用其他名称，请在 `git push` 中替换 `origin`。

```sh
tag=v0.5.9
git tag -a "$tag" -m "rsandbox $tag"
git push origin "$tag"
```

草稿必须通过[八项发布门禁](docs/E2E_TEST_CHECKLIST.md#release-stability)。两项 AMD64 作业对标签源码执行调试和优化构建的全量回归，覆盖控制台、PostgreSQL、内核硬限制、存储和升级。原生 AMD64 和 ARM64 Linux 各用校验过的草稿安装包执行三项验收。

- 只保留回环网络，从空目录安装并通过 MCP 执行 Python 脚本。另用相同安装包运行 TypeScript 和 Python SDK 单测及实机测试。
- 并发追加文件、创建快照，轮换 Shell 和 Python 持久会话，持续运行混合读写负载。
- 中断快照恢复、写满独立文件系统、重启服务 30 次。恢复后核对文件、SQLite 和 Keychain。

每项作业都以最近一次结果为准。失败、结果缺失、跳过或取消都会使 Release 保持草稿状态。全部通过后，工作流复核标签和附件，把版本下载直链、自动识别架构的安装命令、两份原生验收日志和稳定性测试链接写入发行说明，再公开发布。

新草稿暂时未出现在 GitHub 的发布列表中时，工作流会重试查询，累计等待最多 63 秒。仍未查到时，重新运行失败的作业即可复用原构建。需要重建安装包时，再重新运行该标签的全部作业。

如需复验已有草稿或公开版本，运行 `gh workflow run release-linux.yml --ref main -f tag="$tag" -f publish=false`。工作流使用默认分支的门禁脚本，检查指定标签的源码、SDK 和安装包，并在作业摘要中预览发布说明。将 `publish` 设为 `true` 可在全部验收通过后公开已有草稿。

### 2. 初始化独立基础命令层并创建沙箱

```bash
export RSANDBOX_HOME=/var/tmp/rsandbox-home
# 创建默认只读 '/' + 持久可写 '/workspace' 的隔离沙箱
rsandbox --json create --name agent-01 --quota-mb 256
```

使用本地存储时，CLI 在首次创建时从发行包初始化缺失的 `default` 镜像。配置对象存储时，可通过 `rsandbox image bootstrap default` 发布随包镜像。源码构建没有随包镜像时，该命令会在线下载 Alpine，也可离线导入本地镜像。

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

Python wheel 和 TypeScript npm tarball 可从 [v0.5.2 GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.2) 下载。安装命令与客户端示例见 [Python SDK](sdks/python/README.md) 和 [TypeScript SDK](sdks/typescript/README.md)。


## 按需挂载数据卷与存储租约（`rsandbox`）

在 `/data/<name>` 下挂载只读数据集或加密的可写卷。内核强制应用 `MS_NOEXEC | MS_NOSUID | MS_NODEV`，只读卷另加 `MS_RDONLY`。可用 `--key-fd` 从匿名管道传入 KEK，用 `--lease-epoch` 约束对象存储写入。

```bash
# 挂载只读数据集和加密可写卷。后者在第一阶段的 tmpfs 中解密。
rsandbox --key-fd 3 exec my-agent \
  --mount /srv/datasets/wiki:/data/wiki:ro \
  --mount /var/lib/vols/job1:/data/out:rw,enc=job1 \
  -- /bin/sh -c 'cat /data/wiki/doc.txt && echo secret > /data/out/res.txt'

# 清单记录当前租约代数，用于条件提交。
rsandbox sync push my-agent --lease-epoch 2
```

## 单机与多节点编排（`rsandboxd`）

先在 Linux 构建 Web 资产，再编译工作区。这样会将控制台嵌入 `rsandboxd`，部署时可直接使用二进制。

```bash
(cd ui && npm ci && npm run build)
cargo build --locked --workspace --release
```

### 单机模式（`standalone`）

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

控制台默认位于 `/ui/`。配置管理 API 令牌后，使用该令牌登录；也支持通过 **OIDC（授权码 + PKCE）** 登录控制台并按角色划分权限（`admin` 读写 / `viewer` 只读）。首次部署时，按[快速上手](https://samuelsupe.github.io/rsandbox/getting-started.zh-CN.html)准备 Worker 的基础镜像和 `default` 配置。可用 `--ui-enabled=false` 关闭页面，或用 `--ui-dir` 指定外部静态资源目录。工作台支持文件（含原子防覆盖新建 `create_new` 与完整流式下载 `/fs/download`）、SQLite、快照（恢复时自动失效旧持久化会话与后台服务，避免视图错代）和交互式终端。新建或重置沙箱会初始化默认数据库 `/workspace/data.db`。唤醒旧沙箱时，Worker 会在工作区配额允许且默认数据库缺失时补建它。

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

### 集群模式（`controller` 和多个 `worker`）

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

从 [v0.5.6](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.6) 起，Worker 会等交互终端（PTY）释放启动锁后再报告就绪，修复了打开终端后首次写文件偶发的“沙箱忙”错误。终端保持打开时，可以同时读写文件、执行命令和创建检查点。集群需要更新 Worker 上的二进制，单机部署则使用新版本重新启动服务。

从 [v0.5.7](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.7) 起，围绕内核安全隔离、存储持久化、控制面安全与查询性能完成了全链路加固：Seccomp-BPF 封堵 `ioctl(TIOCSTI/TIOCLINUX)` 终端注入与非命名空间隔离套接字地址族，`CliBound` 网关修复 `SHUT_WR` 半关闭 FD 回收绕过并在 `--writable-rootfs` 下递归只读锁定自定义 `PATH` 与非 `/usr` CLI 顶层目录；加密与明文文件系统及 SQLite 消除软链 TOCTOU 并默认内存化临时表（零明文落盘、单引号目录表防泄露与符号链接 WAL 侧车对齐）；可写对象卷落地存储级 CAS Fencing（`_volumes/`）及父/子/兄弟交接协议；OIDC 新增登出会话 `sid` 吊销表，密钥脱敏器补齐 64/76 列跨行 Base64 与 JSON 数值脱敏；SDK 与 Web UI 统一单段 URL 路径校验、限定范围 403 直连回退与节点 `cordoned` 持久化；PostgreSQL 审计查询新增组合索引（10 万行稀疏过滤提速 437 倍），全系统 44 条形式化不变量完成 Z3 `QF_BV`（23/23）与确定性属性测试（39/39）验证。

从 [v0.5.8](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.8) 起，全仓深度审计与通用化改造闭环了 48 项安全、稳定性与架构问题（及独立终验额外发现的 2 项）：Stage 1 可写根层打包改为严格 `dirfd` 锚定，消除活体 `upper` 软链调包风险（`RT-01`）；OCI 与镜像引导请求统一接入单次解析 `PublicOnlyResolver` 及完整 RFC 6890 SSRF 拦截（`RT-02`）；抽取统一受限 I/O 模块（`src/storage/confined.rs`），补齐全链路逐文件 `cipher_sha256` 防密文回滚、`sync_dir` 崩溃持久化屏障与 `LocalBucketStore` CAS 原子锁；SQLite 修复 `AS window` 目录改写绕过并在分配前启用堆限额；`rsandboxd` 实现 Vault/文件令牌热刷新与 OIDC 吊销查库双 Fail-Closed，并阻断直连 Worker 读写 Vault Keychain；交互终端 PTY WebSocket 废弃 `?ticket=` 查询参数，改为建连后首帧 JSON 鉴权（`{"type":"auth","ticket":"..."}`，`SU-05`）；Worker 直连回退优先采用结构化响应头 `X-Rsandbox-Fallback-Safe: pre-exec`（`SU-13`）；OrbStack Linux 全量 415/415 项测试零告警通过。

可写对象卷需要独立前缀，系统保留 `sandboxes/` 和 `images/`。Worker 将待写批次登记在租约清单上，接手节点会先完成遗留批次。对象存储持续不可写时，交接会返回错误，修复存储后可重试。

创建请求的幂等键绑定请求内容。更改内容后重用同一键会返回冲突。执行命令或写操作遇到无法确定结果的 Worker 回复时，Controller 返回 `OUTCOME_UNKNOWN`。调用方应先核对业务结果。关停操作的方式及 `keep_remote` 会保存到控制面状态，重启后重试未确认的操作。

### 滚动升级与对象存储验收

使用共享对象存储的集群应先升级 Controller，保留原状态目录与主密钥，然后启动至少一个新版 Worker。升级前仍在旧节点上的实例可以继续读写。新建、唤醒、迁移以及分叉（`fork`）均自动识别版本化对象能力（`versioned_object_blobs`）与 Worker 协议 2：将已写入新版版本化对象的沙箱迁回旧节点会在源实例停服前返回 `409 Conflict`，混部 `fork` 也会自动跳过不支持版本化对象的旧节点并调度到兼容的新节点；针对控制台原子新建文件（`create_new`），控制器通过独立能力/操作路由避免旧 Worker 静默覆盖已有文件。旧节点不能执行带 Keychain 范围的命令，也不能领取新的直连票据。

从旧节点逐个迁移实例，或执行节点 drain 并确认成功后再替换该节点的一对 `rsandboxd` 和 `rsandbox`，然后 uncordon。旧节点失联期间需恢复其连接，完成休眠确认后才能交接。升级期间运行中的 Controller 必须唯一。此流程支持从旧版向新版迁移；回滚控制面应使用升级前一致的状态与存储备份。

开启周期检查点后，即使会话在两次命令之间处于空闲状态，Worker 也会继续同步后台任务的写入。请持续读取流式输出。客户端阻塞直至命令超时时，会话可能失效，需要重新打开。

并发写入同一个沙箱时，CLI 可能返回 `SANDBOX_BUSY`，可逐步延长重试间隔并加入随机延迟。收到 `OUTCOME_UNKNOWN` 时，先核实上一次操作是否已生效，避免重复写入。

工作区目录或加密索引丢失时，普通推送和强制推送都会失败。正在运行的命令也可能在写回加密工作区或挂载卷时失败。请保留本地缓存、事务日志和备份，补齐缺失文件后再重试恢复。如需用远端已提交版本替换本地改动，先备份缓存，再执行 `rsandbox sync pull <sandbox> --force`。

从 [v0.5.5](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.5) 起，恢复或从快照派生沙箱时会校验新建本地快照的 SHA-256 摘要，覆盖工作区、可写层和 Keychain 等内容。远端有完整副本时可重新下载损坏的缓存。如果重建会导致本机唯一的可写层丢失，请保留快照目录，修复缺失的文件。旧版本地快照仍按文件数和总字节数校验，建议从确认完好的数据重新创建快照，以识别等长内容损坏。

S3 验收需要测试前缀的读、写和删除权限。客户端首次执行条件删除时，在配置前缀的 `_rsandbox_checks/` 下创建随机对象，校验过期 ETag 不能删除它，并清理测试对象。若服务忽略条件，直接条件删除会报错并保留业务对象。可写卷发布和工作区镜像清理支持在各自的预约或版本检查下回退到普通删除；这些前缀应由 rsandbox 独占写入。启用桶版本控制时，测试对象的历史版本遵循桶的生命周期规则。条件 PUT 使用独立连接，避免部分 MinIO 版本在 412 后关闭连接影响下一次提交。动态签名凭据首次收到 403 时会重新调用凭据提供方并重试一次；Vault KV 的可见性仍受 `--vault-cache-ttl-secs` 控制。

在 Linux 中可通过以下命令复验。S3 测试从 AWS 环境变量读取凭据，可通过 `RSANDBOX_S3_ENDPOINT` 指定兼容服务。滚动测试默认使用独立临时文件桶；设置 `RSANDBOX_ROLL_STORE_URL` 可切换到专用、可丢弃的测试桶，它会输出本次使用的唯一前缀。

```bash
RSANDBOX_TEST_S3_URL=s3://test-bucket/test-prefix cargo test --test live_s3 -- --ignored
python3 tests/rolling_upgrade.py /path/to/old/bin /path/to/new/bin
python3 tests/rolling_upgrade.py /path/to/old/bin /path/to/new/bin --encrypted
```

两个发布版本使用相同的 Worker 协议时，为滚动测试加上 `--same-protocol`。用 `--encrypted` 重跑可验证加密工作区。两种模式均检查迁移后文件、SQLite 和 Keychain 的回读，并在全部进程升级后唤醒升级前已休眠的沙箱核对文件。

### 使用 `rsandboxd ctl` 管理生命周期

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

## 原生 MCP 服务与 `SandboxType` 工具注册

`rsandboxd` 在 `standalone` 和 `controller` 模式下直接提供 MCP 服务，兼容协议版本 `2025-03-26` 和 `2024-11-05`。

- **统一通过编排层处理**。每次 `tools/call` 都由 `ControllerEngine` 处理，应用预热池、合并唤醒、租约隔离、加密和跨节点恢复规则。生命周期与管理操作由 Controller API 提供。
- **声明式工具目录**。通过 `POST /v1/types` 或 `rsandboxd ctl type apply --file ...` 注册 `SandboxType`，指定 `SandboxProfile`、默认挂载、`session_mode`（`stateful` 或 `ephemeral`）和工具绑定。命令通过 `exec_argv` 的独立参数数组执行，文件工具在 `base_dir` 下解析 `{{param}}`。
- **目录变更通知**。创建、更新或删除工具类型后，连接到 `GET /mcp` 的客户端通过 SSE 接收 `notifications/tools/listChanged`。

### MCP 端点与传输方式

- **全局 Streamable HTTP**。支持 `POST / GET / DELETE /mcp`。
  - 工具名格式为 `<sandbox_type>__<tool_name>`。
  - 有状态工具要求传入匹配类型的 `sandbox_id`。临时工具按需领取或创建沙箱，调用结束后销毁。
- **指定沙箱的 Streamable HTTP**。支持 `POST / GET / DELETE /mcp/sandboxes/{sandbox_id}`。
  - 仅列出该沙箱类型的本地工具名 `<tool_name>`，工具入参无需再传 `sandbox_id`。
- **本地 `stdio` 桥接**。
  ```bash
  # 将 JSON-RPC 标准输入输出转发到 HTTP。
  rsandboxd mcp-stdio --url http://127.0.0.1:8080 --sandbox task-42 --token "$RSANDBOXD_MCP_TOKEN"
  ```

### 接入示例

离线执行 Python 脚本时，为 `default` Profile 选用 **Coding Agent** 预设。Agent 可以在指定沙箱的 MCP 端点用 `fs_write` 写入 `task.py`，再调用 `shell_exec`，传入 `{"code":"python3 /workspace/task.py"}`。**Data Analyst** 预设提供可保留变量和导入状态的 `python_exec`。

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

### 内置工作区文件与 SQLite MCP 工具

每个沙箱都可在 `/workspace` 中操作文件与 SQLite 3 数据库。数据库由 `rusqlite` 提供，无需沙箱镜像安装独立的 `sqlite3` 程序。加密沙箱在内存中序列化数据库。内置数据库使用 `journal_mode=DELETE`，便于提交工作区检查点与跨节点迁移。SQLite Authorizer 限制 `ATTACH`、`DETACH` 和只读查询中的变更，超时查询可被中断。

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

## 沙箱 Keychain 密钥库

默认 Keychain 的 SQLite 数据随沙箱私有元数据提交和恢复。旧版工作区隐藏表中的密文会在首次访问时迁移。替换或删除 `/workspace/data.db` 只会改变业务库。显式指定其他 `--db` 路径时，密钥仍存入所选 SQLite 库的隐藏表。快照包含当时的默认 Keychain，`reset` 会清空它。

- **SQL 访问隔离**。SQLite Authorizer 拒绝对 `__rsandbox_*` 表执行 `SELECT`、`INSERT`、`UPDATE`、`DELETE`、`DROP` 或 `PRAGMA`。模式和目录查询也会过滤这些表。
- **字段级加密**。每个值均使用 `AES-256-GCM` 加密，包含 `RSBKC1` 标记、12 字节 nonce、密文与 16 字节认证标签，并将 `sandbox_id` 和 `key_name` 绑定到 AAD。此规则同样适用于普通沙箱。
- **管理接口**。通过 REST 或 CLI 管理 Keychain。MCP 工具目录不注册这些接口。
  - 编排 REST API 支持 `PUT /v1/sandboxes/{id}/keychain/{*key}`、`GET /v1/sandboxes/{id}/keychain/{*key}`、`GET /v1/sandboxes/{id}/keychain`（仅列出键名）及 `DELETE /v1/sandboxes/{id}/keychain/{*key}`。
  - CLI 支持 `rsandbox keychain {set|get|list|rm}` 和 `rsandboxd ctl sandbox keychain-{set|get|ls|rm}`。
- **声明式注入与输出脱敏**。`SandboxType` 的 `ExecArgv` 工具可通过 `keychain_env` 或 `ArgSpec::Keychain` 绑定密钥。编排层在执行前注入密钥，并以 `[REDACTED:keychain:<key>]` 遮盖 MCP 输出中的密钥。
- MCP 工具内的 Keychain HTTP 端点仅提供该工具通过 `keychain_env` 或 `ArgSpec::Keychain` 声明的键。管理端 exec 可通过 `keychain_keys`（CLI 为 `--keychain-keys-json`）限定可见范围，空数组禁用全部键。
- **沙箱内只读 HTTP 接口（Linux）**。`rsandbox exec` 为本次执行提供回环地址 `127.0.0.2:<port>`，并注入 `RSANDBOX_KEYCHAIN_URL` 与一次性 `RSANDBOX_KEYCHAIN_TOKEN`。离线沙箱也可访问这个接口。
  ```bash
  # 在沙箱内读取，必须带令牌。接口仅支持 GET。
  curl -fsS -H "Authorization: Bearer $RSANDBOX_KEYCHAIN_TOKEN" \
    "$RSANDBOX_KEYCHAIN_URL/v1/keychain/gitlab.password?raw=1"
  ```

## PostgreSQL 高可用与全局容量上限

`rsandboxd` 默认将集群状态写入本地 `state.json`。通过 `--database-url`（`RSANDBOXD_DATABASE_URL`）配置 PostgreSQL 后，可将多个 Controller 放在负载均衡器后部署，客户端也可直接配置多个地址。

- **多副本服务**。各 Controller 副本均可处理 REST、MCP Streamable HTTP/SSE、Worker 注册和心跳。
- **原子调度与全局容量限制**。预热实例领取、租约隔离与 `--max-running-sandboxes` 受 PostgreSQL 事务协调。容量统计包括 `Running`、`Provisioning` 和 `Migrating`。在数据库事务之外调用 S3 和 Worker。
- **跨副本唤醒与通知**。使用 PostgreSQL `LISTEN / NOTIFY`（`rsandbox_events`）协调唤醒请求，并在副本之间传播 MCP 工具目录变更。
- **协调器租约**。持有 `orch_leader_leases` 中 `reconciler` 租约的副本负责离线节点清理、状态恢复、空闲休眠和预热池补充。副本退出或租约到期后可由其他副本接手。
- **Keychain 迁移**。迁移到 Vault 托管的 PostgreSQL 集群时，Vault 中的 KEK 必须与本地 `.keychain_master.key` 一致。PostgreSQL 在该模式中只保存指纹。各副本必须采用同一种密钥管理方式。启动时若数据库同时存在两种 KEK 记录，服务会拒绝启动并保留记录。
- **审计查询**。`GET /v1/audit` 支持 `action`（别名 `kind`）、`sandbox_id`、`node_id`、`outcome=success|failure|unknown`、含起点的 `since_ts`、不含终点的 `before_ts`（RFC 3339）及 `limit`（1–500）。本地模式查询日志尾部 4 MiB，PostgreSQL 模式查询保留的审计记录。旧记录的结果为 `unknown`。Controller 的 401 和 403 响应可产生 `auth.denied` 事件。
- **探针**。`GET /v1/healthz` 用于存活检查。`GET /v1/readyz` 检查 PostgreSQL 连接并返回 `ha_mode`、`controller_id`、`is_reconcile_leader` 和 `active_controllers`。
- **状态迁移与多地址切换**。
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

## 空闲自动休眠与 MCP 唤醒

沙箱空闲时可自动休眠，提交工作区、SQLite 和 Keychain 并释放 Worker 资源。Agent 调用 MCP 工具时可自动唤醒沙箱。

- **三级空闲配置**。值为 `0` 时禁用自动休眠。
  1. **Controller 默认值**。`--default-idle-ttl-secs <SECS>`（`RSANDBOXD_DEFAULT_IDLE_TTL_SECS`）适用于未设置 `idle_ttl_secs` 的 Profile，默认 300 秒。
  2. **Profile**。通过 `POST /v1/profiles` 的 `idle_ttl_secs` 或 `rsandboxd ctl profile apply --name py --idle-ttl-secs 180` 设置。
  3. **沙箱**。创建时通过 `POST /v1/sandboxes` 或 `ctl sandbox up --idle-ttl-secs 60` 设置，运行时可使用 `PATCH /v1/sandboxes/{id}` 或 `rsandboxd ctl sandbox update <id> --idle-ttl-secs 60` 更新。
- **MCP 自动唤醒**。
  - 对 `Hibernated`、`Stopped` 或 `Created` 沙箱调用 `tools/call` 时，Controller 合并并发唤醒。休眠正在进行时，唤醒会等待该状态转换结束。
  - 向指定沙箱的 MCP 端点发送 `initialize` 可触发后台预热。MCP `ping`、工具调用和 Worker 直连流量可刷新活动时间。

## 按 CLI 设置 HTTP 与 HTTPS 域名白名单

可通过 `--bind-cli-net`、`rsandbox cli install --allow-net`、`rsandbox cli bind-net --allow` 或 `SandboxProfile.bind_cli_net` 绑定网络规则。域名规则在建立上游连接前校验 HTTP Host 或 TLS SNI，适用于透明 DNS、HTTP 代理、CONNECT 和 SOCKS5。

- **`www.google.com`** 或 **`*.google.com`**。默认允许 HTTP 和 HTTPS，端口为 80 和 443。HTTP 校验 `Host` 并拒绝重复 Host 和协议升级。HTTPS 校验 TLS ClientHello 的 SNI。
- **`https://www.google.com`** 或 **`https://*.google.com:8443`**。只允许 HTTPS，默认端口 443。
- **`http://api.example.com`** 或 **`http://api.example.com:8080`**。只允许 HTTP，默认端口 80。
- **`tcp://db.internal:5432`** 或 CIDR **`10.20.0.0/16:5432`**。显式开放匹配目标的 TCP 连接。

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

完整安全不变量证明（`I-01 .. I-44`）与架构边界说明请参阅 [docs/INVARIANTS_AND_PROOFS.md](docs/INVARIANTS_AND_PROOFS.md)，全功能端到端验收清单与实机证据请参阅 [docs/E2E_TEST_CHECKLIST.md](docs/E2E_TEST_CHECKLIST.md)。
