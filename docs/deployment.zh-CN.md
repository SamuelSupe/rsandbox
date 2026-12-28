---
layout: guide
lang: zh-CN
title: 部署与运维
description: 先在单机运行，再增加 Worker 分担任务，部署多个 Controller 实现故障切换。
section: deployment
---

## 单机部署
{: #standalone }

单机模式将 Controller 和 Worker 放在同一个进程中，提供工作台、SDK 和 MCP 接口。只需在本机执行命令、操作文件时，可以直接使用[免守护进程的 CLI](getting-started.zh-CN.html#run-a-sandbox)。

安装 Linux 发行包后，生成一个管理令牌，在两个终端中将其导出为 `RSANDBOXD_API_TOKEN`。先用固定的数据目录启动服务。

```sh
rsandboxd standalone --listen 127.0.0.1:8080 \
  --data-dir "$HOME/.local/share/rsandboxd"
```

在第二个终端确认服务就绪并创建配置。使用本地存储时，如果缺少 `default` 镜像，Worker 会从二进制文件旁的归档包中导入。

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
rsandboxd ctl node ls
```

打开 `http://127.0.0.1:8080/ui/`，用管理令牌登录。重启时沿用原数据目录。未配置对象存储时，用 `stop` 停止沙箱并在本地保留数据。休眠和跨节点迁移需要对象存储。

## 多节点部署
{: #cluster }

将 Controller 单独部署，在多台 Linux 主机间调度任务。以下示例假设每台主机都配置了 TLS 反向代理，将请求转发到本机监听端口。请将示例域名换成实际域名。

| 配置项 | 配置位置 |
| --- | --- |
| `RSANDBOXD_CLUSTER_TOKEN` | Controller 和所有 Worker 使用相同的私有集群令牌。 |
| `RSANDBOX_STORE_URL` | 各主机使用同一个专用前缀，例如 `s3://my-bucket/rsandbox`，并分别配置存储凭据。 |
| `RSANDBOXD_API_TOKEN` | 在 Controller 和管理客户端设置，供下方管理命令使用。 |
| `RSANDBOXD_MCP_TOKEN` | 需要开放工具时，在 Controller 和 MCP 客户端单独配置工具令牌。 |

先在 Controller 主机上将默认镜像发布到已配置的对象存储，再启动 Controller。镜像只需发布一次。

```sh
rsandbox image bootstrap default
rsandboxd controller --listen 127.0.0.1:8080 \
  --state-dir "$HOME/.local/share/rsandbox-controller" \
  --max-running-sandboxes 100
```

为每个 Worker 分配唯一的节点 ID 和访问地址。Controller 必须能访问该地址。使用工作台交互终端时，浏览器也需要能访问这个地址，且反向代理要支持 WebSocket 升级。

```sh
rsandboxd worker --node-id worker-1 --listen 127.0.0.1:8081 \
  --advertise-url https://worker-1.example.com \
  --controller-url https://controller.example.com \
  --max-sandboxes 32 --max-cache-mb 4096
```

在管理客户端把 `RSANDBOXD_URL` 设为 Controller 地址。执行 `rsandboxd ctl node ls`，确认 Worker 就绪，再按单机模式的步骤创建配置。团队登录和密钥托管分别见 [OIDC 与角色管理](getting-started.zh-CN.html#enable-oidc-and-role-based-access)和 [Vault 或 OpenBao](getting-started.zh-CN.html#configure-vault-or-openbao)。

## PostgreSQL 高可用
{: #ha }

Controller 默认将状态保存在本地 `state.json`。部署多个活跃副本时，在各 Controller 上用 `RSANDBOXD_DATABASE_URL` 指向同一个 PostgreSQL 数据库。所有副本使用相同的对象存储、令牌、加密密钥和容量配置，并为各副本设置不同的 `--controller-id`。

若要迁移已有的本地状态，先停止原 Controller，备份状态目录和密钥。设置数据库连接地址和原集群令牌后，在启动多副本前执行一次导入。新集群可以跳过这一步。

```sh
rsandboxd migrate-state \
  --from-state-dir "$HOME/.local/share/rsandbox-controller"
```

在上面的 Controller 启动命令中加入各自的副本 ID，再逐个启动。Worker 和 `ctl` 都支持负载均衡地址或用逗号分隔的多个 Controller 地址。通过各副本的 `GET /v1/readyz` 查看 `active_controllers` 和 `is_reconcile_leader`。所有副本都能处理请求，由其中一个负责故障恢复、空闲休眠和补充预热池。

## 滚动升级
{: #upgrades }

1. 一并备份 Controller 状态、加密密钥和存储数据。先升级 Controller。
2. 启动新版 Worker，用 `rsandboxd ctl node ls` 确认注册成功。用测试沙箱检查新节点能否读取共享存储。
3. 逐个迁移沙箱，或执行 `rsandboxd ctl node drain worker-1` 排空旧节点。确认排空成功后，再替换该节点的两个二进制文件。
4. 重启 Worker，等心跳恢复后执行 `rsandboxd ctl node uncordon worker-1` 重新接收调度。检查恢复后的沙箱文件和 SQLite 数据，再处理下一个节点。

如果旧 Worker 不支持所需的租约隔离协议，须先让它重新连接并确认停机，才能交接沙箱。若本地状态丢失，新 Worker 会恢复到最近一次**已提交**的检查点。更多恢复场景见[升级测试清单](https://github.com/SamuelSupe/rsandbox/blob/main/docs/E2E_TEST_CHECKLIST.md)。

## 可观测性
{: #observability }

用 `GET /v1/healthz` 检查 Controller 是否存活，`GET /v1/readyz` 检查是否就绪，高可用模式下还会检查数据库连接。将 `RSANDBOXD_URL` 设为单个 Controller 地址，查看运行概况、Prometheus 指标和最近的失败事件。

```sh
rsandboxd ctl metrics
auth="Authorization: Bearer $RSANDBOXD_API_TOKEN"
curl -fsS -H "$auth" "$RSANDBOXD_URL/metrics"
curl -fsS -H "$auth" "$RSANDBOXD_URL/v1/audit?outcome=failure&limit=20"
```

Prometheus 指标默认开启。结合 `rsandboxd_sandboxes_state` 和 `rsandboxd_wake_duration_seconds` 可以查看各状态下的沙箱数量和唤醒耗时。采集独立 Worker 的 `/metrics` 时，需要在 `X-Cluster-Token` 请求头中携带集群令牌。

如需导出调用链，在服务启动前设置 `RSANDBOXD_OTLP_ENABLED=true`。HTTP/protobuf 默认发送到 `http://127.0.0.1:4318/v1/traces`。可用 `RSANDBOXD_OTLP_ENDPOINT` 指定其他采集器地址。
