---
layout: guide
section: getting-started
title: 快速上手
lang: zh-CN
description: 在 Linux 上安装 rsandbox，运行 Python 脚本，再接入工作台或 SDK。
---

## 安装 Linux 发行包<span id="安装-linux-发行包"></span>
{: #install-the-linux-binaries }

准备一台启用了非特权用户命名空间的 Linux 主机或虚拟机，需安装 **glibc 2.39 或更高版本**。下载与主机架构匹配的发行包和同版本的校验文件。

[Linux AMD64](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.7/rsandbox-v0.5.7-linux-amd64.tar.gz) [Linux ARM64](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.7/rsandbox-v0.5.7-linux-arm64.tar.gz) [SHA256SUMS](https://github.com/SamuelSupe/rsandbox/releases/download/v0.5.7/SHA256SUMS)
{: .downloads }

将两个文件放在同一目录。如果离线安装，请先在有网的机器上下载并传输文件。在该目录运行以下命令，安装其他版本时请替换 [v0.5.7](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.7) 标签。

```sh
version=v0.5.7
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported Linux architecture" >&2; exit 1 ;;
esac
archive="rsandbox-$version-linux-$arch.tar.gz"
package="${archive%.tar.gz}"

awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --check &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 755 "$package/rsandbox" "$package/rsandboxd" "$HOME/.local/bin/" &&
  install -m 644 "$package/rsandbox-default-rootfs.tar.gz" "$HOME/.local/bin/" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rsandbox --version &&
  rsandboxd --version
```

## 运行第一个沙箱<span id="运行第一个沙箱"></span>
{: #run-a-sandbox }

使用本地存储时，CLI 在首次创建沙箱时从程序旁的归档文件初始化缺失的 `default` 镜像。随包镜像包含 Python 3.13 和标准库。

```sh
export RSANDBOX_HOME="$(mktemp -d)"
rsandbox --json create --name hello --quota-mb 256
rsandbox --json exec hello -- python3 -c 'print("hello rsandbox")'
```

## 启动单机工作台<span id="启动单机工作台"></span>
{: #start-the-standalone-console }

导出自行生成的管理令牌 `RSANDBOXD_API_TOKEN`。未配置对象存储时，单机 Worker 会在启动时用随包镜像初始化缺失的 `default`。将 `demo_dir` 换成固定路径可在重启后继续使用原数据。

```sh
demo_dir="$(mktemp -d)"
rsandboxd standalone --listen 127.0.0.1:8080 --data-dir "$demo_dir"
```

在另一终端导出同一个 `RSANDBOXD_API_TOKEN`，检查服务就绪并创建工作台和 SDK 示例使用的 `default` 配置。

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
```

打开 `http://127.0.0.1:8080/ui/` 并使用管理令牌登录。创建沙箱时选择 `default` 配置。

## 通过 MCP 离线执行 Python<span id="通过-mcp-离线执行-python"></span>
{: #run-python-through-mcp }

用 `default` Profile 注册 **Coding Agent** 预设并创建该类型的沙箱。Agent 连接 `/mcp/sandboxes/{id}` 后，通过 `fs_write` 写入 `task.py`，再调用 `shell_exec`，参数为 `{"code":"python3 /workspace/task.py"}`。Agent 和 Controller 可以通过本机回环通信，沙箱保持网络隔离。有额外依赖时，可以提前装入自定义镜像，或从有网机器带入依赖。

源码构建和较早的发行包可能缺少随包归档。可运行 `image bootstrap default` 在线下载基础 Alpine 镜像，或将本地 Python 镜像导入 CLI 或 Worker 的数据目录。

## 安装 SDK<span id="安装-sdk"></span>
{: #install-an-sdk }

在 [v0.5.2 GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.2) 下载 SDK，并用附带的 `SHA256SUMS` 核对。

| SDK | 本地安装 |
| --- | --- |
| [Python 3.10+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python) | `python -m pip install ./rsandbox-0.5.2-py3-none-any.whl` |
| [Node.js 20+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) | `npm install ./rsandbox-sdk-0.5.2.tgz` |

## OIDC 登录与角色权限<span id="为控制台启用-oidc-登录与-rbac"></span>
{: #enable-oidc-and-role-based-access }

在身份提供方注册 Controller 的回调地址。控制台通过授权码和 PKCE 登录，使用加密 Cookie 保存会话。高可用部署的所有副本要共用同一 Cookie 密钥。下例将用户组映射到管理员（`admin`）和只读（`viewer`）角色。

```sh
rsandboxd standalone \
  --listen 0.0.0.0:8080 \
  --cluster-token "$CLUSTER_TOKEN" \
  --oidc-issuer-url "https://idp.example.com/realms/prod" \
  --oidc-client-id "rsandbox-console" \
  --oidc-client-secret "vault://secret/rsandbox/oidc#client_secret" \
  --oidc-redirect-url "https://sandbox.example.com/v1/auth/oidc/callback" \
  --oidc-groups-claim "realm_access.roles" \
  --oidc-admin-groups "rsandbox-admin" \
  --oidc-viewer-groups "rsandbox-viewer"
```

可选同时保留 `--api-token` 作为控制台折叠备用入口及 CLI/SDK Bearer Token，或使用 `--oidc-disable-token-login=true` 隐藏控制台 Token 表单。完整参数说明见仓库根 [`README.md`](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#%E6%8E%A7%E5%88%B6%E5%8F%B0-oidc-%E7%99%BB%E5%BD%95%E4%B8%8E%E5%9F%BA%E7%A1%80-rbac)。

## 配置 Vault 或 OpenBao<span id="使用-vault-管理密码与密钥kubernetes-原生直连"></span>
{: #configure-vault-or-openbao }

在 Kubernetes 中，可以用挂载的 ServiceAccount JWT 登录 Vault。令牌只保存在进程内存中，rsandbox 会自动续期或重新登录。以下示例用于测试，生产环境使用 HTTPS，并配置相应的 CA 和客户端证书。

```sh
export VAULT_ADDR="http://vault-test.internal:8200"
export RSANDBOX_VAULT_AUTH_METHOD="kubernetes"
export RSANDBOX_VAULT_K8S_ROLE="rsandbox-standalone"
export RSANDBOX_VAULT_KMS_ALLOWED_PREFIXES="secret/rsandbox/kms/"
export RSANDBOX_VAULT_KEYCHAIN_ALLOWED_PREFIXES="secret/rsandbox/sandboxes/"

rsandboxd standalone \
  --listen 127.0.0.1:8080 \
  --cluster-token "vault://secret/rsandbox/cluster#token" \
  --api-token "vault://secret/rsandbox/auth#api_token" \
  --vault-default-key-ref "vault://secret/rsandbox/kms/default#kek?encoding=base64"
```

更多多站点 TLS 矩阵、Worker 最小权限隔离及 `vault://` Keychain 动态引用用法，请参阅仓库根 [`README.md`](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#hashicorp-vault--openbao-%E5%AF%86%E9%92%A5%E9%85%8D%E7%BD%AE%E7%AE%A1%E7%90%86kubernetes-%E5%8E%9F%E7%94%9F%E7%9B%B4%E8%BF%9E)。
