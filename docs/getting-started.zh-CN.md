---
title: 安装与快速上手
lang: zh-CN
---

[English](getting-started.html) · **简体中文**

[文档首页](index.zh-CN.html) · [架构图](architecture.html) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

## 安装 Linux 二进制

在允许非特权用户命名空间且具有 glibc 2.39 或以上版本的 Linux 主机或虚拟机上运行。下面的命令按主机架构下载 `v0.5.2`，核对 SHA-256 后，将两个程序安装到当前用户的 `~/.local/bin`。

```sh
version=v0.5.2
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) printf 'Unsupported architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
package="rsandbox-${version}-linux-${arch}"
archive="${package}.tar.gz"
release="https://github.com/SamuelSupe/rsandbox/releases/download/${version}"

curl -fSLO "$release/$archive" &&
  curl -fSLO "$release/SHA256SUMS" &&
  awk -v archive="$archive" '$2 == archive' SHA256SUMS | sha256sum --check &&
  tar -xzf "$archive" &&
  install -d "$HOME/.local/bin" &&
  install -m 755 "$package/rsandbox" "$package/rsandboxd" "$HOME/.local/bin/" &&
  export PATH="$HOME/.local/bin:$PATH" &&
  rsandbox --version &&
  rsandboxd --version
```

## 运行第一个沙箱

首次引导需要从外网下载 Alpine 基础文件系统。默认隔离网络适用于下方的本地命令示例。

```sh
export RSANDBOX_HOME="$(mktemp -d)"
rsandbox --json image bootstrap default
rsandbox --json create --name hello --quota-mb 256
rsandbox --json exec hello --timeout-ms 10000 -- /bin/sh -c 'printf "hello rsandbox\n"'
```

## 启动单机工作台

导出自行生成的管理令牌 `RSANDBOXD_API_TOKEN`。先为单机 Worker 准备基础镜像，再启动服务。将 `demo_dir` 换成固定路径可在重启后继续使用原数据。

```sh
demo_dir="$(mktemp -d)"
rsandbox --home "$demo_dir/worker" image bootstrap default
rsandboxd standalone --listen 127.0.0.1:8080 --data-dir "$demo_dir"
```

在另一终端导出同一个 `RSANDBOXD_API_TOKEN`，检查服务就绪并创建工作台和 SDK 示例使用的 `default` 配置。

```sh
export RSANDBOXD_URL=http://127.0.0.1:8080
rsandboxd ctl ready
rsandboxd ctl profile apply --name default --image default
```

打开 `http://127.0.0.1:8080/ui/` 并使用管理令牌登录。创建沙箱时选择 `default` 配置。

## 安装 SDK

在 [同一版本的 GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.5.2) 下载所需包，并用附带的 `SHA256SUMS` 核对。

| SDK | 本地安装 |
| --- | --- |
| [Python 3.10+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python) | `python -m pip install ./rsandbox-0.5.2-py3-none-any.whl` |
| [Node.js 20+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) | `npm install ./rsandbox-sdk-0.5.2.tgz` |

## 为控制台启用 OIDC 登录与 RBAC

`rsandboxd` 控制台（`/ui/`）支持直接通过企业 OIDC IdP（Keycloak / Okta / Auth0 / Google Workspace 等）走 Authorization Code + PKCE 登录，采用无状态 AES-256-GCM 加密 `HttpOnly` Cookie（天然兼容 Active-Active PostgreSQL HA），并按 `admin`（完整读写与 MCP Playground）/ `viewer`（严格只读）划分角色：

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

## 使用 Vault 管理密码与密钥（Kubernetes 原生直连）

`rsandbox` / `rsandboxd` 支持直接在业务进程内读取 Kubernetes ServiceAccount JWT 并登录 Vault Kubernetes Auth（无需 Vault Agent Injector），Vault Token 仅驻留内存并自动续期与重登。测试站支持 HTTP，生产站按 SRE 下发地址与 TLS 环境变量切换：

```sh
export VAULT_ADDR="http://vault-test.internal:8200" # 生产站切换为 https:// 并按需配置 VAULT_CACERT / VAULT_CLIENT_CERT 等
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
