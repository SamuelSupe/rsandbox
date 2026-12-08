---
title: 安装与快速上手
---

[文档首页](./) · [架构图](architecture.html) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

## 安装 Linux 二进制

在允许非特权用户命名空间且具有 glibc 2.39 或以上版本的 Linux 主机或虚拟机上运行。下面的命令按主机架构下载 `v0.3.3`，核对 SHA-256 后，将两个程序安装到当前用户的 `~/.local/bin`。

```sh
version=v0.3.3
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

在 [同一版本的 GitHub Release](https://github.com/SamuelSupe/rsandbox/releases/tag/v0.3.3) 下载所需包，并用附带的 `SHA256SUMS` 核对。

| SDK | 本地安装 |
| --- | --- |
| [Python 3.10+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python) | `python -m pip install ./rsandbox-0.3.3-py3-none-any.whl` |
| [Node.js 20+](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) | `npm install ./rsandbox-sdk-0.3.3.tgz` |
