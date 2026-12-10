---
title: rsandbox
lang: zh-CN
---

[English](index.html) · **简体中文**

[安装与快速上手](getting-started.zh-CN.html) · [架构图](architecture.html) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases) · [源码与完整配置](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#readme)

`rsandbox` 在 Linux 上隔离 AI Agent 的命令执行、工作区和网络。`rsandboxd` 将这些能力接入 Web 工作台、REST API 和 MCP，并支持在多台 Linux 节点间调度沙箱。

## 选择运行方式

| 方式 | 适用场景 |
| --- | --- |
| `rsandbox` | 在一台 Linux 主机或虚拟机上直接创建沙箱、执行命令、操作文件和快照。 |
| `rsandboxd standalone` | 在一个进程内运行 Controller 和 Worker，通过工作台或 SDK 管理沙箱。 |
| `rsandboxd controller` + `rsandboxd worker` | 多节点调度、共享对象存储和滚动升级。Controller 可选 PostgreSQL 高可用。 |

## 接入 Agent

- 使用 [Python SDK](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python) 或 [TypeScript SDK](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) 操作持久会话、后台服务、工作区文件、SQLite、快照和分叉。
- 使用 [MCP 工具注册](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#原生-mcp-服务与-sandboxtype-工具注册) 为沙箱声明可调用工具，经 Streamable HTTP 或 stdio 桥接提供给 MCP 客户端。

## 部署参考

- [单机和多节点编排](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#单机与多节点编排rsandboxd)
- [控制台 OIDC 登录与基础 RBAC](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#%E6%8E%A7%E5%88%B6%E5%8F%B0-oidc-%E7%99%BB%E5%BD%95%E4%B8%8E%E5%9F%BA%E7%A1%80-rbac)
- [HashiCorp Vault / OpenBao 密钥托管](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#hashicorp-vault--openbao-%E5%AF%86%E9%92%A5%E9%85%8D%E7%BD%AE%E7%AE%A1%E7%90%86kubernetes-%E5%8E%9F%E7%94%9F%E7%9B%B4%E8%BF%9E)
- [滚动升级与对象存储验收](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#滚动升级与对象存储验收)
- [PostgreSQL 高可用](https://github.com/SamuelSupe/rsandbox/blob/main/README.zh-CN.md#postgresql-高可用与全局容量上限)
- [架构与 Linux 执行边界](architecture.html#execution)
- [全功能 E2E 测试清单](https://github.com/SamuelSupe/rsandbox/blob/main/docs/E2E_TEST_CHECKLIST.md) · [安全不变量与形式化证明](https://github.com/SamuelSupe/rsandbox/blob/main/docs/INVARIANTS_AND_PROOFS.md)
