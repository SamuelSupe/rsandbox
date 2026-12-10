---
title: rsandbox
lang: en
---

**English** · [简体中文](index.zh-CN.html)

rsandbox isolates AI agent commands, workspaces, and network access on Linux. Run it locally or use the control plane to schedule sandboxes across Linux Workers.

[Getting started](getting-started.html) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases) · [Project README](https://github.com/SamuelSupe/rsandbox#readme)

## Architecture

![rsandbox architecture showing how the CLI, Controller, Worker, and storage fit together](rsandbox-architecture.svg)

| Mode | Use it for |
| --- | --- |
| `rsandbox` | Local commands, files, and snapshots on one Linux host. |
| `rsandboxd standalone` | A Controller and Worker in one process with a web console and API. |
| `rsandboxd controller` + `rsandboxd worker` | Scheduling across hosts, shared object storage, rolling upgrades, and optional PostgreSQL HA. |

## Integration and deployment

- [Install and start a sandbox](getting-started.html)
- [Use the Python SDK](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python) or [TypeScript SDK](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript)
- [Expose sandbox tools through MCP](https://github.com/SamuelSupe/rsandbox#native-mcp-server-and-sdks)
- [Deploy a Controller and Workers](https://github.com/SamuelSupe/rsandbox#single-node-and-multi-node-orchestration)
- [Read the runtime and storage invariants](https://github.com/SamuelSupe/rsandbox/blob/main/docs/INVARIANTS_AND_PROOFS.md)
