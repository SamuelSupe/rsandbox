---
layout: guide
lang: zh-CN
title: 接入 AI Agent
description: 使用 Python 或 TypeScript SDK 运行代码，通过 MCP 提供工具，或用 REST API 管理沙箱。
section: integrations
---

先[启动单机工作台](getting-started.zh-CN.html#start-the-standalone-console)，创建 `default` 配置。在应用环境中将 `RSANDBOXD_URL` 设为 `http://127.0.0.1:8080`，将 `RSANDBOXD_API_TOKEN` 设为服务端使用的管理令牌。请将此令牌保存在后端。

## Python SDK
{: #python }

用 Python 3.10 或更新版本[安装 wheel 包](getting-started.zh-CN.html#install-an-sdk)。下面的示例在新工作区写入脚本，用随包提供的 Python 解释器运行，输出 `hello rsandbox`。

```python
import os
from rsandbox import RSandboxClient

url = os.environ["RSANDBOXD_URL"]
token = os.environ["RSANDBOXD_API_TOKEN"]
with RSandboxClient(url, api_token=token) as client:
    with client.create_sandbox(profile="default", auto_destroy=True) as box:
        box.fs.write("/workspace/hello.py", "print('hello rsandbox')\n")
        result = box.exec(["python3", "/workspace/hello.py"])
        if result.exit_code != 0:
            raise RuntimeError(result.stderr)
        print(result.stdout, end="")
```

设置 `auto_destroy=True` 后，退出代码块时 SDK 会请求删除沙箱。需要保留的文件要提前复制出来。异步调用可使用 [AsyncRSandboxClient](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python)。

## TypeScript SDK
{: #typescript }

用 Node.js 20 或更新版本[安装 SDK](getting-started.zh-CN.html#install-an-sdk)。把示例保存为 `hello.mjs`，执行 `node hello.mjs`。使用 ES 模块的 TypeScript 项目也可以直接使用这段代码。

```typescript
import { RSandboxClient } from "@rsandbox/sdk";

const client = new RSandboxClient({
  baseUrl: process.env.RSANDBOXD_URL ?? "http://127.0.0.1:8080",
  apiToken: process.env.RSANDBOXD_API_TOKEN,
});
const box = await client.createSandbox({ profile: "default" });
try {
  await box.fs.write("/workspace/hello.py", "print('hello rsandbox')\n");
  const result = await box.exec(["python3", "/workspace/hello.py"]);
  if (result.exit_code !== 0) throw new Error(result.stderr);
  process.stdout.write(result.stdout);
} finally {
  await box.destroy();
}
```

如果多条命令要共用工作目录和环境变量，可以用 `box.sessions.create` 创建持久 Shell 会话。[TypeScript SDK](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) 还提供了 Vercel AI SDK、OpenAI 和 Anthropic 适配器。

## MCP
{: #mcp }

通过 `SandboxType` 指定 Agent 可以调用的工具。使用管理令牌执行以下命令，创建一个提供文件和 SQLite 工具的工作区。

```sh
rsandboxd ctl type init-standard --name workspace \
  --profile default --db /workspace/data.db
rsandboxd ctl sandbox up --type workspace --name session-01
```

将支持 Streamable HTTP 的客户端连接到 `http://127.0.0.1:8080/mcp/sandboxes/session-01`。调用 `tools/list`，检查列表里是否有 `fs_read` 和 `sqlite_query`。若只需要读操作，注册时给 `init-standard` 加上 `--read-only`。

对于 stdio 客户端，将下面的桥接命令配置为启动命令。桥接进程从环境变量中读取 `RSANDBOXD_URL` 和 `RSANDBOXD_MCP_TOKEN`。

```sh
rsandboxd mcp-stdio --sandbox session-01
```

Controller 监听非回环地址时，必须单独配置 `RSANDBOXD_MCP_TOKEN` 才会开放 MCP。仅监听回环地址且未设置 MCP 令牌时，桥接进程也可以使用 API 令牌。

全局端点 `/mcp` 会列出各类型的工具。在这里调用有状态工具时，要使用 `workspace__fs_read` 这样的完整名称，并提供 `sandbox_id`。连接指定沙箱的端点时，只需使用 `fs_read`。

## REST API
{: #rest }

用 `curl` 和 `jq` 创建沙箱、执行命令，再删除临时工作区。查看执行响应中的 `exit_code` 和 `stdout`，确认命令结果。

```sh
api="$RSANDBOXD_URL/v1/sandboxes"
auth="Authorization: Bearer $RSANDBOXD_API_TOKEN"
json="Content-Type: application/json"
id=$(curl -fsS -H "$auth" -H "$json" "$api" \
  -d '{"profile":"default"}' | jq -er '.id') &&
  curl -fsS -H "$auth" -H "$json" "$api/$id/exec" \
    -d '{"command":["/bin/sh","-c","echo hello rsandbox"]}' &&
  curl -fsS -X DELETE -H "$auth" "$api/$id"
```

需要流式输出时，将同一条命令发给 `POST /v1/sandboxes/{id}/exec/stream`，逐行读取 JSON，直到收到退出事件。

若创建请求需要重试，请复用相同的 `Idempotency-Key` 请求头和请求体。同一个键对应不同的请求体时，服务会返回冲突。如果执行命令或写入时收到 `OUTCOME_UNKNOWN`，先核对工作区，再决定是否重试，避免重复写入。
