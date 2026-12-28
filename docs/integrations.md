---
layout: guide
lang: en
title: Agent integrations
description: Run code with the Python or TypeScript SDK, publish tools over MCP, or manage sandboxes through the REST API.
section: integrations
---

[Start the standalone console](getting-started.html#start-the-standalone-console) and register the `default` profile. In your application environment, set `RSANDBOXD_URL` to `http://127.0.0.1:8080` and `RSANDBOXD_API_TOKEN` to the same admin token as the server. Keep this token in your backend.

## Python SDK
{: #python }

[Install the Python wheel](getting-started.html#install-an-sdk) with Python 3.10 or later. This example writes a script to a new workspace, runs it with the bundled Python interpreter and prints `hello rsandbox`.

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

`auto_destroy=True` asks the SDK to delete the sandbox when the block ends. Copy any files you need before exiting. For asynchronous calls, use [AsyncRSandboxClient](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/python).

## TypeScript SDK
{: #typescript }

[Install the SDK package](getting-started.html#install-an-sdk) with Node.js 20 or later. Save this example as `hello.mjs` and run `node hello.mjs`. It also works in a TypeScript project using ES modules.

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

Use `box.sessions.create` for a shell that retains its working directory and environment across commands. The [TypeScript SDK](https://github.com/SamuelSupe/rsandbox/tree/main/sdks/typescript) also includes adapters for Vercel AI SDK, OpenAI and Anthropic.

## MCP
{: #mcp }

Register a `SandboxType` to define which tools an agent can call. Run these commands with the admin token to create a workspace with file and SQLite tools.

```sh
rsandboxd ctl type init-standard --name workspace \
  --profile default --db /workspace/data.db
rsandboxd ctl sandbox up --type workspace --name session-01
```

Point a Streamable HTTP client at `http://127.0.0.1:8080/mcp/sandboxes/session-01`. Call `tools/list` to check that `fs_read` and `sqlite_query` are available. Add `--read-only` to `init-standard` to omit write tools.

For a stdio client, configure the host to launch this bridge. It reads `RSANDBOXD_URL` and `RSANDBOXD_MCP_TOKEN` from its environment.

```sh
rsandboxd mcp-stdio --sandbox session-01
```

A Controller listening beyond loopback requires a separate `RSANDBOXD_MCP_TOKEN` to enable MCP. On loopback, the bridge can fall back to the API token when no MCP token is configured.

Use the global `/mcp` endpoint to list tools across types. A stateful call there uses a qualified name such as `workspace__fs_read` and requires a `sandbox_id`. On a pinned endpoint, the tool name is simply `fs_read`.

## REST API
{: #rest }

Use `curl` and `jq` to create a sandbox, run a command and delete the temporary workspace. Check `exit_code` and `stdout` in the execution response.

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

For streaming output, send the same command to `POST /v1/sandboxes/{id}/exec/stream` and read newline-delimited JSON until the exit event.

When retrying a create request, reuse the same `Idempotency-Key` header and request body. A changed body with the same key returns a conflict. If a command or write returns `OUTCOME_UNKNOWN`, inspect the workspace before retrying to avoid applying a change twice.
