# `@rsandbox/sdk` TypeScript SDK

Official **zero-dependency** TypeScript / JavaScript SDK for **rsandbox** AI Agent Sandboxes.

[Project documentation](https://samuelsupe.github.io/rsandbox/integrations.html#typescript) · [GitHub Releases](https://github.com/SamuelSupe/rsandbox/releases)

- **Zero runtime dependencies**: built exclusively on native `fetch`, `ReadableStream`, and `AbortSignal` (ESM + CJS + full `.d.ts`)
- **Automatic 1-Hop `LeaseTicket` acceleration**: per-sandbox ticket cache with pre-expiry refresh and transparent Controller fallback on `401` / `409 LEASE_FENCED` / worker disconnect
- **Explicit Resource Management**: `await using sbx = await client.createSandbox({ profile: "default", autoHibernate: true })`
- **Built-in Agent Adapters**: Vercel AI SDK (`@rsandbox/sdk/adapters/vercel-ai`), OpenAI (`@rsandbox/sdk/adapters/openai`), and Anthropic Claude (`@rsandbox/sdk/adapters/anthropic` with multimodal image `tool_result`)

## Quick Start

With Node.js 20 or later, download the SDK tarball for your release and install it locally.

```bash
npm install ./rsandbox-sdk-0.5.2.tgz
```

```ts
import { RSandboxClient, createAnthropicTools } from "@rsandbox/sdk";

const client = new RSandboxClient({
  baseUrl: "http://127.0.0.1:8080",
  apiToken: process.env.RSANDBOX_API_TOKEN,
});

await using sbx = await client.createSandbox({
  profile: "default",
  autoHibernate: true,
});

await sbx.fs.write("/workspace/main.ts", "export const greeting = 'old';\n");
await sbx.fs.patch("/workspace/main.ts", {
  edits: [{ old_string: "'old'", new_string: "'rsandbox'" }],
});

const claude = createAnthropicTools(sbx, { includeShell: true, includeSqlite: true });
console.log(claude.tools.map((t) => t.name));
```

For typed Vercel AI SDK calls, pass the framework’s schema factory to preserve its branded schema type. The adapter also supplies a built-in JSON schema when called without a factory.

```ts
import { jsonSchema } from "ai";
import { createVercelAiTools } from "@rsandbox/sdk";

const tools = createVercelAiTools(sbx, { jsonSchema });
```

For Vault-backed sandbox Keychain entries, store a dynamic `vault://` reference via the Controller (never sent to direct Worker endpoints) and optionally inspect the raw URI with `{ raw_ref: true }`:

```ts
await sbx.keychain.set("github/token", { vault_ref: "vault://secret/rsandbox/sandboxes/app#github_token" });
const refInfo = await sbx.keychain.get("github/token", { raw_ref: true });
```

## Build and test

Use `sbx.sessions.execStream(sessionId, code, { max_output_bytes: 1024 })` to bound streamed stdout and stderr separately. The stream still delivers the command's exit event when output is truncated.

Use Node.js 20 or later. `npm ci` installs the TypeScript compiler and `npm run test:unit` builds and tests both package formats. `npm run test:e2e` exercises a running test `rsandboxd` when `RSANDBOX_E2E_URL` is set. Use `RSANDBOX_E2E_TOKEN` for its API token and `RSANDBOX_E2E_PROFILE` for its sandbox profile (defaults to `default`).
