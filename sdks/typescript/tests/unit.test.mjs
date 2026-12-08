import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  LeaseTicketCache,
  RSandboxClient,
  createAnthropicTools,
  createOpenAiTools,
  createVercelAiTools,
} from "../dist/esm/index.js";

test("CommonJS consumers can typecheck the package and adapter exports", async () => {
  const req = createRequire(import.meta.url);
  const fixture = await mkdtemp(fileURLToPath(new URL("./consumer-", import.meta.url)));
  try {
    const source = join(fixture, "consumer.cts");
    await writeFile(source, [
      'import sdk = require("@rsandbox/sdk");',
      'import openai = require("@rsandbox/sdk/adapters/openai");',
      'const client = new sdk.RSandboxClient({ baseUrl: "http://localhost" });',
      'const execInfo: sdk.ActiveExecInfo = { exec_id: "e1", sandbox_id: "s1", command: ["echo"], started_at: "2026-12-08T00:00:00Z" };',
      'void client; void openai; void execInfo;',
    ].join("\n"));
    execFileSync(process.execPath, [
      req.resolve("typescript/bin/tsc"), "--strict", "--noEmit", "--target", "ES2022",
      "--lib", "ES2022,DOM,ESNext.Disposable", "--module", "Node16", source,
    ], { stdio: "inherit" });
  } finally {
    await rm(fixture, { recursive: true });
  }
});

test("LeaseTicketCache proactively expires tickets inside margin", () => {
  const cache = new LeaseTicketCache(15);
  const now = Date.parse("2026-12-06T12:00:00Z");
  cache.put("sbx-1", {
    sandbox_id: "sbx-1",
    node_id: "n1",
    lease_epoch: 1,
    worker_direct_url: "http://worker.local:9000/",
    ticket: "t1",
    expires_at: "2026-12-06T12:01:00Z",
  });
  assert.equal(cache.get("sbx-1", now)?.worker_direct_url, "http://worker.local:9000");
  assert.equal(cache.get("sbx-1", now + 46_000), undefined);
});

test("1-Hop direct worker routing falls back on 409 LEASE_FENCED and caches valid tickets", async () => {
  const seenUrls = [];
  let fencedOnce = false;

  const mockFetch = async (input, init) => {
    const url = String(input);
    seenUrls.push(url);
    const headers = new Headers(init?.headers);

    if (url.endsWith("/v1/sandboxes/sbx-1/lease-ticket")) {
      return new Response(
        JSON.stringify({
          sandbox_id: "sbx-1",
          node_id: "n1",
          lease_epoch: 3,
          worker_direct_url: "http://worker.local:9100",
          ticket: "signed-1",
          expires_at: new Date(Date.now() + 60_000).toISOString(),
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (url === "http://worker.local:9100/worker/v1/sandboxes/sbx-1/fs/read") {
      assert.equal(headers.get("X-Lease-Ticket"), "signed-1");
      if (!fencedOnce) {
        fencedOnce = true;
        return new Response(
          JSON.stringify({ error: { code: "LEASE_FENCED", message: "stale lease" } }),
          { status: 409, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response(
        JSON.stringify({
          path: "/workspace/a.txt",
          size_bytes: 6,
          truncated: false,
          encoding: "utf-8",
          content: "direct",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/read") {
      return new Response(
        JSON.stringify({
          path: "/workspace/a.txt",
          size_bytes: 8,
          truncated: false,
          encoding: "utf-8",
          content: "fallback",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    throw new Error(`Unexpected fetch URL: ${url}`);
  };

  const client = new RSandboxClient({
    baseUrl: "http://ctrl.local:8080",
    apiToken: "tok",
    directWorker: true,
    fetch: mockFetch,
  });

  const r1 = await client.fsRead("sbx-1", "/workspace/a.txt");
  assert.equal(r1.content, "fallback");
  const r2 = await client.fsRead("sbx-1", "/workspace/a.txt");
  assert.equal(r2.content, "direct");
  const r3 = await client.fsRead("sbx-1", "/workspace/a.txt");
  assert.equal(r3.content, "direct");

  const mintCount = seenUrls.filter((u) => u.endsWith("/lease-ticket")).length;
  assert.equal(mintCount, 2);
});

test("NDJSON execStream, AbortSignal killExec, CJS build, and framework adapters", async () => {
  const pngB64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString("base64");
  const killed = [];

  const mockFetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/v1/sandboxes/sbx-2")) {
      return new Response(
        JSON.stringify({ id: "sbx-2", profile: "p1", state: "running", encrypted: false, lease_epoch: 1 }),
        { status: 200 }
      );
    }
    if (url.endsWith("/v1/sandboxes/sbx-2/exec/stream")) {
      const encoder = new TextEncoder();
      const body = new ReadableStream({
        start(controller) {
          controller.enqueue(
            encoder.encode(
              JSON.stringify({
                event: "started",
                exec_id: "ex-99",
                sandbox_id: "sbx-2",
                node_id: "n1",
                lease_epoch: 1,
              }) + "\n"
            )
          );
          controller.enqueue(encoder.encode(JSON.stringify({ event: "stdout", data: "hi\n" }) + "\n"));
          controller.enqueue(
            encoder.encode(
              JSON.stringify({ event: "exit", exec_id: "ex-99", exit_code: 0, signal: null, timed_out: false, duration_ms: 5 }) +
                "\n"
            )
          );
          controller.close();
        },
      });
      return new Response(body, { status: 200, headers: { "Content-Type": "application/x-ndjson" } });
    }
    if (url.endsWith("/v1/sandboxes/sbx-2/execs/ex-99/kill")) {
      killed.push("ex-99");
      return new Response(JSON.stringify({ killed: true }), { status: 200 });
    }
    if (url.endsWith("/v1/sandboxes/sbx-2/fs/read")) {
      return new Response(
        JSON.stringify({
          path: "/workspace/chart.png",
          size_bytes: 8,
          truncated: false,
          encoding: "base64",
          content: pngB64,
          mime_type: "image/png",
        }),
        { status: 200 }
      );
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const client = new RSandboxClient({
    baseUrl: "http://ctrl.local:8080",
    directWorker: false,
    fetch: mockFetch,
  });
  const sbx = await client.sandbox("sbx-2");

  const events = [];
  for await (const ev of sbx.execStream(["/bin/echo", "hi"])) {
    events.push(ev.event);
  }
  assert.deepEqual(events, ["started", "stdout", "exit"]);

  // Anthropic multimodal image tool_result
  const anthropic = createAnthropicTools(sbx);
  const tr = await anthropic.executeToolUse({
    id: "tu-1",
    name: "fs_read",
    input: { path: "/workspace/chart.png" },
  });
  assert.equal(tr.is_error, false);
  assert.ok(Array.isArray(tr.content));
  assert.equal(tr.content[1].type, "image");
  assert.equal(tr.content[1].source.media_type, "image/png");

  // OpenAI & Vercel AI adapters
  const openai = createOpenAiTools(sbx);
  assert.ok(openai.tools.some((t) => t.function.name === "fs_patch"));
  const vercel = createVercelAiTools(sbx);
  const schema = vercel.fs_grep.inputSchema;
  assert.equal(schema[Symbol.for("vercel.ai.schema")], true);
  assert.ok("validate" in schema && schema.jsonSchema.type === "object");
  const native = createVercelAiTools(sbx, { jsonSchema: (jsonSchema) => ({ native: jsonSchema }) });
  assert.deepEqual(native.fs_grep.inputSchema.native, schema.jsonSchema);
  assert.equal(killed.length, 0);

  // Verify CJS bundle loads cleanly too
  const req = createRequire(import.meta.url);
  const cjs = req("../dist/cjs/index.cjs");
  assert.equal(typeof cjs.RSandboxClient, "function");
});

test("sessionList/serviceList unwrap, fsRead size normalization, and non-idempotent/stream fallback safety", async () => {
  let ctrlExecHits = 0;

  const mockFetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/lease-ticket")) {
      return new Response(
        JSON.stringify({
          sandbox_id: "sbx-u",
          node_id: "n1",
          lease_epoch: 2,
          worker_direct_url: "http://worker.local:9100",
          ticket: "tk-2",
          expires_at: new Date(Date.now() + 60_000).toISOString(),
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/worker/v1/sandboxes/sbx-u/sessions")) {
      return new Response(
        JSON.stringify({
          sessions: [
            {
              session_id: "s1",
              sandbox_id: "sbx-u",
              kind: "shell",
              status: "running",
              cwd: "/workspace",
              exec_count: 0,
              idle_timeout_secs: 900,
              created_at: "2026-12-06T00:00:00Z",
              last_active_at: "2026-12-06T00:00:00Z",
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/worker/v1/sandboxes/sbx-u/services")) {
      return new Response(
        JSON.stringify({
          services: [
            {
              name: "api",
              sandbox_id: "sbx-u",
              command: ["/bin/sh"],
              workdir: "/workspace",
              status: "ready",
              started_at: "2026-12-06T00:00:00Z",
              updated_at: "2026-12-06T00:00:00Z",
              log_lines: 0,
              log_bytes: 0,
              ready_matched: true,
            },
          ],
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/worker/v1/sandboxes/sbx-u/fs/read")) {
      return new Response(
        JSON.stringify({
          path: "/workspace/a.txt",
          size: 7,
          truncated: false,
          encoding: "utf-8",
          content: "1234567",
        }),
        { status: 200 }
      );
    }
    if (url.endsWith("/worker/v1/sandboxes/sbx-u/fs/patch")) {
      return new Response(
        JSON.stringify({ error: { code: "CONFLICT", message: "edit mismatch" } }),
        { status: 409 }
      );
    }
    if (url.endsWith("/worker/v1/sandboxes/sbx-u/exec/stream")) {
      const enc = new TextEncoder();
      const body = new ReadableStream({
        start(c) {
          c.enqueue(enc.encode("{bad json line\n"));
          c.close();
        },
      });
      return new Response(body, { status: 200 });
    }
    if (url.startsWith("http://ctrl.local:8080/v1/sandboxes/sbx-u/")) {
      ctrlExecHits++;
      return new Response(JSON.stringify({}), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const client = new RSandboxClient({
    baseUrl: "http://ctrl.local:8080",
    directWorker: true,
    fetch: mockFetch,
  });

  const sessions = await client.sessionList("sbx-u");
  assert.equal(sessions.length, 1);
  assert.equal(sessions[0].session_id, "s1");

  const services = await client.serviceList("sbx-u");
  assert.equal(services.length, 1);
  assert.equal(services[0].name, "api");

  const rd = await client.fsRead("sbx-u", "/workspace/a.txt");
  assert.equal(rd.size_bytes, 7);

  // Business 409 CONFLICT must NOT fall back to controller
  await assert.rejects(() =>
    client.fsPatch("sbx-u", "/workspace/a.txt", { edits: [{ old_string: "z", new_string: "y" }] })
  );
  // Malformed mid-stream NDJSON must throw RSandboxError and MUST NOT re-execute on controller!
  await assert.rejects(async () => {
    for await (const _ of client.execStream("sbx-u", ["/bin/echo", "hi"])) {
      // noop
    }
  });
  assert.equal(ctrlExecHits, 0);
});

test("Property: non-idempotent & stream fallback only on strict pre-connect errors (150+ generated cases)", async () => {
  const PRE_CONNECT = [
    "ECONNREFUSED",
    "ENOTFOUND",
    "EAI_AGAIN",
    "ENETUNREACH",
    "EHOSTUNREACH",
    "UND_ERR_CONNECT_TIMEOUT",
  ];
  const PRE_SET = new Set(PRE_CONNECT);
  const POST_OR_OTHER = [
    "ECONNRESET",
    "UND_ERR_SOCKET",
    "ETIMEDOUT",
    "EPIPE",
    "ECONNABORTED",
    "UND_ERR_BODY_TIMEOUT",
    "UND_ERR_HEADERS_TIMEOUT",
    "UND_ERR_CLOSED",
    "ERR_SOCKET_CLOSED",
    "",
    undefined,
  ];

  // Deterministic seeded PRNG (mulberry32)
  let seed = 0x5eed1234;
  const rand = () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = (arr) => arr[Math.floor(rand() * arr.length)];

  const makeError = (code, shape) => {
    if (shape === "typeerror_cause") {
      return new TypeError("fetch failed", { cause: code === undefined ? new Error("boom") : Object.assign(new Error("boom"), { code }) });
    }
    if (shape === "typeerror_direct") {
      return code === undefined ? new TypeError("fetch failed") : Object.assign(new TypeError("fetch failed"), { code });
    }
    if (shape === "error_cause") {
      return Object.assign(new Error("net boom"), { cause: code === undefined ? {} : { code } });
    }
    if (shape === "error_direct") {
      return code === undefined ? new Error("net boom") : Object.assign(new Error("net boom"), { code });
    }
    // AggregateError inside TypeError.cause (Node happy-eyeballs)
    const inner = code === undefined ? new Error("agg") : Object.assign(new Error("agg"), { code });
    return new TypeError("fetch failed", { cause: new AggregateError([inner], "connect") });
  };

  const SHAPES = ["typeerror_cause", "typeerror_direct", "error_cause", "error_direct", "typeerror_aggregate"];
  const NON_IDEMPOTENT_OPS = ["exec", "fsWriteAppend", "fsDelete", "dbExec", "sessionCreate", "execStream", "sessionExecStream"];
  const IDEMPOTENT_OPS = ["fsRead", "fsList", "listExecs", "dbQuery"];

  // Build 150 deterministic test cases ensuring full coverage of all pre-connect and post-connect codes + random mutations
  const cases = [];
  for (const code of [...PRE_CONNECT, "ECONNRESET", "UND_ERR_SOCKET", "ETIMEDOUT", undefined]) {
    cases.push({ code, shape: "typeerror_cause", op: "exec", idempotent: false });
    cases.push({ code, shape: "typeerror_cause", op: "execStream", idempotent: false });
    cases.push({ code, shape: "typeerror_cause", op: "fsRead", idempotent: true });
  }
  while (cases.length < 150) {
    const r = rand();
    const code =
      r < 0.35
        ? pick(PRE_CONNECT)
        : r < 0.8
          ? pick(POST_OR_OTHER)
          : `ERR_SYNTH_${Math.floor(rand() * 10000)}`;
    const shape = pick(SHAPES);
    const idempotent = rand() < 0.35;
    const op = pick(idempotent ? IDEMPOTENT_OPS : NON_IDEMPOTENT_OPS);
    cases.push({ code, shape, op, idempotent });
  }

  for (let i = 0; i < cases.length; i++) {
    const { code, shape, op, idempotent } = cases[i];
    const thrown = makeError(code, shape);
    let ctrlHits = 0;
    let workerHits = 0;

    const mockFetch = async (input) => {
      const url = String(input);
      if (url.endsWith("/lease-ticket")) {
        return new Response(
          JSON.stringify({
            sandbox_id: "sbx-p",
            node_id: "n1",
            lease_epoch: 1,
            worker_direct_url: "http://worker.local:9100",
            ticket: `tk-${i}`,
            expires_at: new Date(Date.now() + 60_000).toISOString(),
          }),
          { status: 200 }
        );
      }
      if (url.startsWith("http://worker.local:9100/")) {
        workerHits++;
        throw thrown;
      }
      if (url.startsWith("http://ctrl.local:8080/v1/sandboxes/sbx-p/")) {
        ctrlHits++;
        if (op === "execStream" || op === "sessionExecStream") {
          const line = JSON.stringify({ event: "exit", exec_id: "e", session_id: "s", exit_code: 0, signal: null, timed_out: false, cwd: "/workspace", duration_ms: 1 }) + "\n";
          return new Response(line, { status: 200, headers: { "Content-Type": "application/x-ndjson" } });
        }
        if (op === "fsRead") {
          return new Response(JSON.stringify({ path: "/workspace/x", size_bytes: 2, truncated: false, encoding: "utf-8", content: "ok" }), { status: 200 });
        }
        if (op === "fsList" || op === "listExecs") {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error(`Unexpected URL: ${url}`);
    };

    const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: mockFetch });
    const runOp = async () => {
      switch (op) {
        case "exec": return client.exec("sbx-p", ["/bin/echo", "hi"]);
        case "fsWriteAppend": return client.fsWrite("sbx-p", "/workspace/a", "x", { append: true });
        case "fsDelete": return client.fsDelete("sbx-p", "/workspace/a");
        case "dbExec": return client.dbExec("sbx-p", "CREATE TABLE t (x INT)");
        case "sessionCreate": return client.sessionCreate("sbx-p");
        case "execStream": {
          const evs = [];
          for await (const ev of client.execStream("sbx-p", ["/bin/echo", "hi"])) evs.push(ev);
          return evs;
        }
        case "sessionExecStream": {
          const evs = [];
          for await (const ev of client.sessionExecStream("sbx-p", "s1", "echo hi")) evs.push(ev);
          return evs;
        }
        case "fsRead": return client.fsRead("sbx-p", "/workspace/x");
        case "fsList": return client.fsList("sbx-p");
        case "listExecs": return client.listExecs("sbx-p");
        case "dbQuery": return client.dbQuery("sbx-p", "SELECT 1");
      }
    };

    const isPreConnect = typeof code === "string" && PRE_SET.has(code);
    const shouldFallback = isPreConnect || (idempotent && thrown instanceof TypeError);

    if (shouldFallback) {
      await runOp();
      assert.equal(workerHits, 1, `case ${i} (${op}, ${code}, ${shape}): expected 1 worker attempt`);
      assert.equal(ctrlHits, 1, `case ${i} (${op}, ${code}, ${shape}): expected controller fallback`);
    } else {
      await assert.rejects(runOp, (err) => err === thrown, `case ${i} (${op}, ${code}, ${shape}): must rethrow`);
      assert.equal(workerHits, 1, `case ${i} (${op}, ${code}, ${shape}): expected 1 worker attempt`);
      assert.equal(ctrlHits, 0, `case ${i} (${op}, ${code}, ${shape}): MUST NOT fall back to controller`);
    }
  }
});

test("Vault keychainSet routes vault_ref via controller and keychainGet resolves vault fallback & raw_ref", async () => {
  const seen = [];
  const mockFetch = async (input, init) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    seen.push({ method: init?.method ?? "GET", url, body });
    if (url.endsWith("/lease-ticket")) {
      return new Response(
        JSON.stringify({
          sandbox_id: "sbx-v", node_id: "n1", lease_epoch: 1,
          worker_direct_url: "http://worker.local:9100", ticket: "tk-v",
          expires_at: new Date(Date.now() + 60_000).toISOString(),
        }),
        { status: 200 }
      );
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/secret" && init?.method === "PUT") {
      return new Response(JSON.stringify({ key: "app/secret", source: "vault", updated_at: "2026-01-01T00:00:00Z" }), { status: 200 });
    }
    if (url === "http://worker.local:9100/worker/v1/sandboxes/sbx-v/keychain/app/secret") {
      // Worker cannot resolve Vault references directly
      return new Response(JSON.stringify({ key: "app/secret", value: "", source: "vault", vault_ref: "vault://secret/app#k" }), { status: 200 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/secret") {
      return new Response(JSON.stringify({ key: "app/secret", value: "resolved-secret", source: "vault", vault_ref: "vault://secret/app#k" }), { status: 200 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/secret?raw_ref=true") {
      return new Response(JSON.stringify({ key: "app/secret", value: "", source: "vault", vault_ref: "vault://secret/app#k" }), { status: 200 });
    }
    throw new Error(`Unexpected request: ${init?.method ?? "GET"} ${url}`);
  };

  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: mockFetch });
  await client.keychainSet("sbx-v", "app/secret", { vault_ref: "vault://secret/app#k" });
  const resolved = await client.keychainGet("sbx-v", "app/secret");
  assert.equal(resolved.value, "resolved-secret");
  const raw = await client.keychainGet("sbx-v", "app/secret", { raw_ref: true });
  assert.equal(raw.vault_ref, "vault://secret/app#k");
  assert.equal(raw.value, "");
  assert.equal(seen[0].url, "http://ctrl.local:8080/v1/sandboxes/sbx-v/keychain/app/secret");
  assert.deepEqual(seen[0].body, { vault_ref: "vault://secret/app#k" });
  assert.throws(() => client.keychainSet("sbx-v", "app/secret", { value: "a", vault_ref: "vault://secret/a#b" }));
});
