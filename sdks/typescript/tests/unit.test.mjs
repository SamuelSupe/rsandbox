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
  RSandboxError,
  closeVercelAiTools,
  createAnthropicTools,
  createOpenAiTools,
  createVercelAiTools,
  parseNdjsonStream,
  validateKeychainKey,
  validatePathSegment,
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
  await assert.rejects(() => client.keychainSet("sbx-v", "app/secret", { value: "a", vault_ref: "vault://secret/a#b" }));
});

test("OR-01: path segment & keychain validation + narrow 403 direct fallback", async () => {
  const seen = [];
  const mockFetch = async (input) => {
    const url = String(input);
    seen.push(url);
    if (url.endsWith("/v1/sandboxes/sbx-1")) {
      return new Response(JSON.stringify({ id: "sbx-1", profile: "p1", state: "running", encrypted: false, lease_epoch: 1 }), { status: 200 });
    }
    if (url.endsWith("/lease-ticket")) {
      return new Response(JSON.stringify({
        sandbox_id: "sbx-1", node_id: "n1", lease_epoch: 1,
        worker_direct_url: "http://worker.local:9100", ticket: "tk-1",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      }), { status: 200 });
    }
    if (url === "http://worker.local:9100/worker/v1/sandboxes/sbx-1/fs/read") {
      return new Response(JSON.stringify({ error: { code: "FORBIDDEN", message: "lease ticket is scoped to sandbox 'sbx-1', not 'sbx-2'" } }), { status: 403 });
    }
    if (url === "http://worker.local:9100/worker/v1/sandboxes/sbx-1/fs/list") {
      return new Response(JSON.stringify({ error: { code: "FORBIDDEN", message: "lease ticket is scoped to node 'n1', not 'n2'" } }), { status: 403 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/list") {
      return new Response(JSON.stringify([]), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: mockFetch });
  for (const bad of ["", ".", "..", "a/b", "a\\b", "a?x=1", "a#frag", "a%20b", "x\x00y", "x\ny", "x\x7fy"]) {
    assert.throws(() => validatePathSegment(bad, "id"), RSandboxError);
    await assert.rejects(() => client.getSandbox(bad), RSandboxError);
    await assert.rejects(() => client.sessionClose("sbx-1", bad), RSandboxError);
    await assert.rejects(() => client.serviceStop("sbx-1", bad), RSandboxError);
    await assert.rejects(() => client.serviceStart("sbx-1", bad, ["/bin/true"]), RSandboxError);
    await assert.rejects(() => client.snapshotDelete("sbx-1", bad), RSandboxError);
    await assert.rejects(() => client.killExec("sbx-1", bad), RSandboxError);
  }
  for (const badKey of ["", "/", "///", ".", "..", "../../sbx2/keychain/secret", "a/./b", "a/../b", "a..b", "a//b", "a/b/", " a", "a b", "a?x=1", "a#f", "a%20b", "a\\b", "a\x00b", "x".repeat(129)]) {
    assert.throws(() => validateKeychainKey(badKey), RSandboxError);
    await assert.rejects(() => client.keychainGet("sbx-1", badKey), RSandboxError);
    await assert.rejects(() => client.keychainSet("sbx-1", badKey, "v"), RSandboxError);
    await assert.rejects(() => client.keychainDelete("sbx-1", badKey), RSandboxError);
  }
  assert.equal(seen.length, 0);

  // Adapter rejects service_manage stop '..'
  const sbx = await client.sandbox("sbx-1");
  const openai = createOpenAiTools(sbx, { includeServices: true, includeShell: false, includeSqlite: false });
  const stopRes = JSON.parse(await openai.executeToolCall("service_manage", { action: "stop", name: ".." }));
  assert.ok("error" in stopRes);

  // 403 sandbox scope mismatch must NOT fall back to controller
  seen.length = 0;
  await assert.rejects(() => client.fsRead("sbx-1", "/workspace/a"), RSandboxError);
  assert.ok(!seen.includes("http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/read"));

  // 403 node mismatch MUST fall back to controller
  seen.length = 0;
  assert.deepEqual(await client.fsList("sbx-1"), []);
  assert.ok(seen.includes("http://ctrl.local:8080/v1/sandboxes/sbx-1/fs/list"));
});

test("OR-13: non-idempotent direct fallback rejects 503 and post-exec/self-fenced 409", async () => {
  let workerReply = { status: 503, body: { error: { code: "WORKER_UNAVAILABLE", message: "busy" } } };
  let ctrlExecHits = 0;
  let ctrlReadHits = 0;

  const mockFetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/lease-ticket")) {
      return new Response(JSON.stringify({
        sandbox_id: "sbx-13", node_id: "n1", lease_epoch: 1,
        worker_direct_url: "http://w.local:9100", ticket: "tk-13",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      }), { status: 200 });
    }
    if (url.startsWith("http://w.local:9100/")) {
      return new Response(JSON.stringify(workerReply.body), { status: workerReply.status });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-13/exec") {
      ctrlExecHits++;
      return new Response(JSON.stringify({
        sandbox_id: "sbx-13", exec_id: "ex-1", node_id: "n1", lease_epoch: 2,
        exit_code: 0, signal: null, timed_out: false, duration_ms: 1,
        stdout: "ok", stderr: "", stdout_truncated: false, stderr_truncated: false,
      }), { status: 200 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-13/fs/read") {
      ctrlReadHits++;
      return new Response(JSON.stringify({ path: "/workspace/a", size_bytes: 2, truncated: false, encoding: "utf-8", content: "ok" }), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: mockFetch });
  await assert.rejects(() => client.exec("sbx-13", ["/bin/echo", "hi"]), RSandboxError);
  assert.equal(ctrlExecHits, 0);

  // Idempotent read may still fall back on 503
  assert.equal((await client.fsRead("sbx-13", "/workspace/a")).content, "ok");
  assert.equal(ctrlReadHits, 1);

  for (const body of [
    { error: { code: "LEASE_FENCED", message: "worker 'n1' became self-fenced while spawning exec" } },
    { error: { code: "LEASE_FENCED", message: "worker 'n1' is self-fenced after losing controller heartbeat" } },
    { error: { code: "LEASE_FENCED", message: "stale fence on sync_push" } },
    { error: { code: "CONFLICT", message: "sandbox 'sbx-13' started shutting down while spawning exec" } },
    { error: { code: "CONFLICT", message: "sandbox 'sbx-13' is closing on worker 'n1'" } },
  ]) {
    workerReply = { status: 409, body };
    await assert.rejects(() => client.exec("sbx-13", ["/bin/echo", "hi"]), RSandboxError);
  }
  assert.equal(ctrlExecHits, 0);

  for (const reply of [
    { status: 401, body: { error: { code: "UNAUTHORIZED", message: "ticket expired" } } },
    { status: 404, body: { error: { code: "NOT_FOUND", message: "sandbox 'sbx-13' is not loaded on worker 'n1'" } } },
    { status: 409, body: { error: { code: "LEASE_FENCED", message: "lease epoch mismatch for sandbox 'sbx-13': request=1, worker=2" } } },
  ]) {
    workerReply = reply;
    const out = await client.exec("sbx-13", ["/bin/echo", "hi"]);
    assert.equal(out.stdout, "ok");
  }
  assert.equal(ctrlExecHits, 3);
});

test("OR-10: has_vault_keychain routing, worker 403 controller-required fallback, and keychain_keys", async () => {
  const seen = [];
  let hasVault = true;

  const mockFetch = async (input, init) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    seen.push({ method: init?.method ?? "GET", url, body });
    if (url.endsWith("/lease-ticket")) {
      return new Response(JSON.stringify({
        sandbox_id: "sbx-v10", node_id: "n1", lease_epoch: 1,
        worker_direct_url: "http://w.local:9100", ticket: `tk-${hasVault}`,
        expires_at: new Date(Date.now() + 60_000).toISOString(),
        has_vault_keychain: hasVault,
      }), { status: 200 });
    }
    if (url === "http://w.local:9100/worker/v1/sandboxes/sbx-v10/fs/read") {
      return new Response(JSON.stringify({ path: "/workspace/a", size_bytes: 1, truncated: false, encoding: "utf-8", content: "x" }), { status: 200 });
    }
    if (url === "http://w.local:9100/worker/v1/sandboxes/sbx-v10/exec") {
      return new Response(JSON.stringify({ error: { code: "FORBIDDEN", message: "sandbox uses Vault keychain references and requires the Controller API" } }), { status: 403 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v10/exec") {
      return new Response(JSON.stringify({
        sandbox_id: "sbx-v10", exec_id: "ex-1", node_id: "n1", lease_epoch: 1,
        exit_code: 0, signal: null, timed_out: false, duration_ms: 1, stdout: "ctrl", stderr: "",
        stdout_truncated: false, stderr_truncated: false,
      }), { status: 200 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v10/exec/stream") {
      return new Response(JSON.stringify({ event: "exit", exec_id: "ex-s", exit_code: 0, signal: null, timed_out: false, duration_ms: 1, resource_usage: { cgroup_enforced: true } }) + "\n", { status: 200 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v10/sessions") {
      return new Response(JSON.stringify({ session_id: "s-1", sandbox_id: "sbx-v10", kind: "shell", status: "running", cwd: "/workspace", exec_count: 0, idle_timeout_secs: 900, created_at: "", last_active_at: "", keychain_isolated: true }), { status: 201 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v10/services") {
      return new Response(JSON.stringify({ name: "svc-1", sandbox_id: "sbx-v10", command: ["/bin/true"], workdir: "/workspace", status: "running", started_at: "", updated_at: "", log_lines: 0, log_bytes: 0, ready_matched: false, keychain_isolated: true }), { status: 201 });
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-v10/keychain/app/tok" && init?.method === "DELETE") {
      return new Response(JSON.stringify({ deleted: true }), { status: 200 });
    }
    throw new Error(`Unexpected: ${init?.method ?? "GET"} ${url}`);
  };

  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: mockFetch });
  assert.equal((await client.fsRead("sbx-v10", "/workspace/a")).content, "x");
  assert.equal((await client.exec("sbx-v10", ["/bin/echo", "hi"], { keychain_keys: ["app/tok"] })).stdout, "ctrl");
  const evs = [];
  for await (const ev of client.execStream("sbx-v10", ["/bin/echo", "hi"], { keychain_keys: [] })) evs.push(ev);
  assert.equal(evs[0].resource_usage.cgroup_enforced, true);
  assert.equal((await client.sessionCreate("sbx-v10", { keychain_keys: [] })).keychain_isolated, true);
  assert.equal((await client.serviceStart("sbx-v10", "svc-1", ["/bin/true"], { keychain_keys: [] })).keychain_isolated, true);
  await client.keychainDelete("sbx-v10", "app/tok");

  assert.deepEqual(seen.find((c) => c.url.endsWith("/v1/sandboxes/sbx-v10/exec")).body.keychain_keys, ["app/tok"]);
  assert.deepEqual(seen.find((c) => c.url.endsWith("/v1/sandboxes/sbx-v10/sessions")).body.keychain_keys, []);
  assert.deepEqual(seen.find((c) => c.url.endsWith("/v1/sandboxes/sbx-v10/services")).body.keychain_keys, []);

  // Stale has_vault_keychain=false ticket falls back on worker 403 "requires the Controller API"
  hasVault = false;
  seen.length = 0;
  assert.equal((await client.exec("sbx-v10", ["/bin/echo", "hi"])).stdout, "ctrl");
  assert.ok(seen.some((c) => c.url === "http://w.local:9100/worker/v1/sandboxes/sbx-v10/exec"));
  assert.ok(seen.some((c) => c.url === "http://ctrl.local:8080/v1/sandboxes/sbx-v10/exec"));
});

test("OR-24: TS adapters error prefix, null args, timeout clamp, singleflight session & close()", async () => {
  const created = [];
  const closed = [];
  const seenTimeouts = [];
  let execState = { exit_code: 1, timed_out: false };

  const mockFetch = async (input, init) => {
    const url = String(input);
    const body = init?.body ? JSON.parse(String(init.body)) : null;
    if (url.endsWith("/v1/sandboxes/sbx-ad")) {
      return new Response(JSON.stringify({ id: "sbx-ad", profile: "p1", state: "running", encrypted: false, lease_epoch: 1 }), { status: 200 });
    }
    if (url.endsWith("/sessions") && init?.method === "POST") {
      await new Promise((r) => setTimeout(r, 20));
      const sid = `sess-${created.length + 1}`;
      created.push(sid);
      return new Response(JSON.stringify({ session_id: sid, sandbox_id: "sbx-ad", kind: body.kind, status: "running", cwd: "/workspace", exec_count: 0, idle_timeout_secs: 900, created_at: "", last_active_at: "" }), { status: 200 });
    }
    if (url.includes("/sessions/") && url.endsWith("/exec")) {
      seenTimeouts.push(body.timeout_ms);
      return new Response(JSON.stringify({
        session_id: "sess-1", sandbox_id: "sbx-ad", exit_code: execState.exit_code,
        stdout: "", stderr: "", stdout_truncated: false, stderr_truncated: false,
        timed_out: execState.timed_out, cwd: "/workspace", duration_ms: 4,
      }), { status: 200 });
    }
    if (url.includes("/sessions/") && init?.method === "DELETE") {
      closed.push(url.split("/").pop());
      return new Response(JSON.stringify({ closed: true }), { status: 200 });
    }
    if (url.endsWith("/fs/glob")) {
      return new Response(JSON.stringify({ base_path: "/workspace", pattern: body.pattern, entries: [], truncated: false }), { status: 200 });
    }
    if (url.endsWith("/fs/list")) {
      return new Response(JSON.stringify([{ path: "/workspace/a.txt", name: "a.txt", kind: "file", size: 3, mode: "0644" }]), { status: 200 });
    }
    throw new Error(`Unexpected: ${init?.method ?? "GET"} ${url}`);
  };

  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: false, fetch: mockFetch });
  const sbx = await client.sandbox("sbx-ad");

  const openai = createOpenAiTools(sbx, { includeShell: true, includeSqlite: false });
  // Concurrent shell calls must create only ONE session
  const [r1, r2, r3] = await Promise.all([
    openai.executeToolCall("shell_exec", { code: "false", timeout_ms: 9_999_999 }),
    openai.executeToolCall("shell_exec", { code: "false", timeout_ms: 5 }),
    openai.executeToolCall("shell_exec", { code: "false", timeout_ms: null, reset: null }),
  ]);
  assert.equal(created.length, 1);
  assert.ok(r1.startsWith("[error") && r1.includes("exit_code=1") && r1 !== "(ok)");
  assert.ok(r2.startsWith("[error") && r2.includes("exit_code=1"));
  assert.ok(r3.startsWith("[error") && r3.includes("exit_code=1"));
  assert.ok(seenTimeouts.includes(300_000));
  assert.ok(seenTimeouts.includes(100));
  assert.ok(seenTimeouts.includes(undefined));

  // Explicit null optional args on fs_glob and fs_list
  assert.equal(await openai.executeToolCall("fs_glob", { pattern: "*", max_results: null, base_path: null }), "(no matches)");
  const listOut = JSON.parse(await openai.executeToolCall("fs_list", { path: null }));
  assert.equal(listOut[0].mode, "0644");
  await openai.close();
  assert.deepEqual(closed, ["sess-1"]);

  // Vercel AI adapter propagates timeout error prefix and closes cleanly without exposing 'close' as an enumerable tool key
  execState = { exit_code: 0, timed_out: true };
  closed.length = 0;
  const vercel = createVercelAiTools(sbx, { includeShell: true, includeSqlite: false });
  assert.ok(!Object.keys(vercel).includes("close"));
  const vOut = await vercel.shell_exec.execute({ code: "sleep 99" });
  assert.ok(vOut.startsWith("[error: timed out") && vOut !== "(ok)");
  await closeVercelAiTools(vercel);
  assert.equal(closed.length, 1);
});

test("OR-28 & OR-31: LRU cache cap, 400/409 mint backoff, singleflight abort isolation, fallback timeout composition, NDJSON object check & create_new", async () => {
  // 1) LRU cap + backoff cap
  const cache = new LeaseTicketCache(15, 5, 2);
  const now = Date.parse("2026-12-06T12:00:00Z");
  const mk = (id) => ({ sandbox_id: id, node_id: "n1", lease_epoch: 1, worker_direct_url: "http://w:9000", ticket: `t-${id}`, expires_at: "2026-12-06T12:05:00Z" });
  cache.put("a", mk("a"), now);
  cache.put("b", mk("b"), now);
  assert.ok(cache.get("a", now)); // touch 'a', making 'b' LRU
  cache.put("c", mk("c"), now);
  assert.equal(cache.get("b", now), undefined);
  assert.ok(cache.get("a", now));
  assert.ok(cache.get("c", now));
  for (let i = 0; i < 6; i++) cache.markUnreachable(`dead-${i}`, undefined, 60_000);
  assert.equal(cache.backoffSize, 2);

  // 2) Singleflight caller A abort must not cancel caller B
  let mintCalls = 0;
  const acA = new AbortController();
  const acB = new AbortController();
  const pA = cache.getOrMint("sf", async () => {
    mintCalls++;
    await new Promise((r) => setTimeout(r, 40));
    return { sandbox_id: "sf", node_id: "n1", lease_epoch: 1, worker_direct_url: "http://w:9000", ticket: "t-sf", expires_at: new Date(Date.now() + 60_000).toISOString() };
  }, acA.signal);
  const pB = cache.getOrMint("sf", async () => {
    mintCalls++;
    return undefined;
  }, acB.signal);
  acA.abort(new DOMException("caller A aborted", "AbortError"));
  await assert.rejects(() => pA);
  const resB = await pB;
  assert.equal(resB?.ticket, "t-sf");
  assert.equal(mintCalls, 1);

  // 3) 400/409 mint failure applies short backoff
  let mint400Hits = 0;
  let lastWriteBody = null;
  const mockFetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/lease-ticket")) {
      mint400Hits++;
      return new Response(JSON.stringify({ error: { code: "BAD_REQUEST", message: "no direct_url" } }), { status: 400 });
    }
    if (url.endsWith("/fs/write")) {
      lastWriteBody = JSON.parse(String(init?.body));
      return new Response(JSON.stringify({ path: "/workspace/x", bytes_written: 1 }), { status: 200 });
    }
    if (url.endsWith("/fs/download")) {
      return new Response(new Uint8Array([1, 2, 3, 4]), { status: 200, headers: { "x-rsandbox-file-path": "/workspace/bin" } });
    }
    return new Response(JSON.stringify([]), { status: 200 });
  };
  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: mockFetch });
  for (let i = 0; i < 4; i++) await client.fsList("sbx-nd");
  assert.equal(mint400Hits, 1);

  // 4) fsWrite create_new and fsDownload
  await client.fsWrite("sbx-nd", "/workspace/x", "a", { create_new: true });
  assert.equal(lastWriteBody.create_new, true);
  const dl = await client.fsDownload("sbx-nd", "/workspace/bin");
  assert.deepEqual([...dl.bytes], [1, 2, 3, 4]);
  assert.equal(dl.path, "/workspace/bin");

  // 5) Fallback timeout composition when AbortSignal.any is unavailable
  const origAny = AbortSignal.any;
  AbortSignal.any = undefined;
  try {
    const slowClient = new RSandboxClient({
      baseUrl: "http://ctrl.local:8080",
      directWorker: false,
      timeoutMs: 30,
      fetch: async (_url, init) => new Promise((_, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal.reason ?? new DOMException("Aborted", "AbortError")), { once: true });
      }),
    });
    const callerAc = new AbortController();
    await assert.rejects(() => slowClient.exec("sbx-t", ["/bin/sleep", "10"], { signal: callerAc.signal, timeout_ms: 0 }));
  } finally {
    AbortSignal.any = origAny;
  }

  // 6) parseNdjsonStream rejects non-object JSON frames (null, primitive, array)
  for (const frame of ["null\n", "42\n", "\"hello\"\n", "[1,2]\n"]) {
    const body = new ReadableStream({
      start(c) { c.enqueue(new TextEncoder().encode(frame)); c.close(); },
    });
    await assert.rejects(async () => {
      for await (const _ of parseNdjsonStream(body)) { /* noop */ }
    }, RSandboxError);
  }
});

test("SU-01: TS adapter ensureSession failure emits zero unhandledRejection events", async () => {
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    const mockFetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/sandboxes/sbx-u1")) {
        return new Response(JSON.stringify({ id: "sbx-u1", profile: "p1", state: "running", encrypted: false, lease_epoch: 1 }), { status: 200 });
      }
      if (url.endsWith("/sessions") && init?.method === "POST") {
        return new Response(JSON.stringify({ error: { code: "INTERNAL", message: "session spawn failed" } }), { status: 500 });
      }
      throw new Error(`Unexpected: ${init?.method ?? "GET"} ${url}`);
    };
    const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: false, fetch: mockFetch });
    const sbx = await client.sandbox("sbx-u1");

    const openai = createOpenAiTools(sbx, { includeShell: true, includeSqlite: false });
    const oaiOut = JSON.parse(await openai.executeToolCall("shell_exec", { code: "echo hi" }));
    assert.match(oaiOut.error, /session spawn failed/);

    const anthropic = createAnthropicTools(sbx, { includeShell: true, includeSqlite: false });
    const antOut = await anthropic.executeToolUse({ id: "tu-1", name: "shell_exec", input: { code: "echo hi" } });
    assert.equal(antOut.is_error, true);

    const vercel = createVercelAiTools(sbx, { includeShell: true, includeSqlite: false });
    const verOut = JSON.parse(await vercel.shell_exec.execute({ code: "echo hi" }));
    assert.match(verOut.error, /session spawn failed/);

    await new Promise((r) => setTimeout(r, 25));
    assert.equal(unhandled.length, 0, `Expected zero unhandled rejections, got: ${unhandled}`);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

test("SU-03, SU-06, SU-07, SU-13: redirects refused, ticket URL/sandbox validation, invalidation race, stream abort, and X-Rsandbox-Fallback-Safe", async () => {
  // 1) SU-03: LeaseTicketCache rejects invalid worker_direct_url & mismatched sandbox_id
  const cache = new LeaseTicketCache(15);
  const now = Date.parse("2026-12-06T12:00:00Z");
  const validExp = "2026-12-06T12:05:00Z";
  for (const badUrl of [
    "ftp://worker:9000",
    "javascript:alert(1)",
    "http://user:pass@worker:9000",
    "http://worker:9000?q=1",
    "http://worker:9000#frag",
    "http://worker:9000/bad path",
  ]) {
    cache.put("sbx-1", { sandbox_id: "sbx-1", node_id: "n1", lease_epoch: 1, worker_direct_url: badUrl, ticket: "tk", expires_at: validExp }, now);
    assert.equal(cache.get("sbx-1", now), undefined);
  }
  cache.put("sbx-1", { sandbox_id: "sbx-other", node_id: "n1", lease_epoch: 1, worker_direct_url: "http://worker:9000", ticket: "tk", expires_at: validExp }, now);
  assert.equal(cache.get("sbx-1", now), undefined);

  // 2) SU-07: expired ticket must not be returned by getOrMint, and in-flight mint racing invalidate() must not repopulate cache
  const expired = await cache.getOrMint("sbx-exp", async () => ({
    sandbox_id: "sbx-exp", node_id: "n1", lease_epoch: 1, worker_direct_url: "http://worker:9000",
    ticket: "tk-exp", expires_at: new Date(Date.now() - 1_000).toISOString(),
  }));
  assert.equal(expired, undefined);

  let releaseMint;
  const mintGate = new Promise((r) => { releaseMint = r; });
  const mintPromise = cache.getOrMint("sbx-inv", async () => {
    await mintGate;
    return {
      sandbox_id: "sbx-inv", node_id: "n1", lease_epoch: 1, worker_direct_url: "http://worker:9000",
      ticket: "tk-stale", expires_at: new Date(Date.now() + 120_000).toISOString(),
    };
  });
  cache.invalidate("sbx-inv");
  releaseMint();
  assert.equal(await mintPromise, undefined);
  assert.equal(cache.get("sbx-inv"), undefined);

  // 3) SU-03: Redirects refused with redirect: 'manual' and REDIRECT_REFUSED
  const seenRedirectModes = [];
  const redirectFetch = async (input, init) => {
    seenRedirectModes.push(init?.redirect);
    return new Response("", { status: 307, headers: { Location: "https://evil.example/steal" } });
  };
  const rClient = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: false, fetch: redirectFetch });
  await assert.rejects(
    () => rClient.healthz(),
    (err) => err instanceof RSandboxError && err.code === "REDIRECT_REFUSED" && err.statusCode === 307,
  );
  assert.equal(seenRedirectModes[0], "manual");

  // 4) SU-06: parseNdjsonStream throws AbortError on abort & execStream still triggers killExec
  const preAborted = new AbortController();
  preAborted.abort(new DOMException("cancelled early", "AbortError"));
  const body1 = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"event":"stdout","data":"x"}\n')); } });
  await assert.rejects(async () => {
    for await (const _ of parseNdjsonStream(body1, preAborted.signal)) { /* noop */ }
  }, (err) => err?.name === "AbortError");

  const killed = [];
  const streamAc = new AbortController();
  const streamFetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/exec/stream")) {
      const body = new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode(JSON.stringify({ event: "started", exec_id: "ex-ab", sandbox_id: "sbx-s", node_id: "n1", lease_epoch: 1 }) + "\n"));
          // Never close stream — wait for client abort
        },
      });
      return new Response(body, { status: 200 });
    }
    if (url.endsWith("/execs/ex-ab/kill")) {
      killed.push("ex-ab");
      return new Response(JSON.stringify({ killed: true }), { status: 200 });
    }
    throw new Error(`Unexpected: ${url}`);
  };
  const sClient = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: false, fetch: streamFetch });
  const gotEvents = [];
  await assert.rejects(async () => {
    for await (const ev of sClient.execStream("sbx-s", ["/bin/sleep", "60"], { signal: streamAc.signal })) {
      gotEvents.push(ev.event);
      streamAc.abort();
    }
  }, (err) => err?.name === "AbortError");
  assert.deepEqual(gotEvents, ["started"]);
  await new Promise((r) => setTimeout(r, 15));
  assert.deepEqual(killed, ["ex-ab"]);

  // 5) SU-13: X-Rsandbox-Fallback-Safe header precedence
  let ctrlHits = 0;
  let fbHeader = "pre-exec";
  const fbFetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/lease-ticket")) {
      return new Response(JSON.stringify({
        sandbox_id: "sbx-hdr", node_id: "n1", lease_epoch: 1,
        worker_direct_url: "http://w.local:9100", ticket: "tk-h",
        expires_at: new Date(Date.now() + 60_000).toISOString(),
      }), { status: 200 });
    }
    if (url === "http://w.local:9100/worker/v1/sandboxes/sbx-hdr/exec") {
      return new Response(
        JSON.stringify({ error: { code: "LEASE_FENCED", message: "lease epoch mismatch" } }),
        { status: 409, headers: { "X-Rsandbox-Fallback-Safe": fbHeader } },
      );
    }
    if (url === "http://ctrl.local:8080/v1/sandboxes/sbx-hdr/exec") {
      ctrlHits++;
      return new Response(JSON.stringify({
        sandbox_id: "sbx-hdr", exec_id: "e1", node_id: "n1", lease_epoch: 2,
        exit_code: 0, signal: null, timed_out: false, duration_ms: 1,
        stdout: "ok", stderr: "", stdout_truncated: false, stderr_truncated: false,
      }), { status: 200 });
    }
    throw new Error(`Unexpected: ${url}`);
  };
  const fbClient = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: true, fetch: fbFetch });
  assert.equal((await fbClient.exec("sbx-hdr", ["/bin/true"])).stdout, "ok");
  assert.equal(ctrlHits, 1);

  fbHeader = "post-exec";
  await assert.rejects(() => fbClient.exec("sbx-hdr", ["/bin/true"]), RSandboxError);
  assert.equal(ctrlHits, 1);
});

test("SU-11: TS adapters strict argument validation & close() during in-flight session creation", async () => {
  let releaseCreate;
  const createStarted = new Promise((r) => { releaseCreate = r; });
  let finishCreate;
  const createGate = new Promise((r) => { finishCreate = r; });
  const closed = [];

  const mockFetch = async (input, init) => {
    const url = String(input);
    if (url.endsWith("/v1/sandboxes/sbx-ad3")) {
      return new Response(JSON.stringify({ id: "sbx-ad3", profile: "p1", state: "running", encrypted: false, lease_epoch: 1 }), { status: 200 });
    }
    if (url.endsWith("/sessions") && init?.method === "POST") {
      releaseCreate();
      await createGate;
      return new Response(JSON.stringify({ session_id: "sess-c", sandbox_id: "sbx-ad3", kind: "shell", status: "running", cwd: "/workspace", exec_count: 0, idle_timeout_secs: 900, created_at: "", last_active_at: "" }), { status: 200 });
    }
    if (url.endsWith("/sessions/sess-c") && init?.method === "DELETE") {
      closed.push("sess-c");
      return new Response(JSON.stringify({ closed: true }), { status: 200 });
    }
    throw new Error(`Unexpected: ${init?.method ?? "GET"} ${url}`);
  };

  const client = new RSandboxClient({ baseUrl: "http://ctrl.local:8080", directWorker: false, fetch: mockFetch });
  const sbx = await client.sandbox("sbx-ad3");

  const ant = createAnthropicTools(sbx, { includeShell: true, includeServices: true, includeSqlite: true });
  const badArr = await ant.executeToolUse({ id: "tu-a", name: "fs_read", input: ["not-object"] });
  assert.equal(badArr.is_error, true);
  assert.match(String(badArr.content), /JSON object/);

  const vercel = createVercelAiTools(sbx, { includeShell: true, includeServices: true, includeSqlite: true });
  assert.match(JSON.parse(await vercel.fs_read.execute(["bad"])).error, /JSON object/);
  assert.match(JSON.parse(await vercel.fs_write.execute({ path: "/workspace/x", content: "a", encoding: "latin1" })).error, /encoding/);
  assert.match(JSON.parse(await vercel.service_manage.execute({ action: "start", name: "s", command: ["/bin/sh", 42] })).error, /array of strings/);
  assert.match(JSON.parse(await vercel.fs_patch.execute({ path: "/workspace/x", edits: "bad" })).error, /edits/);
  assert.match(JSON.parse(await vercel.sqlite_exec.execute({ statements: "CREATE TABLE x(a INT)" })).error, /statements/);

  // Close racing in-flight sessions.create must close newly created session with zero leak
  const execPromise = ant.executeToolUse({ id: "tu-race", name: "shell_exec", input: { code: "echo hi" } });
  await createStarted;
  const closePromise = ant.close();
  finishCreate();
  const [execRes] = await Promise.all([execPromise, closePromise]);
  assert.equal(execRes.is_error, true);
  assert.deepEqual(closed, ["sess-c"]);
});
