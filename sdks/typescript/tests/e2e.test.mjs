import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";

import { RSandboxClient, createAnthropicTools, createOpenAiTools } from "../dist/esm/index.js";

const E2E_URL = process.env.RSANDBOX_E2E_URL;
const E2E_TOKEN = process.env.RSANDBOX_E2E_TOKEN;
const E2E_PROFILE = process.env.RSANDBOX_E2E_PROFILE ?? "default";

test(
  "TypeScript SDK live E2E against rsandboxd",
  { skip: !E2E_URL ? "Set RSANDBOX_E2E_URL to run live E2E" : false },
  async () => {
    const suffix = crypto.randomBytes(4).toString("hex");
    const client = new RSandboxClient({
      baseUrl: E2E_URL,
      apiToken: E2E_TOKEN,
      directWorker: true,
    });

    const hz = await client.healthz();
    assert.equal(hz.ok, true);

    const presets = await client.listTypePresets();
    assert.ok(presets.some((p) => p.id === "coding_agent"));

    const sbx = await client.createSandbox({
      profile: E2E_PROFILE,
      name: `tssdk-${suffix}`,
      autoDestroy: true,
    });
    try {
      await sbx.fs.write("/workspace/index.ts", "export const v = 'old';\n");
      const patchRes = await sbx.fs.patch("/workspace/index.ts", {
        edits: [{ old_string: "'old'", new_string: "'from-ts-sdk'" }],
      });
      assert.equal(patchRes.applied, true);

      const globRes = await sbx.fs.glob("**/*.ts");
      assert.ok(globRes.entries.some((e) => e.path === "/workspace/index.ts"));

      const grepRes = await sbx.fs.grep("from-ts-sdk");
      assert.equal(grepRes.matches.length, 1);

      const png1x1 = Uint8Array.from([
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60,
        0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0xe2, 0x21, 0xbc, 0x33, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
      ]);
      await sbx.fs.writeBytes("/workspace/dot.png", png1x1);
      const readImg = await sbx.fs.read("/workspace/dot.png");
      assert.equal(readImg.mime_type, "image/png");
      assert.deepEqual(await sbx.fs.readBytes("/workspace/dot.png"), png1x1);

      await sbx.db.exec("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)");
      await sbx.db.exec("INSERT INTO items (id, label) VALUES (?1, ?2)", { params: [1, "ts-sdk"] });
      const q = await sbx.db.query("SELECT label FROM items WHERE id = ?1", { params: [1] });
      assert.equal(q.rows[0].label, "ts-sdk");

      // Persistent shell session
      await sbx.fs.mkdir("/workspace/ts4");
      const sess = await sbx.sessions.create({ kind: "shell" });
      try {
        const listedSessions = await sbx.sessions.list();
        assert.ok(listedSessions.some((s) => s.session_id === sess.session_id));
        const s1 = await sbx.sessions.exec(
          sess.session_id,
          "cd /workspace/ts4 && export TSSDK=yes7 && pwd"
        );
        assert.equal(s1.exit_code, 0);
        const events = [];
        for await (const event of sbx.sessions.execStream(
          sess.session_id,
          "printf 'session-stdout:%2048s' ''; printf 'session-stderr:%2048s' '' >&2",
          { max_output_bytes: 1024 },
        )) {
          events.push(event);
        }
        assert.equal(events[0]?.event, "started");
        assert.equal(events[0].session_id, sess.session_id);
        assert.equal(events.at(-1)?.event, "exit");
        assert.equal(events.at(-1).exit_code, 0);
        for (const channel of ["stdout", "stderr"]) {
          const output = events.filter((event) => event.event === channel).map((event) => event.data).join("");
          assert.ok(output.startsWith(`session-${channel}:`));
          assert.equal(Buffer.byteLength(output), 1024);
        }
        const s2 = await sbx.sessions.exec(sess.session_id, 'echo "$PWD:$TSSDK"');
        assert.ok(s2.stdout.includes("/workspace/ts4:yes7"));
      } finally {
        await sbx.sessions.close(sess.session_id);
      }

      // Managed background service
      const svc = await sbx.services.start(
        "ts-svc",
        ["/bin/sh", "-c", "echo TS_READY_LINE; sleep 20"],
        { ready_regex: "TS_READY_LINE", wait_ready_ms: 5000 }
      );
      assert.equal(svc.status, "ready");
      const listedServices = await sbx.services.list();
      assert.ok(listedServices.some((s) => s.name === "ts-svc"));
      const logs = await sbx.services.logs("ts-svc", { tail: 50 });
      assert.ok(logs.entries.some((e) => e.line.includes("TS_READY_LINE")));
      await sbx.services.stop("ts-svc");

      const claude = createAnthropicTools(sbx, { includeShell: false, includeSqlite: true });
      const imgRes = await claude.executeToolUse({
        id: "tu_ts",
        name: "fs_read",
        input: { path: "/workspace/dot.png" },
      });
      assert.equal(imgRes.is_error, false);
      assert.ok(Array.isArray(imgRes.content));
      assert.equal(imgRes.content[1].type, "image");

      const openai = createOpenAiTools(sbx, { includeShell: false, includeSqlite: true });
      const grepText = await openai.executeToolCall("fs_grep", { pattern: "from-ts-sdk" });
      assert.ok(grepText.includes("index.ts"));

      const child = await sbx.fork({ name: `tssdk-fork-${suffix}` });
      try {
        assert.equal(child.info.forked_from, sbx.id);
        const childFile = await child.fs.read("/workspace/index.ts");
        assert.ok(childFile.content.includes("from-ts-sdk"));
      } finally {
        await child.destroy();
      }
    } finally {
      await sbx[Symbol.asyncDispose]();
    }
  }
);
