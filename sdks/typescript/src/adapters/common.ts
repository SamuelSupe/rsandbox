import type { Sandbox } from "../client.js";
import { RSandboxError } from "../errors.js";
import type { SessionKind } from "../types.js";

const IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
const STR = { type: "string" }, BOOL = { type: "boolean" }, INT = { type: "integer" };
const schema = (properties: Record<string, unknown>, required?: string[]) => ({
  type: "object", properties, ...(required?.length ? { required } : {}), additionalProperties: false,
});
const optStr = (v: unknown) => (typeof v === "string" ? v : undefined);
const optNum = (v: unknown) => (typeof v === "number" ? v : undefined);
const jsonResult = (v: unknown): ToolRunResult => ({ text: JSON.stringify(v, null, 2) });

export interface AdapterOptions { includeShell?: boolean; includePython?: boolean; includeServices?: boolean; includeSqlite?: boolean }
export interface ToolRunResult { text: string; isError?: boolean; images?: Array<{ mimeType: string; data: string }> }
export interface SandboxToolDef {
  name: string; description: string; inputSchema: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<ToolRunResult>;
}

const tool = (name: string, description: string, inputSchema: Record<string, unknown>, execute: SandboxToolDef["execute"]): SandboxToolDef =>
  ({ name, description, inputSchema, execute });

function combineOutput(stdout: string, stderr: string): string {
  return stdout && stderr ? `${stdout}${stdout.endsWith("\n") ? "" : "\n"}[stderr]\n${stderr}` : stdout || stderr || "(ok)";
}

function requireString(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== "string" || !val) throw new RSandboxError(`Missing or invalid required string argument '${key}'`);
  return val;
}

export function buildSandboxTools(sandbox: Sandbox, opts: AdapterOptions = {}): SandboxToolDef[] {
  const { includeShell = true, includePython = false, includeServices = false, includeSqlite = true } = opts;
  const sessionIds = new Map<SessionKind, string>();

  async function ensureSession(kind: SessionKind, reset = false): Promise<string> {
    let sid = sessionIds.get(kind);
    if (sid && reset) { await sandbox.sessions.close(sid).catch(() => {}); sessionIds.delete(kind); sid = undefined; }
    if (!sid) { sid = (await sandbox.sessions.create({ kind })).session_id; sessionIds.set(kind, sid); }
    return sid;
  }

  async function execInSession(kind: SessionKind, code: string, o: { reset?: boolean; timeout_ms?: number; auto_attach_images?: boolean }) {
    const run = async (reset: boolean) => sandbox.sessions.exec(await ensureSession(kind, reset), code, { timeout_ms: o.timeout_ms, auto_attach_images: o.auto_attach_images });
    try { return await run(Boolean(o.reset)); } catch (err) {
      if (err instanceof RSandboxError && err.statusCode === 404) { sessionIds.delete(kind); return run(false); }
      throw err;
    }
  }

  const sessionTool = (kind: SessionKind, name: string, description: string, withImages: boolean): SandboxToolDef =>
    tool(name, description, schema({ code: STR, reset: BOOL, timeout_ms: INT, ...(withImages ? { auto_attach_images: BOOL } : {}) }, ["code"]), async (args) => {
      const res = await execInSession(kind, requireString(args, "code"), {
        reset: Boolean(args.reset), timeout_ms: optNum(args.timeout_ms), ...(withImages ? { auto_attach_images: args.auto_attach_images !== false } : {}),
      });
      return {
        text: combineOutput(res.stdout, res.stderr),
        isError: res.timed_out || res.exit_code !== 0,
        ...(withImages ? { images: (res.attached_images ?? []).map((i) => ({ mimeType: i.mime_type, data: i.data_base64 })) } : {}),
      };
    });

  const tools: SandboxToolDef[] = [
    tool("fs_read", "Read a file inside /workspace (returns multimodal image blocks for images).", schema({ path: STR }, ["path"]), async (args) => {
      const res = await sandbox.fs.read(requireString(args, "path"));
      if (res.encoding === "base64" && res.mime_type && IMAGE_MIMES.has(res.mime_type)) {
        return { text: `Read image ${res.path} (${res.mime_type}, ${res.size_bytes} bytes)`, images: [{ mimeType: res.mime_type, data: res.content }] };
      }
      return { text: res.content };
    }),
    tool("fs_write", "Write UTF-8 text or Base64 binary bytes to a file in /workspace.",
      schema({ path: STR, content: STR, encoding: { type: "string", enum: ["utf-8", "base64"] }, append: BOOL }, ["path", "content"]),
      async (args) => {
        const path = requireString(args, "path");
        if (typeof args.content !== "string") throw new RSandboxError("Missing or invalid required string argument 'content'");
        return { text: JSON.stringify(await sandbox.fs.write(path, args.content, { encoding: args.encoding === "base64" ? "base64" : "utf-8", append: Boolean(args.append) })) };
      }),
    tool("fs_patch", "Atomically patch an existing file in /workspace via search_replace or unified_diff.",
      schema({
        path: STR,
        edits: { type: "array", items: { type: "object", properties: { old_string: STR, new_string: STR, replace_all: BOOL }, required: ["old_string", "new_string"] } },
        diff: STR, dry_run: BOOL,
      }, ["path"]),
      async (args) => {
        const res = await sandbox.fs.patch(requireString(args, "path"), {
          edits: args.edits as Array<{ old_string: string; new_string: string; replace_all?: boolean }> | undefined,
          diff: optStr(args.diff), dry_run: Boolean(args.dry_run),
        });
        return { text: res.diff_preview || JSON.stringify(res) };
      }),
    tool("fs_glob", "Find files matching a glob pattern inside /workspace.", schema({ pattern: STR, base_path: STR, max_results: INT }, ["pattern"]), async (args) => {
      const res = await sandbox.fs.glob(requireString(args, "pattern"), { base_path: optStr(args.base_path), max_results: optNum(args.max_results) });
      return { text: res.entries.map((e) => e.path).join("\n") || "(no matches)" };
    }),
    tool("fs_grep", "Search regex or literal patterns across /workspace files.",
      schema({ pattern: STR, fixed_strings: BOOL, case_insensitive: BOOL, base_path: STR, glob: STR }, ["pattern"]),
      async (args) => {
        const res = await sandbox.fs.grep(requireString(args, "pattern"), {
          fixed_strings: Boolean(args.fixed_strings), case_insensitive: Boolean(args.case_insensitive),
          base_path: optStr(args.base_path), glob: optStr(args.glob),
        });
        return { text: res.matches.map((m) => `${m.path}:${m.line}:${m.column}: ${m.text}`).join("\n") || "(no matches)" };
      }),
  ];

  if (includeShell) tools.push(sessionTool("shell", "shell_exec", "Run shell commands in a persistent shell session (retains cwd & env).", false));
  if (includePython) tools.push(sessionTool("python", "python_exec", "Run Python code in a persistent REPL session with auto-attached chart images.", true));

  if (includeServices) {
    tools.push(tool("service_manage", "Start, list, inspect logs of, or stop managed background services.",
      schema({ action: { type: "string", enum: ["start", "list", "logs", "stop"] }, name: STR, command: { type: "array", items: STR }, ready_regex: STR, wait_ready_ms: INT, tail: INT }, ["action"]),
      async (args) => {
        const action = requireString(args, "action");
        if (action === "list") return jsonResult(await sandbox.services.list());
        if (action === "start") {
          const name = requireString(args, "name");
          if (!Array.isArray(args.command) || !args.command.length) throw new RSandboxError("service_manage action='start' requires non-empty 'command' array");
          return jsonResult(await sandbox.services.start(name, args.command.map(String), { ready_regex: optStr(args.ready_regex), wait_ready_ms: optNum(args.wait_ready_ms) }));
        }
        if (action === "logs") {
          const logs = await sandbox.services.logs(requireString(args, "name"), { tail: optNum(args.tail) });
          return { text: logs.entries.map((e) => `[${e.seq} ${e.stream}] ${e.line}`).join("\n") || "(no logs)" };
        }
        if (action === "stop") return { text: JSON.stringify(await sandbox.services.stop(requireString(args, "name"))) };
        return { text: `Unknown action '${action}'`, isError: true };
      }));
  }

  if (includeSqlite) {
    tools.push(
      tool("sqlite_schema", "Inspect tables and columns in /workspace/data.db.", schema({}), async () => jsonResult(await sandbox.db.schema())),
      tool("sqlite_query", "Run a read-only parameterized SQL query against /workspace/data.db.", schema({ sql: STR, params: {} }, ["sql"]),
        async (args) => jsonResult(await sandbox.db.query(requireString(args, "sql"), { params: args.params }))),
      tool("sqlite_exec", "Run write SQL or a transaction against /workspace/data.db.",
        schema({ sql: STR, params: {}, statements: { type: "array", items: { type: "object", properties: { sql: STR, params: {} }, required: ["sql"] } } }),
        async (args) => jsonResult(await sandbox.db.exec(optStr(args.sql), {
          params: args.params,
          statements: Array.isArray(args.statements) ? (args.statements as Array<Record<string, unknown>>) : undefined,
        }))),
    );
  }

  return tools;
}
