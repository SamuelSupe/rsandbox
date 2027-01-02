import { validatePathSegment, type Sandbox } from "../client.js";
import { RSandboxError } from "../errors.js";
import type { SessionKind } from "../types.js";

const IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);
const FS_WRITE_ENCODINGS = new Set(["utf-8", "base64"] as const);
const STR = { type: "string" }, BOOL = { type: "boolean" }, INT = { type: "integer" };
const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 300_000;
const MAX_GLOB_RESULTS = 5_000;
const MAX_GREP_MATCHES = 2_000;
const MAX_WAIT_READY_MS = 30_000;
const MAX_LOG_TAIL = 1_000;

const schema = (properties: Record<string, unknown>, required?: string[]) => ({
  type: "object", properties, ...(required?.length ? { required } : {}), additionalProperties: false,
});

function optStr(v: unknown, key: string): string | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string") throw new RSandboxError(`Invalid argument '${key}': expected string`);
  return v;
}

function optEnum<T extends string>(v: unknown, key: string, allowed: ReadonlySet<T>, fallback: T): T {
  const s = optStr(v, key);
  if (s === undefined) return fallback;
  if (!allowed.has(s as T)) {
    throw new RSandboxError(`Invalid argument '${key}': expected one of ${[...allowed].join(", ")}`);
  }
  return s as T;
}

function requireStringArray(v: unknown, key: string): string[] {
  if (!Array.isArray(v) || v.length === 0 || !v.every((item) => typeof item === "string")) {
    throw new RSandboxError(`Invalid argument '${key}': expected non-empty array of strings`);
  }
  return v;
}

function optPatchEdits(v: unknown): Array<{ old_string: string; new_string: string; replace_all?: boolean; expected_occurrences?: number }> | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || v.length === 0) {
    throw new RSandboxError("Invalid argument 'edits': expected non-empty array of edit objects");
  }
  return v.map((item, idx) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new RSandboxError(`Invalid argument 'edits[${idx}]': expected object`);
    }
    const obj = item as Record<string, unknown>;
    if (typeof obj.old_string !== "string" || !obj.old_string) {
      throw new RSandboxError(`Invalid argument 'edits[${idx}].old_string': expected non-empty string`);
    }
    if (typeof obj.new_string !== "string") {
      throw new RSandboxError(`Invalid argument 'edits[${idx}].new_string': expected string`);
    }
    const edit: { old_string: string; new_string: string; replace_all?: boolean; expected_occurrences?: number } = {
      old_string: obj.old_string,
      new_string: obj.new_string,
    };
    if (obj.replace_all !== undefined && obj.replace_all !== null) {
      edit.replace_all = optBool(obj.replace_all, `edits[${idx}].replace_all`, false);
    }
    const occ = optInt(obj.expected_occurrences, `edits[${idx}].expected_occurrences`, { min: 1 });
    if (occ !== undefined) edit.expected_occurrences = occ;
    return edit;
  });
}

function optSqlStatements(v: unknown): Array<Record<string, unknown>> | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v)) throw new RSandboxError("Invalid argument 'statements': expected array");
  return v.map((item, idx) => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new RSandboxError(`Invalid argument 'statements[${idx}]': expected object`);
    }
    const obj = item as Record<string, unknown>;
    if (typeof obj.sql !== "string" || !obj.sql) {
      throw new RSandboxError(`Invalid argument 'statements[${idx}].sql': expected non-empty string`);
    }
    return "params" in obj ? { sql: obj.sql, params: obj.params } : { sql: obj.sql };
  });
}

export function normalizeToolArgs(raw: unknown, allowJsonString = false): Record<string, unknown> {
  if (raw === undefined || raw === null) return {};
  const parsed: unknown = allowJsonString && typeof raw === "string"
    ? (raw.trim() ? JSON.parse(raw) : {})
    : raw;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new RSandboxError("Tool arguments must decode to a JSON object");
  }
  return parsed as Record<string, unknown>;
}

export class BaseSandboxToolkit {
  protected readonly byName: Map<string, SandboxToolDef>;
  private readonly closeFn?: () => Promise<void>;

  constructor(protected readonly defs: SandboxToolDef[] | SandboxToolList) {
    this.byName = new Map(defs.map((d) => [d.name, d]));
    this.closeFn = typeof (defs as SandboxToolList).close === "function" ? () => (defs as SandboxToolList).close() : undefined;
  }

  async close(): Promise<void> {
    if (this.closeFn) await this.closeFn();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }
}

function optBool(v: unknown, key: string, fallback: boolean): boolean {
  if (v === undefined || v === null) return fallback;
  if (typeof v !== "boolean") throw new RSandboxError(`Invalid argument '${key}': expected boolean`);
  return v;
}

function optInt(v: unknown, key: string, bounds?: { min?: number; max?: number }): number | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "number" || !Number.isFinite(v) || !Number.isInteger(v)) {
    throw new RSandboxError(`Invalid argument '${key}': expected integer`);
  }
  let n = v;
  if (bounds?.min !== undefined) n = Math.max(bounds.min, n);
  if (bounds?.max !== undefined) n = Math.min(bounds.max, n);
  return n;
}

const jsonResult = (v: unknown): ToolRunResult => ({ text: JSON.stringify(v, null, 2) });

export interface AdapterOptions { includeShell?: boolean; includePython?: boolean; includeServices?: boolean; includeSqlite?: boolean }
export interface ToolRunResult { text: string; isError?: boolean; images?: Array<{ mimeType: string; data: string }> }
export interface SandboxToolDef {
  name: string; description: string; inputSchema: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<ToolRunResult>;
}
export type SandboxToolList = SandboxToolDef[] & { close(): Promise<void> };

const tool = (name: string, description: string, inputSchema: Record<string, unknown>, execute: SandboxToolDef["execute"]): SandboxToolDef =>
  ({ name, description, inputSchema, execute });

function combineOutput(stdout: string, stderr: string, exitCode?: number, timedOut = false): string {
  const body = stdout && stderr
    ? `${stdout}${stdout.endsWith("\n") ? "" : "\n"}[stderr]\n${stderr}`
    : stdout || stderr;
  if (timedOut) {
    const suffix = exitCode !== undefined ? ` (exit_code=${exitCode})` : "";
    const prefix = `[error: timed out${suffix}]`;
    return body ? `${prefix}\n${body}` : prefix;
  }
  if (exitCode !== undefined && exitCode !== 0) {
    const prefix = `[error: exit_code=${exitCode}]`;
    return body ? `${prefix}\n${body}` : prefix;
  }
  return body || "(ok)";
}

export function formatToolOutputText(res: ToolRunResult): string {
  if (!res.isError) return res.text;
  const text = res.text || "tool execution failed";
  return text.startsWith("[error") ? text : `[error] ${text}`;
}

function requireString(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== "string" || !val) throw new RSandboxError(`Missing or invalid required string argument '${key}'`);
  return val;
}

export function buildSandboxTools(sandbox: Sandbox, opts: AdapterOptions = {}): SandboxToolList {
  const { includeShell = true, includePython = false, includeServices = false, includeSqlite = true } = opts;
  const sessionIds = new Map<SessionKind, string>();
  const sessionInflight = new Map<SessionKind, Promise<string>>();
  let closed = false;

  async function ensureSession(kind: SessionKind, reset = false): Promise<string> {
    if (closed) throw new RSandboxError("Sandbox tool sessions have been closed");
    if (!reset) {
      const existing = sessionIds.get(kind);
      if (existing) return existing;
      const pending = sessionInflight.get(kind);
      if (pending) return pending;
    }
    const prevPending = sessionInflight.get(kind);
    const task = (async () => {
      if (prevPending) {
        await prevPending.catch(() => {});
      }
      if (closed) throw new RSandboxError("Sandbox tool sessions have been closed");
      const cur = sessionIds.get(kind);
      if (cur && !reset) return cur;
      if (cur && reset) {
        sessionIds.delete(kind);
        await sandbox.sessions.close(cur).catch(() => {});
      }
      const created = (await sandbox.sessions.create({ kind })).session_id;
      if (closed) {
        await sandbox.sessions.close(created).catch(() => {});
        throw new RSandboxError("Sandbox tool sessions have been closed");
      }
      sessionIds.set(kind, created);
      return created;
    })();
    const tracked = task.finally(() => {
      if (sessionInflight.get(kind) === tracked) sessionInflight.delete(kind);
    });
    sessionInflight.set(kind, tracked);
    return tracked;
  }

  async function close(): Promise<void> {
    closed = true;
    const inflight = [...sessionInflight.values()];
    if (inflight.length > 0) {
      await Promise.allSettled(inflight);
    }
    const ids = [...sessionIds.values()];
    sessionIds.clear();
    await Promise.allSettled(ids.map((sid) => sandbox.sessions.close(sid)));
  }

  async function execInSession(kind: SessionKind, code: string, o: { reset?: boolean; timeout_ms?: number; auto_attach_images?: boolean }) {
    const usedSid = await ensureSession(kind, Boolean(o.reset));
    try {
      return await sandbox.sessions.exec(usedSid, code, { timeout_ms: o.timeout_ms, auto_attach_images: o.auto_attach_images });
    } catch (err) {
      if (err instanceof RSandboxError && err.statusCode === 404) {
        if (sessionIds.get(kind) === usedSid) sessionIds.delete(kind);
        const retrySid = await ensureSession(kind, false);
        return sandbox.sessions.exec(retrySid, code, { timeout_ms: o.timeout_ms, auto_attach_images: o.auto_attach_images });
      }
      throw err;
    }
  }

  const sessionTool = (kind: SessionKind, name: string, description: string, withImages: boolean): SandboxToolDef =>
    tool(name, description, schema({ code: STR, reset: BOOL, timeout_ms: INT, ...(withImages ? { auto_attach_images: BOOL } : {}) }, ["code"]), async (args) => {
      const res = await execInSession(kind, requireString(args, "code"), {
        reset: optBool(args.reset, "reset", false),
        timeout_ms: optInt(args.timeout_ms, "timeout_ms", { min: MIN_TIMEOUT_MS, max: MAX_TIMEOUT_MS }),
        ...(withImages ? { auto_attach_images: optBool(args.auto_attach_images, "auto_attach_images", true) } : {}),
      });
      const isError = Boolean(res.timed_out || res.exit_code !== 0);
      return {
        text: combineOutput(res.stdout, res.stderr, res.exit_code, res.timed_out),
        isError,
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
        const encoding = optEnum(args.encoding, "encoding", FS_WRITE_ENCODINGS, "utf-8");
        return { text: JSON.stringify(await sandbox.fs.write(path, args.content, { encoding, append: optBool(args.append, "append", false) })) };
      }),
    tool("fs_patch", "Atomically patch an existing file in /workspace via search_replace or unified_diff.",
      schema({
        path: STR,
        edits: { type: "array", items: { type: "object", properties: { old_string: STR, new_string: STR, replace_all: BOOL }, required: ["old_string", "new_string"] } },
        diff: STR, dry_run: BOOL,
      }, ["path"]),
      async (args) => {
        const res = await sandbox.fs.patch(requireString(args, "path"), {
          edits: optPatchEdits(args.edits),
          diff: optStr(args.diff, "diff"), dry_run: optBool(args.dry_run, "dry_run", false),
        });
        return { text: res.diff_preview || JSON.stringify(res) };
      }),
    tool("fs_glob", "Find files matching a glob pattern inside /workspace.", schema({ pattern: STR, base_path: STR, include_dirs: BOOL, max_results: INT }, ["pattern"]), async (args) => {
      const res = await sandbox.fs.glob(requireString(args, "pattern"), {
        base_path: optStr(args.base_path, "base_path"),
        include_dirs: optBool(args.include_dirs, "include_dirs", false),
        max_results: optInt(args.max_results, "max_results", { min: 1, max: MAX_GLOB_RESULTS }),
      });
      return { text: res.entries.map((e) => e.path).join("\n") || "(no matches)" };
    }),
    tool("fs_grep", "Search regex or literal patterns across /workspace files.",
      schema({ pattern: STR, fixed_strings: BOOL, case_insensitive: BOOL, base_path: STR, glob: STR, max_matches: INT }, ["pattern"]),
      async (args) => {
        const res = await sandbox.fs.grep(requireString(args, "pattern"), {
          fixed_strings: optBool(args.fixed_strings, "fixed_strings", false),
          case_insensitive: optBool(args.case_insensitive, "case_insensitive", false),
          base_path: optStr(args.base_path, "base_path"),
          glob: optStr(args.glob, "glob"),
          max_matches: optInt(args.max_matches, "max_matches", { min: 1, max: MAX_GREP_MATCHES }),
        });
        return { text: res.matches.map((m) => `${m.path}:${m.line}:${m.column}: ${m.text}`).join("\n") || "(no matches)" };
      }),
    tool("fs_list", "List files and directories inside /workspace.", schema({ path: STR }), async (args) => {
      return jsonResult(await sandbox.fs.list(optStr(args.path, "path") || "/workspace"));
    }),
  ];

  if (includeShell) tools.push(sessionTool("shell", "shell_exec", "Run shell commands in a persistent shell session (retains cwd & env).", false));
  if (includePython) tools.push(sessionTool("python", "python_exec", "Run Python code in a persistent REPL session with auto-attached chart images.", true));

  if (includeServices) {
    tools.push(tool("service_manage", "Start, list, inspect logs of, or stop managed background services.",
      schema({ action: { type: "string", enum: ["start", "list", "logs", "stop"] }, name: STR, command: { type: "array", items: STR }, workdir: STR, ready_regex: STR, wait_ready_ms: INT, tail: INT, since_seq: INT }, ["action"]),
      async (args) => {
        const action = requireString(args, "action");
        if (action === "list") return jsonResult(await sandbox.services.list());
        if (action === "start") {
          const name = validatePathSegment(requireString(args, "name"), "service_name");
          const command = requireStringArray(args.command, "command");
          return jsonResult(await sandbox.services.start(name, command, {
            workdir: optStr(args.workdir, "workdir") || "/workspace",
            ready_regex: optStr(args.ready_regex, "ready_regex"),
            wait_ready_ms: optInt(args.wait_ready_ms, "wait_ready_ms", { min: MIN_TIMEOUT_MS, max: MAX_WAIT_READY_MS }),
          }));
        }
        if (action === "logs") {
          const name = validatePathSegment(requireString(args, "name"), "service_name");
          const logs = await sandbox.services.logs(name, {
            tail: optInt(args.tail, "tail", { min: 1, max: MAX_LOG_TAIL }),
            since_seq: optInt(args.since_seq, "since_seq", { min: 0 }),
          });
          return { text: logs.entries.map((e) => `[${e.seq} ${e.stream}] ${e.line}`).join("\n") || "(no logs)" };
        }
        if (action === "stop") {
          const name = validatePathSegment(requireString(args, "name"), "service_name");
          return { text: JSON.stringify(await sandbox.services.stop(name)) };
        }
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
        async (args) => jsonResult(await sandbox.db.exec(optStr(args.sql, "sql"), {
          params: args.params,
          statements: optSqlStatements(args.statements),
        }))),
    );
  }

  return Object.assign(tools, { close });
}
