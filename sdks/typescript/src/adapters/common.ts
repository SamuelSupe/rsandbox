import type { Sandbox } from "../client.js";
import { RSandboxError } from "../errors.js";
import type { SessionKind } from "../types.js";

const IMAGE_MIMES = new Set(["image/png", "image/jpeg", "image/webp", "image/gif"]);

export interface AdapterOptions {
  includeShell?: boolean;
  includePython?: boolean;
  includeServices?: boolean;
  includeSqlite?: boolean;
}

export interface ToolRunResult {
  text: string;
  isError?: boolean;
  images?: Array<{ mimeType: string; data: string }>;
}

export interface SandboxToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  execute: (args: Record<string, unknown>) => Promise<ToolRunResult>;
}

function combineOutput(stdout: string, stderr: string): string {
  if (stdout && stderr) {
    const sep = stdout.endsWith("\n") ? "" : "\n";
    return `${stdout}${sep}[stderr]\n${stderr}`;
  }
  return stdout || stderr || "(ok)";
}

function requireString(args: Record<string, unknown>, key: string): string {
  const val = args[key];
  if (typeof val !== "string" || val.length === 0) {
    throw new RSandboxError(`Missing or invalid required string argument '${key}'`);
  }
  return val;
}

export function buildSandboxTools(sandbox: Sandbox, opts: AdapterOptions = {}): SandboxToolDef[] {
  const includeShell = opts.includeShell ?? true;
  const includePython = opts.includePython ?? false;
  const includeServices = opts.includeServices ?? false;
  const includeSqlite = opts.includeSqlite ?? true;

  const sessionIds = new Map<SessionKind, string>();

  async function ensureSession(kind: SessionKind, reset = false): Promise<string> {
    let sid = sessionIds.get(kind);
    if (sid && reset) {
      await sandbox.sessions.close(sid).catch(() => {});
      sessionIds.delete(kind);
      sid = undefined;
    }
    if (!sid) {
      const info = await sandbox.sessions.create({ kind });
      sid = info.session_id;
      sessionIds.set(kind, sid);
    }
    return sid;
  }

  async function execInCachedSession(
    kind: SessionKind,
    code: string,
    execOpts: { reset?: boolean; timeout_ms?: number; auto_attach_images?: boolean }
  ) {
    const sid = await ensureSession(kind, Boolean(execOpts.reset));
    try {
      return await sandbox.sessions.exec(sid, code, {
        timeout_ms: execOpts.timeout_ms,
        auto_attach_images: execOpts.auto_attach_images,
      });
    } catch (err) {
      if (err instanceof RSandboxError && err.statusCode === 404) {
        sessionIds.delete(kind);
        const freshSid = await ensureSession(kind, false);
        return await sandbox.sessions.exec(freshSid, code, {
          timeout_ms: execOpts.timeout_ms,
          auto_attach_images: execOpts.auto_attach_images,
        });
      }
      throw err;
    }
  }

  const tools: SandboxToolDef[] = [
    {
      name: "fs_read",
      description: "Read a file inside /workspace (returns multimodal image blocks for images).",
      inputSchema: {
        type: "object",
        properties: { path: { type: "string" } },
        required: ["path"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const res = await sandbox.fs.read(requireString(args, "path"));
        if (res.encoding === "base64" && res.mime_type && IMAGE_MIMES.has(res.mime_type)) {
          return {
            text: `Read image ${res.path} (${res.mime_type}, ${res.size_bytes} bytes)`,
            images: [{ mimeType: res.mime_type, data: res.content }],
          };
        }
        return { text: res.content };
      },
    },
    {
      name: "fs_write",
      description: "Write UTF-8 text or Base64 binary bytes to a file in /workspace.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string" },
          content: { type: "string" },
          encoding: { type: "string", enum: ["utf-8", "base64"] },
          append: { type: "boolean" },
        },
        required: ["path", "content"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const path = requireString(args, "path");
        if (typeof args.content !== "string") {
          throw new RSandboxError("Missing or invalid required string argument 'content'");
        }
        const out = await sandbox.fs.write(path, args.content, {
          encoding: args.encoding === "base64" ? "base64" : "utf-8",
          append: Boolean(args.append),
        });
        return { text: JSON.stringify(out) };
      },
    },
    {
      name: "fs_patch",
      description: "Atomically patch an existing file in /workspace via search_replace or unified_diff.",
      inputSchema: {
        type: "object",
        properties: {
          path: { type: "string" },
          edits: {
            type: "array",
            items: {
              type: "object",
              properties: {
                old_string: { type: "string" },
                new_string: { type: "string" },
                replace_all: { type: "boolean" },
              },
              required: ["old_string", "new_string"],
            },
          },
          diff: { type: "string" },
          dry_run: { type: "boolean" },
        },
        required: ["path"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const res = await sandbox.fs.patch(requireString(args, "path"), {
          edits: args.edits as
            | Array<{ old_string: string; new_string: string; replace_all?: boolean }>
            | undefined,
          diff: typeof args.diff === "string" ? args.diff : undefined,
          dry_run: Boolean(args.dry_run),
        });
        return { text: res.diff_preview || JSON.stringify(res) };
      },
    },
    {
      name: "fs_glob",
      description: "Find files matching a glob pattern inside /workspace.",
      inputSchema: {
        type: "object",
        properties: {
          pattern: { type: "string" },
          base_path: { type: "string" },
          max_results: { type: "integer" },
        },
        required: ["pattern"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const res = await sandbox.fs.glob(requireString(args, "pattern"), {
          base_path: typeof args.base_path === "string" ? args.base_path : undefined,
          max_results: typeof args.max_results === "number" ? args.max_results : undefined,
        });
        return { text: res.entries.map((e) => e.path).join("\n") || "(no matches)" };
      },
    },
    {
      name: "fs_grep",
      description: "Search regex or literal patterns across /workspace files.",
      inputSchema: {
        type: "object",
        properties: {
          pattern: { type: "string" },
          fixed_strings: { type: "boolean" },
          case_insensitive: { type: "boolean" },
          base_path: { type: "string" },
          glob: { type: "string" },
        },
        required: ["pattern"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const res = await sandbox.fs.grep(requireString(args, "pattern"), {
          fixed_strings: Boolean(args.fixed_strings),
          case_insensitive: Boolean(args.case_insensitive),
          base_path: typeof args.base_path === "string" ? args.base_path : undefined,
          glob: typeof args.glob === "string" ? args.glob : undefined,
        });
        return {
          text:
            res.matches.map((m) => `${m.path}:${m.line}:${m.column}: ${m.text}`).join("\n") ||
            "(no matches)",
        };
      },
    },
  ];

  if (includeShell) {
    tools.push({
      name: "shell_exec",
      description: "Run shell commands in a persistent shell session (retains cwd & env).",
      inputSchema: {
        type: "object",
        properties: {
          code: { type: "string" },
          reset: { type: "boolean" },
          timeout_ms: { type: "integer" },
        },
        required: ["code"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const res = await execInCachedSession("shell", requireString(args, "code"), {
          reset: Boolean(args.reset),
          timeout_ms: typeof args.timeout_ms === "number" ? args.timeout_ms : undefined,
        });
        return {
          text: combineOutput(res.stdout, res.stderr),
          isError: res.timed_out || res.exit_code !== 0,
        };
      },
    });
  }

  if (includePython) {
    tools.push({
      name: "python_exec",
      description: "Run Python code in a persistent REPL session with auto-attached chart images.",
      inputSchema: {
        type: "object",
        properties: {
          code: { type: "string" },
          reset: { type: "boolean" },
          timeout_ms: { type: "integer" },
          auto_attach_images: { type: "boolean" },
        },
        required: ["code"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const res = await execInCachedSession("python", requireString(args, "code"), {
          reset: Boolean(args.reset),
          timeout_ms: typeof args.timeout_ms === "number" ? args.timeout_ms : undefined,
          auto_attach_images: args.auto_attach_images !== false,
        });
        return {
          text: combineOutput(res.stdout, res.stderr),
          isError: res.timed_out || res.exit_code !== 0,
          images: (res.attached_images ?? []).map((img) => ({
            mimeType: img.mime_type,
            data: img.data_base64,
          })),
        };
      },
    });
  }

  if (includeServices) {
    tools.push({
      name: "service_manage",
      description: "Start, list, inspect logs of, or stop managed background services.",
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["start", "list", "logs", "stop"] },
          name: { type: "string" },
          command: { type: "array", items: { type: "string" } },
          ready_regex: { type: "string" },
          wait_ready_ms: { type: "integer" },
          tail: { type: "integer" },
        },
        required: ["action"],
        additionalProperties: false,
      },
      execute: async (args) => {
        const action = requireString(args, "action");
        if (action === "list") return { text: JSON.stringify(await sandbox.services.list(), null, 2) };
        if (action === "start") {
          const name = requireString(args, "name");
          if (!Array.isArray(args.command) || args.command.length === 0) {
            throw new RSandboxError("service_manage action='start' requires non-empty 'command' array");
          }
          const info = await sandbox.services.start(
            name,
            args.command.map((c) => String(c)),
            {
              ready_regex: typeof args.ready_regex === "string" ? args.ready_regex : undefined,
              wait_ready_ms: typeof args.wait_ready_ms === "number" ? args.wait_ready_ms : undefined,
            }
          );
          return { text: JSON.stringify(info, null, 2) };
        }
        if (action === "logs") {
          const logs = await sandbox.services.logs(requireString(args, "name"), {
            tail: typeof args.tail === "number" ? args.tail : undefined,
          });
          return {
            text: logs.entries.map((e) => `[${e.seq} ${e.stream}] ${e.line}`).join("\n") || "(no logs)",
          };
        }
        if (action === "stop") {
          return { text: JSON.stringify(await sandbox.services.stop(requireString(args, "name"))) };
        }
        return { text: `Unknown action '${action}'`, isError: true };
      },
    });
  }

  if (includeSqlite) {
    tools.push(
      {
        name: "sqlite_schema",
        description: "Inspect tables and columns in /workspace/data.db.",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
        execute: async () => ({ text: JSON.stringify(await sandbox.db.schema(), null, 2) }),
      },
      {
        name: "sqlite_query",
        description: "Run a read-only parameterized SQL query against /workspace/data.db.",
        inputSchema: {
          type: "object",
          properties: { sql: { type: "string" }, params: {} },
          required: ["sql"],
          additionalProperties: false,
        },
        execute: async (args) => ({
          text: JSON.stringify(
            await sandbox.db.query(requireString(args, "sql"), { params: args.params }),
            null,
            2
          ),
        }),
      },
      {
        name: "sqlite_exec",
        description: "Run write SQL or a transaction against /workspace/data.db.",
        inputSchema: {
          type: "object",
          properties: {
            sql: { type: "string" },
            params: {},
            statements: {
              type: "array",
              items: {
                type: "object",
                properties: { sql: { type: "string" }, params: {} },
                required: ["sql"],
              },
            },
          },
          additionalProperties: false,
        },
        execute: async (args) => ({
          text: JSON.stringify(
            await sandbox.db.exec(typeof args.sql === "string" ? args.sql : undefined, {
              params: args.params,
              statements: Array.isArray(args.statements)
                ? (args.statements as Array<Record<string, unknown>>)
                : undefined,
            }),
            null,
            2
          ),
        }),
      }
    );
  }

  return tools;
}
