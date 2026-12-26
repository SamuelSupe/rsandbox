import type { Sandbox } from "../client.js";
import { buildSandboxTools, formatToolOutputText, type AdapterOptions, type SandboxToolDef, type SandboxToolList } from "./common.js";

export interface OpenAiFunctionTool {
  type: "function";
  function: { name: string; description: string; parameters: Record<string, unknown> };
}

export class OpenAiSandboxToolkit {
  private readonly byName: Map<string, SandboxToolDef>;
  private readonly closeFn?: () => Promise<void>;
  constructor(private readonly defs: SandboxToolDef[] | SandboxToolList) {
    this.byName = new Map(defs.map((d) => [d.name, d]));
    this.closeFn = typeof (defs as SandboxToolList).close === "function" ? () => (defs as SandboxToolList).close() : undefined;
  }

  async close(): Promise<void> {
    if (this.closeFn) await this.closeFn();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  get tools(): OpenAiFunctionTool[] {
    return this.defs.map((d) => ({ type: "function", function: { name: d.name, description: d.description, parameters: d.inputSchema } }));
  }

  async executeToolCall(name: string, args: string | Record<string, unknown>): Promise<string> {
    const def = this.byName.get(name);
    if (!def) return JSON.stringify({ error: `Unknown tool '${name}'` });
    try {
      const parsed: unknown = typeof args === "string" ? JSON.parse(args) : args;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return JSON.stringify({ error: "Tool arguments must decode to a JSON object" });
      return formatToolOutputText(await def.execute(parsed as Record<string, unknown>));
    } catch (err) {
      return JSON.stringify({ error: err instanceof Error ? err.message : String(err) });
    }
  }
}

export function createOpenAiTools(sandbox: Sandbox, opts?: AdapterOptions): OpenAiSandboxToolkit {
  return new OpenAiSandboxToolkit(buildSandboxTools(sandbox, opts));
}
