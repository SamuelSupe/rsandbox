import type { Sandbox } from "../client.js";
import { buildSandboxTools, type AdapterOptions, type SandboxToolDef } from "./common.js";

export interface OpenAiFunctionTool {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export class OpenAiSandboxToolkit {
  private readonly byName: Map<string, SandboxToolDef>;

  constructor(private readonly defs: SandboxToolDef[]) {
    this.byName = new Map(defs.map((d) => [d.name, d]));
  }

  get tools(): OpenAiFunctionTool[] {
    return this.defs.map((d) => ({
      type: "function",
      function: {
        name: d.name,
        description: d.description,
        parameters: d.inputSchema,
      },
    }));
  }

  async executeToolCall(name: string, args: string | Record<string, unknown>): Promise<string> {
    const def = this.byName.get(name);
    if (!def) return JSON.stringify({ error: `Unknown tool '${name}'` });
    try {
      const parsed: unknown = typeof args === "string" ? JSON.parse(args) : args;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return JSON.stringify({ error: "Tool arguments must decode to a JSON object" });
      }
      const res = await def.execute(parsed as Record<string, unknown>);
      return res.text;
    } catch (err) {
      return JSON.stringify({ error: err instanceof Error ? err.message : String(err) });
    }
  }
}

export function createOpenAiTools(sandbox: Sandbox, opts?: AdapterOptions): OpenAiSandboxToolkit {
  return new OpenAiSandboxToolkit(buildSandboxTools(sandbox, opts));
}
