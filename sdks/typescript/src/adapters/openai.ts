import type { Sandbox } from "../client.js";
import { BaseSandboxToolkit, buildSandboxTools, formatToolOutputText, normalizeToolArgs, type AdapterOptions } from "./common.js";

export interface OpenAiFunctionTool {
  type: "function";
  function: { name: string; description: string; parameters: Record<string, unknown> };
}

export class OpenAiSandboxToolkit extends BaseSandboxToolkit {
  get tools(): OpenAiFunctionTool[] {
    return this.defs.map((d) => ({ type: "function", function: { name: d.name, description: d.description, parameters: d.inputSchema } }));
  }

  async executeToolCall(name: string, args: string | Record<string, unknown>): Promise<string> {
    const def = this.byName.get(name);
    if (!def) return JSON.stringify({ error: `Unknown tool '${name}'` });
    try {
      const parsed = normalizeToolArgs(args, true);
      return formatToolOutputText(await def.execute(parsed));
    } catch (err) {
      return JSON.stringify({ error: err instanceof Error ? err.message : String(err) });
    }
  }
}

export function createOpenAiTools(sandbox: Sandbox, opts?: AdapterOptions): OpenAiSandboxToolkit {
  return new OpenAiSandboxToolkit(buildSandboxTools(sandbox, opts));
}
