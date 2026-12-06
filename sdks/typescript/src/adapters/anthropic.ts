import type { Sandbox } from "../client.js";
import { buildSandboxTools, type AdapterOptions, type SandboxToolDef } from "./common.js";

export interface AnthropicToolSpec {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
}

export interface AnthropicToolUseBlock {
  id: string;
  name: string;
  input?: Record<string, unknown>;
}

export interface AnthropicToolResultBlock {
  type: "tool_result";
  tool_use_id: string;
  is_error: boolean;
  content:
    | string
    | Array<
        | { type: "text"; text: string }
        | { type: "image"; source: { type: "base64"; media_type: string; data: string } }
      >;
}

export class AnthropicSandboxToolkit {
  private readonly byName: Map<string, SandboxToolDef>;

  constructor(private readonly defs: SandboxToolDef[]) {
    this.byName = new Map(defs.map((d) => [d.name, d]));
  }

  get tools(): AnthropicToolSpec[] {
    return this.defs.map((d) => ({
      name: d.name,
      description: d.description,
      input_schema: d.inputSchema,
    }));
  }

  async executeToolUse(block: AnthropicToolUseBlock): Promise<AnthropicToolResultBlock> {
    const def = this.byName.get(block.name);
    if (!def) {
      return {
        type: "tool_result",
        tool_use_id: block.id,
        is_error: true,
        content: `Unknown tool '${block.name}'`,
      };
    }
    try {
      const res = await def.execute(block.input ?? {});
      if (res.images && res.images.length > 0) {
        const blocks: Array<
          | { type: "text"; text: string }
          | { type: "image"; source: { type: "base64"; media_type: string; data: string } }
        > = [];
        if (res.text) {
          blocks.push({ type: "text", text: res.text });
        }
        for (const img of res.images) {
          blocks.push({
            type: "image",
            source: { type: "base64", media_type: img.mimeType, data: img.data },
          });
        }
        return {
          type: "tool_result",
          tool_use_id: block.id,
          is_error: Boolean(res.isError),
          content: blocks,
        };
      }
      return {
        type: "tool_result",
        tool_use_id: block.id,
        is_error: Boolean(res.isError),
        content: res.text,
      };
    } catch (err) {
      return {
        type: "tool_result",
        tool_use_id: block.id,
        is_error: true,
        content: err instanceof Error ? err.message : String(err),
      };
    }
  }
}

export function createAnthropicTools(
  sandbox: Sandbox,
  opts?: AdapterOptions
): AnthropicSandboxToolkit {
  return new AnthropicSandboxToolkit(buildSandboxTools(sandbox, opts));
}
