import type { Sandbox } from "../client.js";
import { buildSandboxTools, type AdapterOptions, type SandboxToolDef } from "./common.js";

export interface AnthropicToolSpec { name: string; description: string; input_schema: Record<string, unknown> }
export interface AnthropicToolUseBlock { id: string; name: string; input?: Record<string, unknown> }

type AnthropicContentBlock =
  | { type: "text"; text: string }
  | { type: "image"; source: { type: "base64"; media_type: string; data: string } };

export interface AnthropicToolResultBlock {
  type: "tool_result"; tool_use_id: string; is_error: boolean; content: string | AnthropicContentBlock[];
}

export class AnthropicSandboxToolkit {
  private readonly byName: Map<string, SandboxToolDef>;
  constructor(private readonly defs: SandboxToolDef[]) { this.byName = new Map(defs.map((d) => [d.name, d])); }

  get tools(): AnthropicToolSpec[] {
    return this.defs.map((d) => ({ name: d.name, description: d.description, input_schema: d.inputSchema }));
  }

  async executeToolUse(block: AnthropicToolUseBlock): Promise<AnthropicToolResultBlock> {
    const def = this.byName.get(block.name);
    const result = (content: string | AnthropicContentBlock[], is_error: boolean): AnthropicToolResultBlock =>
      ({ type: "tool_result", tool_use_id: block.id, is_error, content });
    if (!def) return result(`Unknown tool '${block.name}'`, true);
    try {
      const res = await def.execute(block.input ?? {});
      if (res.images?.length) {
        const blocks: AnthropicContentBlock[] = [
          ...(res.text ? [{ type: "text" as const, text: res.text }] : []),
          ...res.images.map((img) => ({ type: "image" as const, source: { type: "base64" as const, media_type: img.mimeType, data: img.data } })),
        ];
        return result(blocks, Boolean(res.isError));
      }
      return result(res.text, Boolean(res.isError));
    } catch (err) {
      return result(err instanceof Error ? err.message : String(err), true);
    }
  }
}

export function createAnthropicTools(sandbox: Sandbox, opts?: AdapterOptions): AnthropicSandboxToolkit {
  return new AnthropicSandboxToolkit(buildSandboxTools(sandbox, opts));
}
