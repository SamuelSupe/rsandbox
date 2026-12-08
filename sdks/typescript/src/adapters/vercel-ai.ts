import type { Sandbox } from "../client.js";
import { buildSandboxTools, type AdapterOptions } from "./common.js";

const VERCEL_AI_SCHEMA_SYMBOL = Symbol.for("vercel.ai.schema");

export interface VercelAiSchema { readonly [VERCEL_AI_SCHEMA_SYMBOL]: true; readonly _type?: unknown; readonly jsonSchema: Record<string, unknown> }
export interface VercelAiTool { description: string; inputSchema: VercelAiSchema; execute: (args: Record<string, unknown>) => Promise<string> }

export function createVercelAiTools(sandbox: Sandbox, opts?: AdapterOptions): Record<string, VercelAiTool> {
  const out: Record<string, VercelAiTool> = {};
  for (const def of buildSandboxTools(sandbox, opts)) {
    out[def.name] = {
      description: def.description,
      inputSchema: { [VERCEL_AI_SCHEMA_SYMBOL]: true, jsonSchema: def.inputSchema },
      execute: async (args) => {
        try { return (await def.execute(args ?? {})).text; }
        catch (err) { return JSON.stringify({ error: err instanceof Error ? err.message : String(err) }); }
      },
    };
  }
  return out;
}
