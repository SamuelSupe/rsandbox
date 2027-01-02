import type { Sandbox } from "../client.js";
import { buildSandboxTools, formatToolOutputText, normalizeToolArgs, type AdapterOptions } from "./common.js";

const VERCEL_AI_SCHEMA_SYMBOL = Symbol.for("vercel.ai.schema");
const CLOSE_TOOLS_SYMBOL = Symbol.for("rsandbox.closeTools");

export interface VercelAiSchema {
  readonly [VERCEL_AI_SCHEMA_SYMBOL]: true;
  readonly _type: undefined;
  readonly validate: undefined;
  readonly jsonSchema: Record<string, unknown>;
}

export interface VercelAiTool<S = VercelAiSchema> {
  description: string;
  inputSchema: S;
  execute: (args: Record<string, unknown>) => Promise<string>;
}

type SchemaFactory<S> = (schema: Record<string, unknown>) => S;

function portableSchema(jsonSchema: Record<string, unknown>): VercelAiSchema {
  // AI SDK checks for the validate property even when the schema has no validator.
  return { [VERCEL_AI_SCHEMA_SYMBOL]: true, _type: undefined, validate: undefined, jsonSchema };
}

export function closeVercelAiTools(tools: Record<string, VercelAiTool<unknown>>): Promise<void> {
  const fn = (tools as unknown as { [CLOSE_TOOLS_SYMBOL]?: () => Promise<void> })[CLOSE_TOOLS_SYMBOL];
  return typeof fn === "function" ? fn() : Promise.resolve();
}

export function createVercelAiTools<S>(sandbox: Sandbox, opts: AdapterOptions & { jsonSchema: SchemaFactory<S> }): Record<string, VercelAiTool<S>>;
export function createVercelAiTools(sandbox: Sandbox, opts?: AdapterOptions): Record<string, VercelAiTool>;
export function createVercelAiTools<S>(sandbox: Sandbox, opts: AdapterOptions & { jsonSchema?: SchemaFactory<S> } = {}) {
  const out: Record<string, VercelAiTool<S | VercelAiSchema>> = {};
  const makeSchema = opts.jsonSchema ?? portableSchema;
  const defs = buildSandboxTools(sandbox, opts);
  for (const def of defs) {
    out[def.name] = {
      description: def.description,
      inputSchema: makeSchema(def.inputSchema),
      execute: async (args) => {
        try { return formatToolOutputText(await def.execute(normalizeToolArgs(args))); }
        catch (err) { return JSON.stringify({ error: err instanceof Error ? err.message : String(err) }); }
      },
    };
  }
  Object.defineProperty(out, CLOSE_TOOLS_SYMBOL, { value: () => defs.close(), enumerable: false });
  Object.defineProperty(out, Symbol.asyncDispose, { value: () => defs.close(), enumerable: false });
  return out;
}
