import type { Sandbox } from "../client.js";
import { buildSandboxTools, type AdapterOptions } from "./common.js";

const VERCEL_AI_SCHEMA_SYMBOL = Symbol.for("vercel.ai.schema");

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

export function createVercelAiTools<S>(sandbox: Sandbox, opts: AdapterOptions & { jsonSchema: SchemaFactory<S> }): Record<string, VercelAiTool<S>>;
export function createVercelAiTools(sandbox: Sandbox, opts?: AdapterOptions): Record<string, VercelAiTool>;
export function createVercelAiTools<S>(sandbox: Sandbox, opts: AdapterOptions & { jsonSchema?: SchemaFactory<S> } = {}) {
  const out: Record<string, VercelAiTool<S | VercelAiSchema>> = {};
  const makeSchema = opts.jsonSchema ?? portableSchema;
  for (const def of buildSandboxTools(sandbox, opts)) {
    out[def.name] = {
      description: def.description,
      inputSchema: makeSchema(def.inputSchema),
      execute: async (args) => {
        try { return (await def.execute(args ?? {})).text; }
        catch (err) { return JSON.stringify({ error: err instanceof Error ? err.message : String(err) }); }
      },
    };
  }
  return out;
}
