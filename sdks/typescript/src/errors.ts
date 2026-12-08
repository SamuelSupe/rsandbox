export type ErrorOptions = { statusCode?: number; code?: string; payload?: unknown };

export class RSandboxError extends Error {
  readonly statusCode?: number;
  readonly code?: string;
  readonly payload?: unknown;
  constructor(message: string, opts?: ErrorOptions) {
    super(message);
    this.name = "RSandboxError";
    Object.assign(this, { statusCode: opts?.statusCode, code: opts?.code, payload: opts?.payload });
  }
}

export class LeaseFencedError extends RSandboxError {
  constructor(message: string, opts?: ErrorOptions) {
    super(message, opts);
    this.name = "LeaseFencedError";
  }
}

export function extractErrorInfo(payload: unknown): { code?: string; message?: string } {
  if (!payload || typeof payload !== "object") return {};
  const obj = payload as Record<string, unknown>;
  const src = obj.error && typeof obj.error === "object" ? (obj.error as Record<string, unknown>) : obj;
  return { code: typeof src.code === "string" ? src.code : undefined, message: typeof src.message === "string" ? src.message : undefined };
}

export function errorFromResponse(statusCode: number, bodyText: string, payload?: unknown): RSandboxError {
  const { code, message } = extractErrorInfo(payload);
  const opts = { statusCode, code, payload };
  const msg = message ?? (bodyText.trim() || `HTTP ${statusCode}`);
  return code === "LEASE_FENCED" ? new LeaseFencedError(msg, opts) : new RSandboxError(msg, opts);
}
