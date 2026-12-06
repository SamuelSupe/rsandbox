export class RSandboxError extends Error {
  readonly statusCode?: number;
  readonly code?: string;
  readonly payload?: unknown;

  constructor(
    message: string,
    opts?: { statusCode?: number; code?: string; payload?: unknown }
  ) {
    super(message);
    this.name = "RSandboxError";
    this.statusCode = opts?.statusCode;
    this.code = opts?.code;
    this.payload = opts?.payload;
  }
}

export class LeaseFencedError extends RSandboxError {
  constructor(message: string, opts?: { statusCode?: number; code?: string; payload?: unknown }) {
    super(message, opts);
    this.name = "LeaseFencedError";
  }
}

export function errorFromResponse(
  statusCode: number,
  bodyText: string,
  payload?: unknown
): RSandboxError {
  let code: string | undefined;
  let message = bodyText.trim() || `HTTP ${statusCode}`;
  if (payload && typeof payload === "object") {
    const obj = payload as Record<string, unknown>;
    const err = obj.error;
    if (err && typeof err === "object") {
      const errRec = err as Record<string, unknown>;
      if (typeof errRec.code === "string") code = errRec.code;
      if (typeof errRec.message === "string") message = errRec.message;
    } else if (typeof obj.message === "string") {
      if (typeof obj.code === "string") code = obj.code;
      message = obj.message;
    }
  }
  if (code === "LEASE_FENCED") {
    return new LeaseFencedError(message, { statusCode, code, payload });
  }
  return new RSandboxError(message, { statusCode, code, payload });
}
